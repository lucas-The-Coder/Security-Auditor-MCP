import json
import math
import re
import subprocess
import urllib.request
from mcp.server.mcpserver import MCPServer
from security import (
    get_audit_log,
    load_security_policy,
    redact_pii,
    redact_secret,
    validate_repo_path,
    write_audit_log,
)

mcp = MCPServer("PreCommitSecurityAuditor")

SECRET_PATTERNS = {
    "AWS Access Key ID": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub Token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}\b"),
    "Google / Gemini API Key": re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    "OpenAI / Stripe Secret Key": re.compile(
        r"\b(?:sk|rk)_(?:live|test|proj)?[0-9A-Za-z\-_]{20,}\b"
    ),
    "Private Key Block": re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
    ),
    "Hardcoded Secret Assignment": re.compile(
        r"(?i)\b(?:api_key|apikey|secret_key|password|passwd|auth_token|access_token)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-\/+=]{16,})['\"]"
    ),
}


def _shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq = {ch: data.count(ch) / len(data) for ch in set(data)}
    return -sum(p * math.log2(p) for p in freq.values())


@mcp.tool()
def scan_for_secrets(repo_path: str) -> str:

    root = validate_repo_path(repo_path)
    policy = load_security_policy(root)
    skip_dirs = set(policy["ignore_dirs"])
    max_size = int(policy["max_file_size_bytes"])
    entropy_cutoff = float(policy["entropy_threshold"])

    findings = []
    files_scanned = 0

    for file_path in root.rglob("*"):
        if any(part in skip_dirs for part in file_path.parts):
            continue
        if not file_path.is_file() or file_path.stat().st_size > max_size:
            continue

        try:
            lines = file_path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue

        files_scanned += 1
        rel_path = file_path.relative_to(root)

        for line_num, line in enumerate(lines, start=1):
            for label, pattern in SECRET_PATTERNS.items():
                for match in pattern.finditer(line):
                    raw_val = match.group(1) if match.lastindex else match.group(0)
                    findings.append(
                        f"[HIGH] {rel_path}:{line_num} — {label} ({redact_secret(raw_val)})"
                    )

            for quoted in re.findall(r"['\"]([A-Za-z0-9_\-\/+=]{24,})['\"]", line):
                if _shannon_entropy(quoted) >= entropy_cutoff and " " not in quoted:
                    entry = f"[MEDIUM] {rel_path}:{line_num} — High-entropy string ({redact_secret(quoted)})"
                    if not any(f"{rel_path}:{line_num}" in f for f in findings):
                        findings.append(entry)

    if not findings:
        write_audit_log(
            "SCAN_SECRETS", str(root), "PASS", f"Scanned {files_scanned} files"
        )
        return f"PASS: Scanned {files_scanned} text files in '{root.name}'. No hardcoded secrets detected."

    write_audit_log(
        "SCAN_SECRETS", str(root), "ALERT", f"Found {len(findings)} potential secret(s)"
    )
    summary = [
        f"ALERT: Found {len(findings)} potential secret(s) across {files_scanned} files:\n"
    ]
    summary.extend(redact_pii(f) for f in findings[:50])
    return "\n".join(summary)


@mcp.tool()
def audit_gitignore_security(repo_path: str) -> str:

    root = validate_repo_path(repo_path)
    policy = load_security_policy(root)
    skip_dirs = set(policy["ignore_dirs"])
    issues = []

    if not (root / ".gitignore").exists():
        issues.append("[WARNING] No .gitignore file found in repository root.")

    for pattern in policy["sensitive_file_globs"]:
        for match in root.rglob(pattern):
            if any(part in skip_dirs for part in match.parts):
                continue
            rel = match.relative_to(root)
            check = subprocess.run(
                ["git", "-C", str(root), "check-ignore", "-q", str(rel)],
                capture_output=True,
                shell=False,
            )
            if check.returncode != 0:
                issues.append(
                    f"[RISK] Sensitive file '{rel}' is NOT ignored by .gitignore!"
                )

    if not issues:
        write_audit_log(
            "AUDIT_GITIGNORE", str(root), "PASS", "All sensitive files ignored"
        )
        return f"PASS: All sensitive files in '{root.name}' are properly covered by .gitignore."

    write_audit_log(
        "AUDIT_GITIGNORE", str(root), "ALERT", f"{len(issues)} gitignore issue(s)"
    )
    return "Gitignore Audit Findings:\n" + "\n".join(issues)


def _query_osv(package_name: str, version: str, ecosystem: str) -> list[dict]:
    payload = json.dumps(
        {"version": version, "package": {"name": package_name, "ecosystem": ecosystem}}
    ).encode("utf-8")
    req = urllib.request.Request(
        "https://osv.dev",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8")).get("vulns", [])


@mcp.tool()
def audit_dependencies_cve(repo_path: str) -> str:

    root = validate_repo_path(repo_path)
    packages_to_check: list[tuple[str, str, str]] = []

    req_file = root / "requirements.txt"
    if req_file.exists():
        for line in req_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "==" not in line:
                continue
            name, ver = line.split("==", 1)
            packages_to_check.append((name.strip(), ver.split(";")[0].strip(), "PyPI"))

    pkg_file = root / "package.json"
    if pkg_file.exists():
        pkg_data = json.loads(pkg_file.read_text(encoding="utf-8"))
        deps = {
            **pkg_data.get("dependencies", {}),
            **pkg_data.get("devDependencies", {}),
        }
        for name, ver in deps.items():
            clean_ver = ver.lstrip("^~>=< ")
            if clean_ver and clean_ver[0].isdigit():
                packages_to_check.append((name, clean_ver, "npm"))

    if not packages_to_check:
        write_audit_log(
            "AUDIT_CVE", str(root), "SKIPPED", "No pinned dependencies found"
        )
        return "No pinned dependencies found to audit."

    vulns_found = []
    for name, ver, ecosystem in packages_to_check[:40]:
        try:
            for v in _query_osv(name, ver, ecosystem):
                vuln_id = v.get("id", "UNKNOWN")
                aliases = ", ".join(v.get("aliases", []))
                summary = v.get("summary", "No summary provided.")
                id_label = f"{vuln_id} ({aliases})" if aliases else vuln_id
                vulns_found.append(
                    f"[{ecosystem}] {name}=={ver} -> {id_label}: {summary}"
                )
        except Exception as exc:
            vulns_found.append(f"[{ecosystem}] {name}=={ver} -> Lookup error: {exc}")

    if not vulns_found:
        write_audit_log(
            "AUDIT_CVE",
            str(root),
            "PASS",
            f"Audited {len(packages_to_check)} package(s)",
        )
        return f"PASS: Audited {len(packages_to_check)} pinned package(s). Zero known CVEs found."

    write_audit_log(
        "AUDIT_CVE", str(root), "ALERT", f"Found {len(vulns_found)} CVE notice(s)"
    )
    return f"ALERT: Found {len(vulns_found)} vulnerability notice(s):\n\n" + "\n".join(
        vulns_found
    )


@mcp.tool()
def view_security_audit_log(limit: int = 15) -> str:

    return get_audit_log(limit)


@mcp.prompt()
def pre_commit_audit(repo_path: str) -> str:

    return (
        f"Run a full pre-commit security audit on the repository at '{repo_path}'. "
        "1. Call `scan_for_secrets` to check for leaked API keys or high-entropy strings.\n"
        "2. Call `audit_gitignore_security` to ensure .env and database files are ignored.\n"
        "3. Call `audit_dependencies_cve` to check pinned dependencies for known vulnerabilities.\n"
        "Summarize the findings by severity and tell me whether the repo is safe to push to GitHub."
    )


if __name__ == "__main__":
    mcp.run()
