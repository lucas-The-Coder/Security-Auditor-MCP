import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALLOWED_BASE_DIR = Path.home().resolve()

BLOCKED_SUBDIRS = {".ssh", ".gnupg", ".aws", ".kube"}

AUDIT_DB_PATH = Path(__file__).parent / "security_audit.db"

DEFAULT_POLICY: dict[str, Any] = {
    "entropy_threshold": 4.5,
    "max_file_size_bytes": 1_000_000,
    "ignore_dirs": [
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".next",
        "dist",
        "build",
    ],
    "sensitive_file_globs": [
        ".env*",
        "*.pem",
        "*.key",
        "*.p12",
        "*.db",
        "*.sqlite*",
        "*credentials*.json",
    ],
}


def init_audit_db() -> None:

    with sqlite3.connect(AUDIT_DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                target_path TEXT NOT NULL,
                status TEXT NOT NULL,
                details TEXT
            )
        """)


init_audit_db()


def validate_repo_path(repo_path: str) -> Path:

    target = Path(repo_path).expanduser().resolve()

    if not target.is_relative_to(ALLOWED_BASE_DIR):
        write_audit_log(
            "PATH_VIOLATION", str(target), "BLOCKED", "Outside ALLOWED_BASE_DIR"
        )
        raise ValueError(f"Access denied: Path must be inside {ALLOWED_BASE_DIR}")

    for blocked in BLOCKED_SUBDIRS:
        blocked_path = ALLOWED_BASE_DIR / blocked
        if blocked_path == target or blocked_path in target.parents:
            write_audit_log(
                "PATH_VIOLATION",
                str(target),
                "BLOCKED",
                f"Restricted folder: {blocked}",
            )
            raise ValueError(
                f"Access denied: '{blocked}' is protected and cannot be scanned."
            )

    if not target.is_dir():
        raise ValueError(f"Directory does not exist: {target}")

    return target


def load_security_policy(repo_root: Path) -> dict[str, Any]:

    policy = {**DEFAULT_POLICY}
    config_file = repo_root / ".sec-audit.json"
    if config_file.is_file():
        try:
            overrides = json.loads(config_file.read_text(encoding="utf-8"))
            if isinstance(overrides, dict):
                policy.update(overrides)
        except json.JSONDecodeError:
            pass
    return policy


def redact_secret(secret: str) -> str:

    if len(secret) <= 8:
        return "****"
    return f"{secret[:4]}...{secret[-4:]}"


def redact_pii(text: str) -> str:

    return re.sub(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
        "[REDACTED_EMAIL]",
        text,
    )


def write_audit_log(
    action: str, target_path: str, status: str, details: str = ""
) -> None:

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with sqlite3.connect(AUDIT_DB_PATH) as conn:
        conn.execute(
            "INSERT INTO audit_logs (timestamp, action, target_path, status, details) VALUES (?, ?, ?, ?, ?)",
            (ts, action, target_path, status, details[:500]),
        )


def get_audit_log(limit: int = 15) -> str:

    safe_limit = max(1, min(limit, 50))
    with sqlite3.connect(AUDIT_DB_PATH) as conn:
        rows = conn.execute(
            "SELECT id, timestamp, action, target_path, status, details FROM audit_logs ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()

    if not rows:
        return "No security audit events logged yet."

    lines = [f"Last {len(rows)} Security Audit Log Entries:"]
    for r in rows:
        lines.append(f"[#{r[0]}] {r[1]} | {r[2]} ({r[4]}) -> {r[3]} | {r[5]}")
    return "\n".join(lines)
