# Security Auditor MCP

A DevSecOps **Model Context Protocol (MCP)** server built with the official MCP Python SDK (v2). It connects directly to AI coding assistants (like VS Code Copilot Agent Mode or Claude) to run automated security checks on local repositories before you commit or push to GitHub.

## Features

* **Secrets & Entropy Scanner (`scan_for_secrets`):** Scans source files for hardcoded API keys, tokens, and private key blocks using regex signatures and Shannon entropy detection—automatically redacting sensitive matches before returning findings to the AI context.
* **`.gitignore` Coverage Audit (`audit_gitignore_security`):** Detects unignored sensitive files (`.env`, `.pem`, `.key`, SQLite `.db` files, credentials) that are at risk of being committed.
* **Live CVE Dependency Audit (`audit_dependencies_cve`):** Queries the [OSV.dev](https://osv.dev) vulnerability database against pinned packages in `requirements.txt` and `package.json`.
* **Security Guardrails & Audit Trail (`security.py`):**
  * Enforces path sandboxing (blocking traversal outside your home directory and protecting `~/.ssh`, `~/.aws`, `~/.gnupg`, and `~/.kube`).
  * Supports per-repository policy overrides via `.sec-audit.json`.
  * Logs every scan and policy block to a local SQLite database (`view_security_audit_log`).

## Project Structure

* `security_auditor.py` — Main MCP server exposing security tools and the `pre_commit_audit` prompt workflow.
* `security.py` — Core security module handling path validation, secret/PII redaction, policy loading, and SQLite audit logging.

## Quick Start

### 1. Install Dependencies
Requires Python 3.10+ and the MCP Python SDK v2:
```bash
python -m venv .venv
source .venv/bin/activate
pip install "mcp[cli]>=2.0.0"
```

### 2. Connect to VS Code
Add the server to your `.mcp.json` or `~/.copilot/mcp-config.json`:
```json
{
  "mcpServers": {
    "security-auditor": {
      "type": "stdio",
      "command": "/path/to/your/.venv/bin/python",
      "args": ["/path/to/Security-Auditor-MCP/security_auditor.py"],
      "tools": ["*"]
    }
  }
}
```

### 3. Example Prompts
In VS Code Copilot Chat (**Agent** mode), ask:
* *"Run a full pre-commit security audit on `/path/to/my-project`."*
* *"Scan this repository for hardcoded secrets or high-entropy tokens."*
* *"Check `requirements.txt` and `package.json` for known CVEs."*
