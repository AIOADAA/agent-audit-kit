# agent-audit-kit

Zero-dependency **AI Agent & MCP Security Audit CLI & Report Generator** (`agent_audit_pro.py`) built for pre-deployment security assessments and CI gates.

## Features
- **Static Workspace & Skill Audit:** Detects prompt-injection override phrases, hardcoded credentials, remote shell execution (`curl | sh`), `shell=True` / `eval()`, invisible Unicode (`Cf`/bidi) spoofing, exfiltration webhooks, unsafe deserializers, path traversal/UNC paths, and sensitive credential-store references.
- **MCP Configuration & HTTP/SSE Audit (`v2.2.0`):** Checks both `mcpServers` and `servers` across multiple config files for stdio policy proxy wrapping (`mcp-runtime-guard`), unpinned `npx`/`uvx`, plain non-loopback `http://`, IMDS/SSRF (decimal, octal, IPv4-mapped IPv6 bypasses), hardcoded header/env/query credentials vs `${ENV_VAR}`, wildcard `0.0.0.0`/`::` binds, missing `timeout`/`maxRetries`, and cross-client server name shadowing.
- **Clean-Room Virtual Archive Containment (`v2.2.0`):** `aak_virtual_inventory.py` adds component trie casefold collision checks, symlink `ELOOP`/escape guards, work budgets, reserved Windows device checks (`COM`/`LPT`), and config overlay/pin verification mapped to OWASP Agentic Top 10 (`ASI01–ASI10`).
- **Non-Destructive `--fix-preview`:** Generates redacted hardened JSON templates and unified diff previews without modifying live configuration files on disk.
- **Automatic Secret Redaction:** Masks secret values before writing HTML, JSON, SARIF 2.1.0, or diff output so client audit reports never leak credentials.
- **Verified:** **`178 passed · Ruff 0 · Python 3.11+ stdlib only`**.
- **Executive Print-to-PDF HTML Report:** Outputs Risk Score (`0–100`), Risk Grade (`A`–`F`), P0 remediation checklist, OWASP LLM/MCP + CWE mappings, and `@media print` styling for 1-click PDF export.

## Usage
```powershell
python agent_audit_pro.py `
  --workspace C:\path\to\agent-repo `
  --mcp-config C:\path\to\mcp_config.json `
  --client "Acme AI Labs" `
  --out audit_report.html `
  --json audit_report.json
```

## License
MIT · Built by `dohyeon2233` (Chosun University · Dept. of Information Security)
