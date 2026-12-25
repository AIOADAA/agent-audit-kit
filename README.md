# agent-audit-kit

Zero-dependency **AI Agent & MCP Security Audit Report Generator** (`agent_audit_pro.py`) built for B2B security assessments (Wishket / Kmong / Gumroad) and internal pre-deployment gates.

## Features
- **Static Workspace & Skill Audit:** Detects prompt-injection override phrases, hardcoded credentials, remote shell execution (`curl | sh`), `shell=True` / `eval()`, invisible Unicode (`Cf`/bidi) spoofing, exfiltration webhooks, unsafe deserializers, path traversal/UNC paths, and sensitive credential-store references.
- **MCP Configuration Audit (`mcp_config.json`):** Checks whether servers are wrapped by a stdio policy proxy (`mcp-runtime-guard`), flags floating `npx -y` installs, catches plaintext secret environment keys, and warns on overly broad filesystem roots (`/`, `C:\`, `~`).
- **Automatic Secret Redaction:** Masks secret values before writing HTML or JSON output so client audit reports never leak credentials.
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
