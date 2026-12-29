# agent-audit-kit v2.3.0

Zero-dependency **AI Agent & MCP Security Audit CLI & Report Generator** (`agent_audit_pro.py`) built for pre-deployment security assessments and CI gates.

## Features
- **Static Workspace & Skill Audit:** Detects prompt-injection override phrases, hardcoded credentials, remote shell execution (`curl | sh`), `shell=True` / `eval()`, invisible Unicode (`Cf`/bidi) spoofing, exfiltration webhooks, unsafe deserializers, path traversal/UNC paths, and sensitive credential-store references.
- **MCP Configuration & HTTP/SSE Audit:** Checks `mcpServers` and `servers` across multiple config files for stdio proxy wrapping (`mcp-runtime-guard`), unpinned `npx`/`uvx`, plain non-loopback HTTP, IMDS/SSRF, literal credentials, wildcard binds, missing `timeout`/`maxRetries`, and cross-client server name shadowing. Metadata checks include `metadata.goog` and `169.254.170.2` over both HTTP and HTTPS.
- **Virtual Archive Containment:** The wheel includes `aak_virtual_inventory` for casefold collision checks, symlink loop and escape guards, work budgets, reserved Windows device checks, and config overlay/pin verification.
- **Non-Destructive `--fix-preview`:** Generates redacted hardened JSON templates and unified diff previews without modifying live configuration files on disk.
- **Automatic Secret Redaction:** Masks secret values before writing HTML, JSON, SARIF 2.1.0, or diff output so client audit reports never leak credentials.
- **Runtime:** Python 3.11+ standard library only. Installing the wheel provides the `agent-audit-pro` command.
- **Executive Print-to-PDF HTML Report:** Outputs Risk Score (`0–100`), Risk Grade (`A`–`F`), P0 remediation checklist, OWASP LLM/MCP + CWE mappings, and `@media print` styling for 1-click PDF export.

## Usage
`--workspace` scans files for text patterns. Structural MCP checks require an explicit `--mcp-config` for each file, including `.mcp.json`, `.vscode/mcp.json`, and `.cursor/mcp.json`. Without one, `scan_metadata.mcp_structural_check` is `SKIP`. Explicit configuration and baseline paths may be outside the workspace.

```powershell
python agent_audit_pro.py `
  --workspace C:\path\to\agent-repo `
  --mcp-config C:\path\to\mcp_config.json `
  --probe-sandbox `
  --client "Acme AI Labs" `
  --out audit_report.html `
  --json audit_report.json
```

`--probe-sandbox` runs offline policy checks on the same validated documents. `scan_metadata.probe_coverage` records target and performed server counts per file and root. Empty roots return `SKIP`. No server process starts.

`--baseline` accepts a UTF-8 JSON report up to 4 MiB with a `findings` array of objects, unique keys, finite numbers, and nesting depth at most 64. Invalid input leaves the comparison unavailable. HTML keeps scan warnings visible alongside the comparison. Unreadable directories make coverage incomplete and cause exit code 2 when `--fail-on` is set to a severity.

Severity KPIs and the risk score include all detected hits, even when detail limits apply. The findings table, ASI breakdown, JSON `severity_counts`, and baseline comparison use retained details. See `scan_metadata.aggregate_severity_counts` for full counts.

## License
MIT · Built by `dohyeon2233` (Chosun University · Dept. of Information Security)
