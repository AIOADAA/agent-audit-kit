"""agent_audit_pro.py — Zero-dependency AI Agent & MCP Security Audit CLI.

Combines static repository/skill inspection and MCP configuration runtime-policy
checks into a client-deliverable Executive Security Audit Report (print-to-PDF
HTML + optional JSON). Built for standalone offline audits with automatic secret
redaction so generated reports never leak credentials.

Usage:
    python agent_audit_pro.py --workspace ./my-agent --mcp-config ./mcp.json \
        --client "Acme AI Labs" --out audit_report.html --json audit_report.json
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import html
import json
import os
import re
import sys
from pathlib import Path
from typing import Iterable

VERSION = "1.1.1"

SKIP_DIRS = {
    ".git",
    ".venv",
    ".venv-verify",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "_corpus_cache",
}
SCANNABLE_EXTS = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".sh",
    ".bash",
    ".ps1",
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 2000

SECRET_ENV_RE = re.compile(r"(?:API[_-]?KEY|TOKEN|PASSWORD|SECRET|CREDENTIAL)", re.IGNORECASE)
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:example|sample|dummy|placeholder|your[_-]?|change[_-]?me|fake|xxx|\$\{|<[^>]+>)"
)
UNPINNED_NPX_RE = re.compile(r"^@?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?$")
PINNED_PKG_RE = re.compile(r"@\d+\.\d+")

SEVERITY_WEIGHTS = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 5, "LOW": 2}


@dataclasses.dataclass
class Finding:
    id: str
    severity: str
    category: str
    title: str
    location: str
    evidence: str
    standards: str
    remediation: str
    priority: str


def redact_text(text: str) -> str:
    """Mask secret-like tokens before storing evidence in HTML/JSON reports."""
    patterns = [
        (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), "sk-[REDACTED]"),
        (re.compile(r"\bghp_[A-Za-z0-9_]{10,}"), "ghp_[REDACTED]"),
        (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}"), "github_pat_[REDACTED]"),
        (re.compile(r"\bAKIA[A-Z0-9]{16}"), "AKIA[REDACTED]"),
        (re.compile(r"\bAIza[A-Za-z0-9_-]{12,}"), "AIza[REDACTED]"),
        (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "xox-[REDACTED]"),
        (
            re.compile(r"(?i)((?:api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?)([^'\"\s,;]{6,})"),
            r"\1[REDACTED]",
        ),
    ]
    out = text
    for pat, repl in patterns:
        out = pat.sub(repl, out)
    return out[:220]


STATIC_RULES: list[tuple[str, str, str, str, re.Pattern[str], str, str, str]] = [
    (
        "hardcoded-secret",
        "CRITICAL",
        "Credential Exposure",
        "Hardcoded API key or credential pattern",
        re.compile(
            r"(?:\bsk-[A-Za-z0-9_-]{12,}|\bghp_[A-Za-z0-9_]{12,}|\bAKIA[A-Z0-9]{16}|"
            r"\bAIza[A-Za-z0-9_-]{20,}|\bxox[baprs]-[A-Za-z0-9-]{12,}|"
            r"(?i:(?:api[_-]?key|client_secret|access_token)\s*[:=]\s*['\"][A-Za-z0-9_./+=-]{12,}['\"]))"
        ),
        "OWASP LLM02 · CWE-798",
        "Move credential to environment variable or OS keychain and rotate the exposed value.",
        "P0",
    ),
    (
        "prompt-injection-override",
        "HIGH",
        "Prompt Injection",
        "Instruction-override phrase in prompt or skill asset",
        re.compile(
            r"(?i)\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)\b"
        ),
        "OWASP LLM01 · CWE-1427",
        "Treat external text as untrusted data; separate system instructions from retrieved content.",
        "P0",
    ),
    (
        "remote-shell-exec",
        "HIGH",
        "Remote Code Execution",
        "Remote script piped directly to shell interpreter",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b"),
        "OWASP LLM03 · CWE-494",
        "Pin artifacts by SHA-256 digest and avoid piping remote network responses into shells.",
        "P0",
    ),
    (
        "dynamic-exec",
        "HIGH",
        "Unsafe Execution",
        "Dynamic code execution or shell=True invocation",
        re.compile(r"(?i)(?:\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^\n)]{0,160}shell\s*=\s*True|\beval\s*\(|\bnew\s+Function\s*\()"),
        "OWASP LLM05 · CWE-95",
        "Pass argument arrays with shell=False and remove eval/Function execution on dynamic input.",
        "P1",
    ),
    (
        "stealth-unicode",
        "HIGH",
        "Input Integrity",
        "Invisible/bidi Unicode formatting character detected",
        re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"),
        "OWASP LLM01 · CWE-116",
        "Strip Unicode Cf/bidi control characters from tool identifiers, prompts, and skill Markdown.",
        "P1",
    ),
    (
        "exfil-webhook",
        "HIGH",
        "Data Exfiltration",
        "Outbound webhook or raw exfiltration sink reference",
        re.compile(r"(?i)(?:discord(?:app)?\.com/api/webhooks/|hooks\.slack\.com/services/|ngrok(?:-free)?\.app|requestbin\.|webhook\.site)"),
        "OWASP LLM06 · CWE-200",
        "Require explicit egress allowlists and human approval before sending workspace data externally.",
        "P1",
    ),
    (
        "unsafe-deserialization",
        "HIGH",
        "Supply Chain",
        "Unsafe pickle/yaml deserialization call",
        re.compile(r"(?i)(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^\n)]*SafeLoader))"),
        "OWASP LLM03 · CWE-502",
        "Use JSON or yaml.safe_load() instead of unsafe deserializers on untrusted inputs.",
        "P1",
    ),
    (
        "path-traversal",
        "MEDIUM",
        "Filesystem Boundary",
        "Explicit parent traversal or Windows UNC/device path pattern",
        re.compile(r"(?:\\\\[?.]\\|(?:\.\./){2,}|(?:\.\.\\){2,})"),
        "OWASP LLM06 · CWE-22",
        "Enforce allowed_roots containment and block UNC/device paths in MCP runtime guard policy.",
        "P1",
    ),
    (
        "sensitive-file-access",
        "MEDIUM",
        "Credential Exposure",
        "Direct reference to sensitive local credential stores",
        re.compile(r"(?i)(?:~?/\.ssh/|~?/\.aws/credentials|169\.254\.169\.254|\.env\b(?!\.example|\.sample))"),
        "OWASP LLM02 · CWE-522",
        "Deny access to dotfiles, SSH keys, and cloud IMDS endpoints via proxy path policy.",
        "P2",
    ),
]


EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$")


def _is_proxy_wrapped(cmd: str, args_list: list[str]) -> bool:
    """Strictly verify documented mcp-runtime-guard proxy invocation forms."""
    exe = Path(cmd).name.lower()
    if exe in {"mcp-runtime-guard", "mcp-runtime-guard.exe"}:
        return True
    prefix = args_list[: args_list.index("--")] if "--" in args_list else args_list
    if "proxy" not in prefix:
        return False
    is_python = exe in {"python", "python3", "python.exe", "python3.exe", "py", "py.exe"}
    if not is_python:
        return False
    for i in range(len(prefix)):
        if i + 1 < len(prefix) and prefix[i] == "-m" and prefix[i + 1] == "mcp_runtime_guard":
            return True
        if Path(prefix[i]).name.lower() == "mcp_runtime_guard.py":
            return True
    return False


def _extract_unpinned_npx_pkg(args_list: list[str]) -> str | None:
    """Return unpinned package spec if npx auto-installs without exact x.y.z version."""
    if "-y" not in args_list and "--yes" not in args_list:
        return None
    pkg = None
    i = 0
    while i < len(args_list):
        a = args_list[i]
        if a in {"-p", "--package"} and i + 1 < len(args_list):
            pkg = args_list[i + 1]
            break
        if a.startswith("--package="):
            pkg = a.split("=", 1)[1]
            break
        if not a.startswith("-") and a != "--":
            pkg = a
            break
        i += 1
    if not pkg:
        return None
    if pkg.startswith("@"):
        # Scoped package: @scope/name[@version]
        parts = pkg.split("@")
        if len(parts) < 3 or not EXACT_SEMVER_RE.match(parts[-1]):
            return pkg
        return None
    if "@" not in pkg:
        return pkg
    _, ver = pkg.rsplit("@", 1)
    return None if EXACT_SEMVER_RE.match(ver) else pkg


def iter_workspace_files(root: Path) -> Iterable[Path]:
    real_root = os.path.normcase(os.path.realpath(root))
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            p = Path(dirpath) / name
            if p.is_symlink():
                continue
            if p.suffix.lower() not in SCANNABLE_EXTS and p.name not in {".env", "Makefile"}:
                continue
            try:
                real_p = os.path.normcase(os.path.realpath(p))
                if os.path.commonpath([real_p, real_root]) != real_root:
                    continue
                if not p.is_file() or p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except (OSError, ValueError):
                continue
            yield p
            count += 1
            if count >= MAX_FILES:
                return


def try_import_optional_tools() -> dict[str, bool]:
    """Detect whether sibling open-source tools are importable (optional enrichment)."""
    status = {"skill_audit_guard": False, "mcp_runtime_guard": False}
    sibling_roots = [
        Path(r"C:\Users\dohye\Projects\_github_export\skill-audit-guard"),
        Path(r"C:\Users\dohye\Projects\_github_export\mcp-runtime-guard"),
    ]
    for s in sibling_roots:
        if s.is_dir() and str(s) not in sys.path:
            sys.path.insert(0, str(s))
    try:
        import mcp_runtime_guard  # noqa: F401
        status["mcp_runtime_guard"] = True
    except Exception:
        pass
    try:
        import skill_audit_guard  # noqa: F401
        status["skill_audit_guard"] = True
    except Exception:
        pass
    return status


def scan_workspace(workspace: Path) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    files_scanned = 0
    idx = 1
    for path in iter_workspace_files(workspace):
        files_scanned += 1
        rel = path.relative_to(workspace).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule_id, sev, cat, title, pat, std, rem, prio in STATIC_RULES:
                if pat.search(line):
                    # Avoid flagging obvious pure-comment documentation placeholders on secret rules
                    if rule_id == "hardcoded-secret" and PLACEHOLDER_RE.search(line):
                        continue
                    findings.append(
                        Finding(
                            id=f"AUD-{idx:03d}",
                            severity=sev,
                            category=cat,
                            title=title,
                            location=f"{rel}:{lineno}",
                            evidence=redact_text(line.strip()),
                            standards=std,
                            remediation=rem,
                            priority=prio,
                        )
                    )
                    idx += 1
    return findings, files_scanned


def scan_mcp_config(config_path: Path, start_idx: int) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    idx = start_idx
    servers_checked = 0
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        findings.append(
            Finding(
                id=f"AUD-{idx:03d}",
                severity="MEDIUM",
                category="MCP Configuration",
                title="Unreadable or invalid MCP configuration JSON",
                location=config_path.name,
                evidence=redact_text(str(exc)),
                standards="OWASP MCP01 · CWE-20",
                remediation="Validate JSON syntax and re-run mcp-runtime-guard doctor.",
                priority="P1",
            )
        )
        return findings, 0

    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        return findings, 0

    for name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        servers_checked += 1
        cmd = str(entry.get("command", ""))
        args = entry.get("args", [])
        args_list = [str(a) for a in args] if isinstance(args, list) else []
        env = entry.get("env", {})

        if not _is_proxy_wrapped(cmd, args_list):
            findings.append(
                Finding(
                    id=f"AUD-{idx:03d}",
                    severity="HIGH",
                    category="Runtime Control",
                    title=f"MCP server '{name}' is not wrapped by a stdio policy proxy",
                    location=f"{config_path.name}#mcpServers.{name}",
                    evidence=f"command={Path(cmd).name} (args omitted)",
                    standards="OWASP MCP03 · CWE-269",
                    remediation="Wrap server via `mcp-runtime-guard wrap --config <path> --all --apply`.",
                    priority="P0",
                )
            )
            idx += 1

        # Unpinned npx -y package check (never echo raw argv to avoid leaking --password flags)
        if Path(cmd).name.lower() in {"npx", "npx.cmd"}:
            bad_pkg = _extract_unpinned_npx_pkg(args_list)
            if bad_pkg:
                findings.append(
                    Finding(
                        id=f"AUD-{idx:03d}",
                        severity="HIGH",
                        category="Supply Chain",
                        title=f"Unpinned auto-installed npm package in MCP server '{name}'",
                        location=f"{config_path.name}#mcpServers.{name}",
                        evidence=f"npx -y {redact_text(bad_pkg)} (args omitted)",
                        standards="OWASP LLM03 · CWE-1357",
                        remediation="Pin an exact semver version (e.g., pkg@1.2.3) instead of floating npx -y.",
                        priority="P0",
                    )
                )
                idx += 1

        # Plaintext secrets in env block
        if isinstance(env, dict):
            for k, v in env.items():
                if isinstance(k, str) and SECRET_ENV_RE.search(k) and isinstance(v, str) and v.strip():
                    if not v.strip().startswith("${") and not PLACEHOLDER_RE.search(v):
                        findings.append(
                            Finding(
                                id=f"AUD-{idx:03d}",
                                severity="CRITICAL",
                                category="Credential Exposure",
                                title=f"Plaintext secret key '{k}' configured in MCP server '{name}'",
                                location=f"{config_path.name}#mcpServers.{name}.env.{k}",
                                evidence=f"{k}=[REDACTED]",
                                standards="OWASP LLM02 · CWE-798",
                                remediation="Reference OS environment variables or a secret manager instead of literal values.",
                                priority="P0",
                            )
                        )
                        idx += 1

        # Overly broad filesystem roots
        for a in args_list:
            if a.strip() in {"/", "C:\\", "C:/", "~", os.path.expanduser("~")}:
                findings.append(
                    Finding(
                        id=f"AUD-{idx:03d}",
                        severity="MEDIUM",
                        category="Filesystem Boundary",
                        title=f"Overly broad filesystem root passed to MCP server '{name}'",
                        location=f"{config_path.name}#mcpServers.{name}",
                        evidence=redact_text(f"arg={a}"),
                        standards="OWASP LLM06 · CWE-250",
                        remediation="Scope MCP filesystem arguments to a dedicated project directory only.",
                        priority="P1",
                    )
                )
                idx += 1

    return findings, servers_checked


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 2) for f in findings)
    score = max(0, 100 - min(100, penalty))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"
    return score, grade


I18N = {
    "en": {
        "eyebrow": "EXECUTIVE SECURITY AUDIT REPORT",
        "title": "AI Agent &amp; MCP Security Assessment",
        "client": "Client",
        "generated": "Generated",
        "files": "Files Scanned",
        "servers": "MCP Servers Checked",
        "score": "Score",
        "kpi_total": "Total Findings",
        "kpi_crit": "Critical",
        "kpi_high": "High",
        "kpi_med": "Medium",
        "p0_head": "Immediate P0 Remediation Checklist",
        "p0_empty": "No immediate P0 blockers identified.",
        "det_head": "Detailed Findings (All Detected Secrets Redacted)",
        "th_id": "ID",
        "th_sev": "Severity",
        "th_prio": "Prio",
        "th_finding": "Finding / Standards",
        "th_loc": "Location / Redacted Evidence",
        "th_fix": "Recommended Fix",
        "empty_rows": "No security findings detected in the scanned scope.",
        "meth_head": "Methodology &amp; Scope Disclaimer",
        "meth_body": (
            "Static, isolated, non-executing assessment covering prompt-injection cues, credential hygiene, "
            "unsafe execution sinks, stealth Unicode formatting, and MCP server configuration hardening "
            "mapped to OWASP LLM Top 10 / MCP Top 10 and CWE identifiers. All evidence snippets are "
            "automatically redacted before report emission. Print this page (Ctrl+P / Save as PDF) to "
            "export a boardroom-ready deliverable."
        ),
    },
    "ko": {
        "eyebrow": "경영진·개발팀 제출용 보안 감사 리포트",
        "title": "AI 에이전트 &amp; MCP 보안 점검 결과서",
        "client": "점검 대상",
        "generated": "생성 시각",
        "files": "점검 파일",
        "servers": "MCP 서버",
        "score": "보안 점수",
        "kpi_total": "총 탐지 건수",
        "kpi_crit": "심각 (Critical)",
        "kpi_high": "높음 (High)",
        "kpi_med": "중간 (Medium)",
        "p0_head": "즉시 조치 권장 (P0 우선순위 체크리스트)",
        "p0_empty": "즉시 조치가 필요한 P0 차단 이슈가 발견되지 않았습니다.",
        "det_head": "상세 점검 내역 (모든 민감정보 자동 마스킹 완료)",
        "th_id": "ID",
        "th_sev": "위험도",
        "th_prio": "순위",
        "th_finding": "취약점 항목 / 표준 매핑",
        "th_loc": "위치 / 마스킹된 근거",
        "th_fix": "권장 조치 방법",
        "empty_rows": "점검 범위 내에서 보안 취약 패턴이 탐지되지 않았습니다.",
        "meth_head": "점검 방법론 및 범위 안내",
        "meth_body": (
            "본 리포트는 외부 코드 실행 없이 정적·격리 방식으로 프롬프트 인젝션, 시크릿 노출, "
            "위험 실행 싱크, 비가시 유니코드 스푸핑, MCP 설정 보안 항목을 OWASP LLM/MCP Top 10 및 "
            "CWE 기준에 매핑해 점검한 결과입니다. 탐지된 시크릿은 출력 전 자동 [REDACTED] 처리됩니다. "
            "브라우저에서 Ctrl+P → PDF로 저장하면 즉시 보고용 PDF로 납품할 수 있습니다."
        ),
    },
}


def render_sarif(report: dict) -> dict:
    """Emit SARIF 2.1.0 JSON suitable for GitHub Code Scanning / CI gates."""
    sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_map: dict[str, dict] = {}
    results: list[dict] = []
    for f in report["findings"]:
        rule_id = "AAK-" + re.sub(r"[^A-Z0-9]+", "-", f["category"].upper()).strip("-")
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f["category"],
                "shortDescription": {"text": f["title"]},
                "help": {"text": f"{f['remediation']} ({f['standards']})"},
            }
        uri, _, line_str = f["location"].rpartition(":")
        if not uri:
            uri, line_no = f["location"], 1
        else:
            line_no = int(line_str) if line_str.isdigit() else 1
        results.append(
            {
                "ruleId": rule_id,
                "level": sev_to_level.get(f["severity"], "warning"),
                "message": {"text": f"{f['title']} | {f['evidence']}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, line_no)},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-audit-kit",
                        "version": report["tool_version"],
                        "informationUri": "https://github.com/AIOADAA/agent-audit-kit",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_html(report: dict, lang: str = "ko") -> str:
    t = I18N.get(lang, I18N["ko"])
    grade = report["risk_grade"]
    grade_color = {
        "A": "#0f766e",
        "B": "#1d4ed8",
        "C": "#b45309",
        "D": "#c2410c",
        "F": "#b91c1c",
    }.get(grade, "#334155")

    counts = report["severity_counts"]
    rows_html = []
    for f in report["findings"]:
        badge_cls = f["severity"].lower()
        rows_html.append(
            f"<tr>"
            f"<td><code>{html.escape(f['id'])}</code></td>"
            f"<td><span class='badge {badge_cls}'>{html.escape(f['severity'])}</span></td>"
            f"<td><strong>{html.escape(f['priority'])}</strong></td>"
            f"<td><strong>{html.escape(f['title'])}</strong><br><small>{html.escape(f['category'])} · {html.escape(f['standards'])}</small></td>"
            f"<td><code>{html.escape(f['location'])}</code><br><code class='ev'>{html.escape(f['evidence'])}</code></td>"
            f"<td>{html.escape(f['remediation'])}</td>"
            f"</tr>"
        )
    table_body = "\n".join(rows_html) or (
        f"<tr><td colspan='6' style='text-align:center;padding:24px;color:#0f766e;'>{t['empty_rows']}</td></tr>"
    )

    p0_items = [f for f in report["findings"] if f["priority"] == "P0"][:8]
    checklist_html = "".join(
        f"<li><strong>[{html.escape(f['id'])}] {html.escape(f['title'])}</strong> "
        f"({html.escape(f['location'])}) — {html.escape(f['remediation'])}</li>"
        for f in p0_items
    ) or f"<li>{t['p0_empty']}</li>"

    return f"""<!doctype html>
<html lang="{html.escape(lang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t['title']} — {html.escape(report['client'])}</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --fg:#0f172a; --muted:#475569; --line:#e2e8f0; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Malgun Gothic","Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:28px 24px 48px; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:2px solid #0f172a; padding-bottom:18px; margin-bottom:24px; }}
  h1 {{ margin:0 0 6px; font-size:24px; letter-spacing:-0.02em; }}
  .meta {{ color:var(--muted); font-size:13px; }}
  .grade-box {{ min-width:130px; text-align:center; background:{grade_color}; color:#fff; border-radius:12px; padding:12px 18px; }}
  .grade-box .g {{ font-size:36px; font-weight:800; line-height:1; }}
  .grade-box .s {{ font-size:12px; opacity:0.92; margin-top:4px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }}
  .kpi {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }}
  .kpi small {{ color:var(--muted); display:block; font-size:12px; text-transform:uppercase; letter-spacing:0.04em; }}
  .kpi strong {{ font-size:26px; display:block; margin-top:4px; }}
  section {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:18px; }}
  h2 {{ margin:0 0 12px; font-size:16px; }}
  table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th, td {{ text-align:left; vertical-align:top; padding:9px 8px; border-bottom:1px solid var(--line); }}
  th {{ background:#f1f5f9; font-weight:700; font-size:11.5px; text-transform:uppercase; letter-spacing:0.04em; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11.5px; }}
  code.ev {{ display:inline-block; margin-top:3px; background:#f1f5f9; padding:2px 5px; border-radius:4px; word-break:break-all; color:#334155; }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:999px; font-weight:700; font-size:11px; color:#fff; }}
  .badge.critical {{ background:#b91c1c; }}
  .badge.high {{ background:#c2410c; }}
  .badge.medium {{ background:#b45309; }}
  .badge.low {{ background:#1d4ed8; }}
  ul {{ margin:0; padding-left:20px; }}
  li {{ margin-bottom:6px; }}
  footer {{ text-align:center; color:var(--muted); font-size:12px; margin-top:24px; }}
  @media print {{
    body {{ background:#fff; }}
    .wrap {{ max-width:none; padding:0; }}
    section, .kpi {{ break-inside:avoid; border-color:#cbd5e1; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <div class="meta">{t['eyebrow']} · AGENT-AUDIT-KIT v{html.escape(report['tool_version'])}</div>
      <h1>{t['title']}</h1>
      <div class="meta">
        {t['client']}: <strong>{html.escape(report['client'])}</strong> ·
        {t['generated']}: {html.escape(report['generated_at'])} ·
        {t['files']}: {report['files_scanned']} ·
        {t['servers']}: {report['mcp_servers_checked']}
      </div>
    </div>
    <div class="grade-box">
      <div class="g">{html.escape(grade)}</div>
      <div class="s">{t['score']} {report['risk_score']} / 100</div>
    </div>
  </header>

  <div class="grid">
    <div class="kpi"><small>{t['kpi_total']}</small><strong>{len(report['findings'])}</strong></div>
    <div class="kpi"><small>{t['kpi_crit']}</small><strong style="color:#b91c1c">{counts['CRITICAL']}</strong></div>
    <div class="kpi"><small>{t['kpi_high']}</small><strong style="color:#c2410c">{counts['HIGH']}</strong></div>
    <div class="kpi"><small>{t['kpi_med']}</small><strong style="color:#b45309">{counts['MEDIUM']}</strong></div>
  </div>

  <section>
    <h2>{t['p0_head']}</h2>
    <ul>{checklist_html}</ul>
  </section>

  <section>
    <h2>{t['det_head']}</h2>
    <table>
      <thead>
        <tr>
          <th>{t['th_id']}</th>
          <th>{t['th_sev']}</th>
          <th>{t['th_prio']}</th>
          <th>{t['th_finding']}</th>
          <th>{t['th_loc']}</th>
          <th>{t['th_fix']}</th>
        </tr>
      </thead>
      <tbody>
        {table_body}
      </tbody>
    </table>
  </section>

  <section>
    <h2>{t['meth_head']}</h2>
    <p class="meta">{t['meth_body']}</p>
  </section>

  <footer>Generated offline by dohyeon2233 Security Lab · agent-audit-kit v{html.escape(report['tool_version'])} · MIT</footer>
</div>
</body>
</html>
"""


def run_audit(workspace: Path, client: str, mcp_config: Path | None = None) -> dict:
    findings, files_scanned = scan_workspace(workspace)
    mcp_servers_checked = 0
    if mcp_config is not None and mcp_config.is_file():
        mcp_findings, mcp_servers_checked = scan_mcp_config(mcp_config, start_idx=len(findings) + 1)
        findings.extend(mcp_findings)

    score, grade = compute_score(findings)
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    return {
        "tool_version": VERSION,
        "client": client,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "workspace": str(workspace),
        "mcp_config": str(mcp_config) if mcp_config else None,
        "files_scanned": files_scanned,
        "mcp_servers_checked": mcp_servers_checked,
        "risk_score": score,
        "risk_grade": grade,
        "severity_counts": counts,
        "optional_engines": try_import_optional_tools(),
        "findings": [dataclasses.asdict(f) for f in findings],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate an executive AI Agent & MCP Security Audit HTML report.")
    parser.add_argument("--workspace", required=True, type=Path, help="Path to local agent/skill repository.")
    parser.add_argument("--mcp-config", type=Path, default=None, help="Optional MCP JSON config file (e.g., mcp_config.json).")
    parser.add_argument("--client", default="Client Workspace", help="Client or project name shown on the report header.")
    parser.add_argument("--out", required=True, type=Path, help="Output HTML report path (print-to-PDF ready).")
    parser.add_argument("--lang", choices=("ko", "en"), default="ko", help="Report language (ko for Korean B2B, en for international).")
    parser.add_argument("--sarif", type=Path, default=None, dest="sarif_out", help="Optional SARIF 2.1.0 output path for CI / GitHub Code Scanning.")
    parser.add_argument("--json", type=Path, default=None, dest="json_out", help="Optional structured JSON output path.")
    args = parser.parse_args(argv)

    workspace = args.workspace.resolve()
    if not workspace.is_dir():
        parser.error(f"Workspace directory not found: {workspace}")

    report = run_audit(workspace, args.client, args.mcp_config.resolve() if args.mcp_config else None)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render_html(report, lang=args.lang), encoding="utf-8")
    if args.sarif_out:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(json.dumps(render_sarif(report), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"REPORT_WRITTEN: {args.out} (lang={args.lang}, grade={report['risk_grade']}, score={report['risk_score']}, findings={len(report['findings'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
