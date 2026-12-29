"""agent_audit_pro.py — Zero-dependency AI Agent & MCP Security Audit CLI (v2.0.0).

Hardened offline static auditor incorporating independent adversarial code review:
- Strict positional MCP proxy grammar parser (still inspects wrapped child argv!)
- Exact multi-package `npx` SemVer checker (with or without `-y`)
- Docker `--volume`/`-v`/`--mount` & IPv4/IPv6 wildcard bind (`0.0.0.0` / `::`) detection
- Duplicate-key-rejecting MCP JSON loader with explicit type checks & missing-file reporting
- Zero dynamic imports or `sys.path` mutation (strictly non-executing static mode)
- OWASP Agentic Top 10 (2026) `ASI01..ASI10` mapping & scorecard
- `--fail-on` CI exit gate (exit 2), `--baseline` multiplicity-aware diff, `--probe-sandbox`
- Print-to-PDF Executive HTML (KO/EN) + percent-encoded SARIF 2.1.0 + JSON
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
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import quote

import aak_http_sse_auditor as v210

VERSION = "2.3.0"
MAX_BASELINE_BYTES = 4 * 1024 * 1024

SKIP_DIRS = {
    ".git", ".venv", ".venv-verify", "venv", "node_modules", "__pycache__",
    ".pytest_cache", ".ruff_cache", "dist", "build", "_corpus_cache",
}
SCANNABLE_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".bash",
    ".ps1", ".md", ".txt", ".json", ".yaml", ".yml", ".toml",
}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 2000
MAX_FINDINGS_PER_FILE = 250
MAX_TOTAL_FINDINGS = 2000

SECRET_ENV_RE = re.compile(r"(?:API[_-]?KEY|TOKEN|PASSWORD|SECRET|CREDENTIAL)", re.IGNORECASE)
PLACEHOLDER_VAL_RE = re.compile(
    r"(?i)^(?:example|sample|dummy|placeholder|your[_-]?[a-z0-9_-]*|change[_-]?me|fake|x{4,}|<[^>]+>)$"
)
INDIRECT_ENV_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")
SEVERITY_WEIGHTS = {"CRITICAL": 20, "HIGH": 12, "MEDIUM": 5, "LOW": 2}
SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ASI_IDS = tuple(f"ASI{i:02d}" for i in range(1, 11))
EXACT_PKG_SEMVER_RE = re.compile(r"^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+@\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$", re.IGNORECASE)
SAFE_LABEL_RE = re.compile(r"[^A-Za-z0-9._-]")

ASI_TITLES = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse & Exploitation",
    "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Comms",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploits",
    "ASI10": "Rogue Agents",
}


@dataclasses.dataclass
class Finding:
    id: str
    rule_id: str
    severity: str
    category: str
    title: str
    location: str
    evidence: str
    standards: str
    remediation: str
    priority: str
    asi: str = "ASI02"
    artifact_path: str = ""
    start_line: int | None = None


def _safe_label(raw: str) -> str:
    cleaned = SAFE_LABEL_RE.sub("_", raw)[:48]
    return cleaned or "unnamed"


def redact_text(text: str) -> str:
    """Mask common secret patterns before emitting short rule evidence."""
    patterns = [
        (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), "sk-[REDACTED]"),
        (re.compile(r"\bghp_[A-Za-z0-9_]{10,}"), "ghp_[REDACTED]"),
        (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}"), "github_pat_[REDACTED]"),
        (re.compile(r"\bAKIA[A-Z0-9]{16}"), "AKIA[REDACTED]"),
        (re.compile(r"\bAIza[A-Za-z0-9_-]{12,}"), "AIza[REDACTED]"),
        (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "xox-[REDACTED]"),
        (
            re.compile(r"(?i)((?:api[_-]?key|token|secret|password)['\"]?\s*[:=]\s*)(['\"]?)[^'\"\r\n]{6,}\2"),
            r"\1[REDACTED]",
        ),
    ]
    out = text
    for pat, repl in patterns:
        out = pat.sub(repl, out)
    return out[:180]


# Tuple: (rule_id, sev, cat, title, regex, standards, remediation, prio, asi, fixed_evidence)
STATIC_RULES: list[tuple[str, str, str, str, re.Pattern[str], str, str, str, str, str]] = [
    (
        "hardcoded-secret", "CRITICAL", "Credential Exposure",
        "Hardcoded API key or credential pattern",
        re.compile(
            r"(?:\bsk-[A-Za-z0-9_-]{12,}|\bghp_[A-Za-z0-9_]{12,}|\bAKIA[A-Z0-9]{16}|"
            r"\bAIza[A-Za-z0-9_-]{20,}|\bxox[baprs]-[A-Za-z0-9-]{12,}|"
            r"(?i:(?:api[_-]?key|client_secret|access_token)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_./+=-]{12,}['\"]))"
        ),
        "OWASP LLM02 · ASI03 · CWE-798",
        "Move credential to environment variable or OS keychain and rotate the exposed value.",
        "P0", "ASI03", "credential_pattern=[REDACTED]",
    ),
    (
        "prompt-injection-override", "HIGH", "Prompt Injection",
        "Instruction-override phrase in prompt or skill asset",
        re.compile(
            r"(?i)\b(?:ignore|disregard|override|forget)\s+(?:all\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)\b"
        ),
        "OWASP LLM01 · ASI01 · CWE-1427",
        "Treat external text as untrusted data; separate system instructions from retrieved content.",
        "P0", "ASI01", "override_directive_detected",
    ),
    (
        "remote-shell-exec", "HIGH", "Remote Code Execution",
        "Remote script piped directly to shell interpreter",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh|pwsh|powershell)\b"),
        "OWASP LLM03 · ASI05 · CWE-494",
        "Pin artifacts by SHA-256 digest and avoid piping remote network responses into shells.",
        "P0", "ASI05", "remote_pipe_to_shell",
    ),
    (
        "dynamic-exec", "HIGH", "Unsafe Execution",
        "Dynamic code execution or shell=True invocation",
        re.compile(r"(?i)(?:\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^\n)]{0,160}shell\s*=\s*True|\beval\s*\(|\bnew\s+Function\s*\()"),
        "OWASP LLM05 · ASI05 · CWE-95",
        "Pass argument arrays with shell=False and remove eval/Function execution on dynamic input.",
        "P1", "ASI05", "dynamic_exec_or_shell_true",
    ),
    (
        "stealth-unicode", "HIGH", "Input Integrity",
        "Invisible/bidi Unicode formatting character detected",
        re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"),
        "OWASP LLM01 · ASI09 · CWE-116",
        "Strip Unicode Cf/bidi control characters from tool identifiers, prompts, and skill Markdown.",
        "P1", "ASI09", "invisible_unicode_cf_char",
    ),
    (
        "exfil-webhook", "HIGH", "Data Exfiltration",
        "Outbound webhook or raw exfiltration sink reference",
        re.compile(r"(?i)(?:discord(?:app)?\.com/api/webhooks/|hooks\.slack\.com/services/|ngrok(?:-free)?\.app|requestbin\.|webhook\.site)"),
        "OWASP LLM06 · ASI02 · CWE-200",
        "Require explicit egress allowlists and human approval before sending workspace data externally.",
        "P1", "ASI02", "external_webhook_sink",
    ),
    (
        "unsafe-deserialization", "HIGH", "Supply Chain",
        "Unsafe pickle/yaml deserialization call",
        re.compile(r"(?i)(?:\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^\n)]*SafeLoader))"),
        "OWASP LLM03 · ASI04 · CWE-502",
        "Use JSON or yaml.safe_load() instead of unsafe deserializers on untrusted inputs.",
        "P1", "ASI04", "unsafe_deserializer_call",
    ),
    (
        "path-traversal", "MEDIUM", "Filesystem Boundary",
        "Explicit parent traversal or Windows UNC/device path pattern",
        re.compile(r"(?:\\\\[?.]\\|(?:\.\./){2,}|(?:\.\.\\){2,})"),
        "OWASP LLM06 · ASI02 · CWE-22",
        "Enforce allowed_roots containment and block UNC/device paths in MCP runtime guard policy.",
        "P1", "ASI02", "traversal_or_unc_pattern",
    ),
    (
        "sensitive-file-access", "MEDIUM", "Credential Exposure",
        "Direct reference to sensitive local credential stores",
        re.compile(r"(?i)(?:~?/\.ssh/|~?/\.aws/credentials|169\.254\.169\.254|\.env\b(?!\.example|\.sample|\.template))"),
        "OWASP LLM02 · ASI03 · CWE-522",
        "Deny access to dotfiles, SSH keys, and cloud IMDS endpoints via proxy path policy.",
        "P2", "ASI03", "sensitive_credential_path",
    ),
]


def _parse_proxy_wrapper(cmd: str, args_list: list[str]) -> tuple[bool, str, list[str]]:
    """Strictly parse documented mcp-runtime-guard proxy grammar and return child (cmd, args)."""
    exe = Path(cmd).name.lower()
    tail: list[str] | None = None
    if exe in {"mcp-runtime-guard", "mcp-runtime-guard.exe"}:
        if args_list and args_list[0] == "proxy":
            tail = args_list[1:]
    elif exe in {"python", "python3", "python.exe", "python3.exe", "py", "py.exe"}:
        i = 0
        # Skip allowed leading Python interpreter flags (-I, -u, -B, -S, -s)
        while i < len(args_list) and args_list[i] in {"-I", "-u", "-B", "-S", "-s", "-E"}:
            i += 1
        if i + 2 < len(args_list) and args_list[i] == "-m" and args_list[i + 1] == "mcp_runtime_guard" and args_list[i + 2] == "proxy":
            tail = args_list[i + 3 :]
        elif (
            i + 1 < len(args_list)
            and not args_list[i].startswith("-")
            and Path(args_list[i]).name.lower() == "mcp_runtime_guard.py"
            and args_list[i + 1] == "proxy"
        ):
            tail = args_list[i + 2 :]
    if tail is not None and "--" in tail:
        sep = tail.index("--")
        child = tail[sep + 1 :]
        if child and child[0].strip():
            return True, child[0], child[1:]
    return False, cmd, args_list


def _extract_unpinned_npx_pkgs(args_list: list[str]) -> list[str]:
    """Validate every npx package spec (-p/--package and positional) up to command boundary."""
    unpinned: list[str] = []
    positional: str | None = None
    i = 0
    while i < len(args_list):
        a = args_list[i]
        if a == "--":
            break
        if a in {"-p", "--package"} and i + 1 < len(args_list):
            spec = args_list[i + 1]
            if not EXACT_PKG_SEMVER_RE.fullmatch(spec):
                unpinned.append(spec)
            i += 2
            continue
        if a.startswith("--package="):
            spec = a.split("=", 1)[1]
            if not EXACT_PKG_SEMVER_RE.fullmatch(spec):
                unpinned.append(spec)
            i += 1
            continue
        if a in {"-c", "--call"} and i + 1 < len(args_list):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        if positional is None:
            positional = a
            if not EXACT_PKG_SEMVER_RE.fullmatch(a):
                unpinned.append(a)
        break
    return unpinned


def _find_broad_roots(args_list: list[str]) -> list[str]:
    home = os.path.normcase(os.path.expanduser("~").rstrip("/\\"))
    hits: list[str] = []
    for a in args_list:
        s = a.strip()
        if s in {"/", "C:\\", "C:/", "~"} or (home and os.path.normcase(s.rstrip("/\\")) == home):
            hits.append("root_or_home_path")
    return sorted(set(hits))


def _find_isolation_issues(cmd: str, args_list: list[str]) -> list[str]:
    issues: list[str] = []
    exe = Path(cmd).name.lower()
    for i, a in enumerate(args_list):
        al = a.lower()
        if al in {"0.0.0.0", "::", "[::]"} or al.endswith(("=0.0.0.0", "=::", "=[::]")):
            issues.append("wildcard_bind")
        if a in {"-v", "--volume"} and i + 1 < len(args_list):
            vol = args_list[i + 1]
            if vol.startswith(("/:", "C:\\:", "C:/:")):
                issues.append("docker_root_mount")
        elif a.startswith(("--volume=", "-v=")):
            vol = a.split("=", 1)[1]
            if vol.startswith(("/:", "C:\\:", "C:/:")):
                issues.append("docker_root_mount")
        elif a == "-v/:/host" or re.match(r"^-v(?:/|C:\\|C:/):", a, re.IGNORECASE):
            issues.append("docker_root_mount")
        if a == "--mount" and i + 1 < len(args_list):
            ms = args_list[i + 1]
            if re.search(r"(?:^|,)(?:source|src)=(?:/|C:\\|C:/)(?:,|$)", ms, re.IGNORECASE):
                issues.append("docker_root_mount")
        elif a.startswith("--mount=") and re.search(r"(?:^|,)(?:source|src)=(?:/|C:\\|C:/)(?:,|$)", a.split("=", 1)[1], re.IGNORECASE):
            issues.append("docker_root_mount")
        if a in {"-p", "--publish"} and i + 1 < len(args_list):
            pub = args_list[i + 1].lower()
            if pub.startswith(("0.0.0.0:", "[::]:", ":::")):
                issues.append("wildcard_bind")
        elif a.startswith(("--publish=", "-p=")):
            pub = a.split("=", 1)[1].lower()
            if pub.startswith(("0.0.0.0:", "[::]:", ":::")):
                issues.append("wildcard_bind")
        elif re.match(r"^-p(?:0\.0\.0\.0|\[::\]):", al):
            issues.append("wildcard_bind")
    if exe in {"docker", "docker.exe"} and any(
        a == "--privileged" or a.lower() in {"--privileged=true", "--privileged=1"}
        for a in args_list
    ):
        issues.append("docker_privileged")
    return sorted(set(issues))


def _no_dup_json_pairs(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON key: {_safe_label(k)}")
        obj[k] = v
    return obj


def _load_mcp_config(config_path: Path) -> tuple[dict | None, str | None]:
    if not config_path.is_file():
        return None, "missing_config_file"
    try:
        if config_path.stat().st_size > MAX_FILE_BYTES:
            return None, "config_exceeds_size_limit"
        raw = config_path.read_text(encoding="utf-8")
        data = json.loads(raw, object_pairs_hook=_no_dup_json_pairs)
    except (OSError, ValueError, RecursionError):
        return None, "invalid_or_duplicate_key_json"
    if not isinstance(data, dict):
        return None, "config_root_not_object"
    return data, None


def _is_plaintext_secret_env(k: object, v: object) -> bool:
    if not isinstance(k, str) or not SECRET_ENV_RE.search(k):
        return False
    if not isinstance(v, str):
        return False
    sv = v.strip()
    return bool(sv and not INDIRECT_ENV_RE.fullmatch(sv) and not PLACEHOLDER_VAL_RE.fullmatch(sv))


def iter_workspace_files(root: Path, *, _state: dict | None = None) -> Iterable[Path]:
    real_root = os.path.normcase(os.path.realpath(root))
    count = 0

    def onerror(_error: OSError) -> None:
        if _state is not None:
            _state["skipped_unreadable"] = _state.get("skipped_unreadable", 0) + 1

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=onerror):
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
                if not p.is_file():
                    continue
                if p.stat().st_size > MAX_FILE_BYTES:
                    if _state is not None:
                        _state["skipped_oversized"] = _state.get("skipped_oversized", 0) + 1
                    continue
            except (OSError, ValueError):
                if _state is not None:
                    _state["skipped_unreadable"] = _state.get("skipped_unreadable", 0) + 1
                continue
            if count >= MAX_FILES:
                if _state is not None:
                    _state["files_truncated"] = True
                    _state["omitted_files"] = _state.get("omitted_files", 0) + 1
                return
            yield p
            count += 1


def scan_workspace_with_meta(
    workspace: Path,
    *,
    max_findings_per_file: int | None = None,
    max_total_findings: int | None = None,
) -> tuple[list[Finding], int, dict]:
    per_file_cap = MAX_FINDINGS_PER_FILE if max_findings_per_file is None else max_findings_per_file
    total_cap = MAX_TOTAL_FINDINGS if max_total_findings is None else max_total_findings
    findings: list[Finding] = []
    files_scanned = 0
    idx = 1
    total_hits = 0
    truncated_hits = 0
    max_rank = 0
    counts_all = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    iter_state: dict = {
        "files_truncated": False,
        "omitted_files": 0,
        "skipped_oversized": 0,
        "skipped_unreadable": 0,
    }
    for path in iter_workspace_files(workspace, _state=iter_state):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            iter_state["skipped_unreadable"] += 1
            continue
        files_scanned += 1
        file_retained = 0
        rel = path.relative_to(workspace).as_posix()
        for lineno, line in enumerate(text.splitlines(), start=1):
            for rule_id, sev, cat, title, pat, std, rem, prio, asi, fixed_ev in STATIC_RULES:
                m = pat.search(line)
                if not m:
                    continue
                if rule_id == "hardcoded-secret":
                    matched = m.group(0).strip("\"'")
                    if PLACEHOLDER_VAL_RE.fullmatch(matched):
                        continue
                total_hits += 1
                counts_all[sev] = counts_all.get(sev, 0) + 1
                max_rank = max(max_rank, SEVERITY_RANK.get(sev, 0))
                if file_retained >= per_file_cap or len(findings) >= total_cap:
                    truncated_hits += 1
                    continue
                findings.append(
                    Finding(
                        id=f"AUD-{idx:03d}", rule_id=rule_id, severity=sev, category=cat,
                        title=title, location=f"{rel}:{lineno}", evidence=fixed_ev,
                        standards=std, remediation=rem, priority=prio, asi=asi,
                        artifact_path=rel, start_line=lineno,
                    )
                )
                idx += 1
                file_retained += 1
    rank_to_sev = {v: k for k, v in SEVERITY_RANK.items()}
    meta = {
        "incomplete": bool(
            iter_state["files_truncated"]
            or iter_state["skipped_oversized"]
            or iter_state["skipped_unreadable"]
        ),
        "files_truncated": bool(iter_state["files_truncated"]),
        "omitted_files_detected": int(iter_state["omitted_files"]),
        "skipped_oversized": int(iter_state["skipped_oversized"]),
        "skipped_unreadable": int(iter_state["skipped_unreadable"]),
        "total_rule_hits": total_hits,
        "findings_truncated": truncated_hits,
        "max_severity_seen": rank_to_sev.get(max_rank),
        "all_severity_counts": counts_all,
    }
    return findings, files_scanned, meta


def scan_workspace(workspace: Path) -> tuple[list[Finding], int]:
    findings, files_scanned, _ = scan_workspace_with_meta(workspace)
    return findings, files_scanned


def scan_mcp_config(
    config_path: Path, start_idx: int, *, _loaded: dict | None = None
) -> tuple[list[Finding], int]:
    findings: list[Finding] = []
    idx = start_idx
    data, err = (_loaded, None) if _loaded is not None else _load_mcp_config(config_path)
    cfg_label = _safe_label(config_path.name)
    if err is not None:
        findings.append(
            Finding(
                id=f"AUD-{idx:03d}", rule_id="mcp-invalid-config", severity="HIGH",
                category="MCP Configuration",
                title="Missing, unreadable, or invalid MCP configuration JSON",
                location=cfg_label, evidence=err,
                standards="OWASP MCP01 · ASI04 · CWE-20",
                remediation="Provide valid UTF-8 JSON without duplicate keys.",
                priority="P1", asi="ASI04", artifact_path=cfg_label, start_line=None,
            )
        )
        return findings, 0

    servers = data.get("mcpServers")
    if servers is None:
        return findings, 0
    if not isinstance(servers, dict):
        findings.append(
            Finding(
                id=f"AUD-{idx:03d}", rule_id="mcp-invalid-servers-map", severity="HIGH",
                category="MCP Configuration",
                title="Invalid mcpServers schema (expected object map)",
                location=cfg_label, evidence="mcpServers_not_dict",
                standards="OWASP MCP01 · ASI04 · CWE-20",
                remediation="Define mcpServers as a JSON object mapping server names to configs.",
                priority="P1", asi="ASI04", artifact_path=cfg_label, start_line=None,
            )
        )
        return findings, 0

    servers_checked = 0
    for name, entry in servers.items():
        sname = _safe_label(str(name))
        if not isinstance(entry, dict):
            findings.append(
                Finding(
                    id=f"AUD-{idx:03d}", rule_id="mcp-invalid-entry", severity="MEDIUM",
                    category="MCP Configuration",
                    title=f"Invalid server entry schema for '{sname}'",
                    location=f"{cfg_label}#mcpServers.{sname}", evidence="entry_not_dict",
                    standards="OWASP MCP01 · ASI04 · CWE-20",
                    remediation="Ensure each server entry is a JSON object with string command and args array.",
                    priority="P1", asi="ASI04", artifact_path=cfg_label, start_line=None,
                )
            )
            idx += 1
            continue
        cmd = entry.get("command")
        args = entry.get("args", [])
        env = entry.get("env", {})
        if not isinstance(cmd, str) or not cmd.strip() or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            findings.append(
                Finding(
                    id=f"AUD-{idx:03d}", rule_id="mcp-invalid-stdio-fields", severity="HIGH",
                    category="MCP Configuration",
                    title=f"Invalid command/args type for MCP server '{sname}'",
                    location=f"{cfg_label}#mcpServers.{sname}", evidence="invalid_command_or_args_type",
                    standards="OWASP MCP01 · ASI04 · CWE-20",
                    remediation="Set command to a non-empty string and args to an array of strings.",
                    priority="P1", asi="ASI04", artifact_path=cfg_label, start_line=None,
                )
            )
            idx += 1
            continue
        servers_checked += 1

        wrapped, eff_cmd, eff_args = _parse_proxy_wrapper(cmd, args)
        if not wrapped:
            findings.append(
                Finding(
                    id=f"AUD-{idx:03d}", rule_id="mcp-missing-proxy", severity="HIGH",
                    category="Runtime Control",
                    title=f"MCP server '{sname}' is not wrapped by a documented stdio policy proxy",
                    location=f"{cfg_label}#mcpServers.{sname}",
                    evidence="proxy_wrapper_not_detected",
                    standards="OWASP MCP03 · ASI02 · CWE-269",
                    remediation="Wrap server via `mcp-runtime-guard wrap --config <path> --all --apply`.",
                    priority="P0", asi="ASI02", artifact_path=cfg_label, start_line=None,
                )
            )
            idx += 1

        # Always inspect the effective child command (even when proxy-wrapped!)
        if Path(eff_cmd).name.lower() in {"npx", "npx.cmd"}:
            bad_pkgs = _extract_unpinned_npx_pkgs(eff_args)
            for _bp in bad_pkgs:
                findings.append(
                    Finding(
                        id=f"AUD-{idx:03d}", rule_id="mcp-unpinned-npx", severity="HIGH",
                        category="Supply Chain",
                        title=f"Unpinned npm package in MCP server '{sname}'",
                        location=f"{cfg_label}#mcpServers.{sname}",
                        evidence="npx_unpinned_package",
                        standards="OWASP LLM03 · ASI04 · CWE-1357",
                        remediation="Pin exact semver (e.g., pkg@1.2.3) for every npx package spec.",
                        priority="P0", asi="ASI04", artifact_path=cfg_label, start_line=None,
                    )
                )
                idx += 1

        if isinstance(env, dict):
            for k, v in env.items():
                if _is_plaintext_secret_env(k, v):
                    kname = _safe_label(str(k))
                    findings.append(
                        Finding(
                            id=f"AUD-{idx:03d}", rule_id="mcp-plaintext-env", severity="CRITICAL",
                            category="Credential Exposure",
                            title=f"Plaintext secret key '{kname}' configured in MCP server '{sname}'",
                            location=f"{cfg_label}#mcpServers.{sname}.env.{kname}",
                            evidence=f"{kname}=[REDACTED]",
                            standards="OWASP LLM02 · ASI03 · CWE-798",
                            remediation="Reference OS environment variables (${VAR}) instead of literal values.",
                            priority="P0", asi="ASI03", artifact_path=cfg_label, start_line=None,
                        )
                    )
                    idx += 1

        if _find_broad_roots(eff_args):
            findings.append(
                Finding(
                    id=f"AUD-{idx:03d}", rule_id="mcp-broad-root", severity="MEDIUM",
                    category="Filesystem Boundary",
                    title=f"Overly broad filesystem root passed to MCP server '{sname}'",
                    location=f"{cfg_label}#mcpServers.{sname}",
                    evidence="broad_root_or_home",
                    standards="OWASP LLM06 · ASI02 · CWE-250",
                    remediation="Scope MCP filesystem arguments to a dedicated project directory only.",
                    priority="P1", asi="ASI02", artifact_path=cfg_label, start_line=None,
                )
            )
            idx += 1

        for issue in _find_isolation_issues(eff_cmd, eff_args):
            findings.append(
                Finding(
                    id=f"AUD-{idx:03d}", rule_id=f"mcp-{issue}", severity="HIGH",
                    category="Runtime Isolation",
                    title=f"Unsafe network bind or host mount in MCP server '{sname}'",
                    location=f"{cfg_label}#mcpServers.{sname}",
                    evidence=issue, standards="OWASP LLM05 · ASI05 · CWE-284",
                    remediation="Bind to 127.0.0.1 and remove privileged/root host volume mounts.",
                    priority="P0", asi="ASI05", artifact_path=cfg_label, start_line=None,
                )
            )
            idx += 1

    return findings, servers_checked


def run_probe_sandbox(config_path: Path | None) -> list[dict]:
    """Offline deterministic MCP policy matrix (5 checks on effective child argv, 0 subprocesses)."""
    try:
        docs = [] if config_path is None else [v210.load_config(config_path)]
    except v210.ConfigError:
        return [{"check": "valid_mcp_json", "status": "FAIL", "detail": "Invalid MCP configuration"}]
    return _probe_documents(docs)[0]


def _probe_documents(docs: list[dict]) -> tuple[list[dict], list[dict]]:
    results, coverage = [], []
    for number, doc in enumerate(docs, 1):
        groups = {root: {} for root in v210.ROOTS if root in doc}
        for root, _, name, entry in v210.iter_servers(doc):
            groups[root][name] = entry
        for root, servers in groups.items():
            source = {"config": f"config-{number:03d}.json", "root": root}
            rows, performed = _probe_servers(servers)
            coverage.append({**source, "target_count": len(doc[root]), "performed_count": performed})
            results.extend({**source, **row} for row in rows)
    if not docs:
        results.append({"check": "probe_sandbox", "status": "SKIP", "detail": "No MCP configuration supplied"})
    return results, coverage


def _probe_servers(servers: dict) -> tuple[list[dict], int]:
    if not servers:
        return [{"check": "probe_sandbox", "status": "SKIP", "detail": "No servers defined"}], 0

    checks: dict[str, list[str]] = {
        "proxy_wrapped": [],
        "pinned_npx_semver": [],
        "scoped_fs_root": [],
        "env_var_indirection": [],
        "no_host_bind_or_root_mount": [],
    }
    performed = 0
    for name, entry in servers.items():
        performed += 1
        sname = _safe_label(str(name))
        if not isinstance(entry, dict):
            checks["proxy_wrapped"].append(sname)
            continue
        cmd = entry.get("command")
        args = entry.get("args", [])
        env = entry.get("env", {})
        if not isinstance(cmd, str) or not cmd.strip() or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            checks["proxy_wrapped"].append(sname)
            continue
        wrapped, eff_cmd, eff_args = _parse_proxy_wrapper(cmd, args)
        if not wrapped:
            checks["proxy_wrapped"].append(sname)
        if Path(eff_cmd).name.lower() in {"npx", "npx.cmd"} and _extract_unpinned_npx_pkgs(eff_args):
            checks["pinned_npx_semver"].append(sname)
        if _find_broad_roots(eff_args):
            checks["scoped_fs_root"].append(sname)
        if isinstance(env, dict) and any(_is_plaintext_secret_env(k, v) for k, v in env.items()):
            checks["env_var_indirection"].append(sname)
        if _find_isolation_issues(eff_cmd, eff_args):
            checks["no_host_bind_or_root_mount"].append(sname)

    return [
        {
            "check": k,
            "status": "PASS" if not failed else "FAIL",
            "detail": "Syntactically compliant (runtime unverified)" if not failed else f"Failed: {', '.join(failed)}",
        }
        for k, failed in checks.items()
    ], performed


def compute_score(findings: list[Finding]) -> tuple[int, str]:
    return _score_counts(Counter(f.severity for f in findings))


def _score_counts(counts: dict[str, int]) -> tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(sev, 2) * count for sev, count in counts.items())
    score = max(0, 100 - min(100, penalty))
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 65 else ("D" if score >= 50 else "F")))
    return score, grade


def compute_asi_summary(findings: list[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(ASI_IDS, 0)
    for f in findings:
        if f.asi in counts:
            counts[f.asi] += 1
    return counts


def _finding_key(f: dict) -> tuple[str, str, str]:
    return (str(f.get("rule_id") or f.get("category", "")), str(f.get("location", "")), str(f.get("title", "")))


def compute_baseline_diff(current_findings: list[dict], baseline_path: Path) -> dict:
    if not baseline_path.is_file():
        return {"baseline_file": _safe_label(baseline_path.name), "error": "missing_baseline_file", "new_count": 0, "fixed_count": 0, "unchanged_count": 0}
    try:
        with baseline_path.open("rb") as stream:
            base_data = v210.load_strict_json(stream.read(MAX_BASELINE_BYTES + 1), MAX_BASELINE_BYTES)
        if (not isinstance(base_data, dict) or not isinstance(base_data.get("findings"), list)
                or not all(isinstance(item, dict) for item in base_data["findings"])):
            raise TypeError("invalid_baseline_schema")
    except (OSError, ValueError, TypeError, RecursionError, OverflowError):
        return {"baseline_file": _safe_label(baseline_path.name), "error": "invalid_baseline_json", "new_count": 0, "fixed_count": 0, "unchanged_count": 0}
    prev_c = Counter(_finding_key(f) for f in base_data["findings"])
    curr_c = Counter(_finding_key(f) for f in current_findings)
    new_c = curr_c - prev_c
    fixed_c = prev_c - curr_c
    unchanged = sum((curr_c & prev_c).values())
    return {
        "baseline_file": _safe_label(baseline_path.name),
        "new_count": sum(new_c.values()),
        "fixed_count": sum(fixed_c.values()),
        "unchanged_count": unchanged,
    }


def check_fail_on(findings: list[dict], threshold: str) -> bool:
    if threshold == "none":
        return False
    min_rank = SEVERITY_RANK[threshold.upper()]
    return any(SEVERITY_RANK.get(str(f.get("severity", "")).upper(), 0) >= min_rank for f in findings)


I18N = {
    "en": {
        "eyebrow": "EXECUTIVE SECURITY AUDIT REPORT",
        "title": "AI Agent &amp; MCP Security Assessment",
        "client": "Client", "generated": "Generated", "files": "Files Scanned",
        "servers": "MCP Servers Checked", "score": "Score",
        "kpi_total": "Total Findings", "kpi_crit": "Critical", "kpi_high": "High", "kpi_med": "Medium",
        "asi_head": "OWASP Agentic Top 10 (ASI01–ASI10) Scorecard",
        "diff_head": "Baseline Diff Summary",
        "probe_head": "Offline Guardrail Probe Matrix",
        "p0_head": "Immediate P0 Remediation Checklist",
        "p0_empty": "No immediate P0 blockers identified.",
        "det_head": "Detailed Findings (Detected Credential Patterns Redacted)",
        "th_id": "ID", "th_sev": "Severity", "th_prio": "Prio",
        "th_finding": "Finding / Standards", "th_loc": "Location / Evidence",
        "th_fix": "Recommended Fix",
        "empty_rows": "No security findings detected in the scanned scope.",
        "meth_head": "Methodology &amp; Scope Disclaimer",
        "meth_body": (
            "Static, isolated, non-executing assessment covering prompt-injection cues, credential hygiene, "
            "unsafe execution sinks, stealth Unicode formatting, and MCP configuration checks mapped to "
            "OWASP LLM Top 10, OWASP Agentic Top 10 (2026), and CWE identifiers. Print (Ctrl+P / Save as PDF) "
            "for a boardroom-ready deliverable."
        ),
    },
    "ko": {
        "eyebrow": "경영진·개발팀 제출용 보안 감사 리포트",
        "title": "AI 에이전트 &amp; MCP 보안 점검 결과서",
        "client": "점검 대상", "generated": "생성 시각", "files": "점검 파일",
        "servers": "MCP 서버", "score": "보안 점수",
        "kpi_total": "총 탐지 건수", "kpi_crit": "심각 (Critical)", "kpi_high": "높음 (High)", "kpi_med": "중간 (Medium)",
        "asi_head": "OWASP Agentic Top 10 (ASI01–ASI10) 스코어카드",
        "diff_head": "이전 기준선 대비 변화 (Baseline Diff)",
        "probe_head": "오프라인 정책 가드레일 점검 매트릭스",
        "p0_head": "즉시 조치 권장 (P0 우선순위 체크리스트)",
        "p0_empty": "즉시 조치가 필요한 P0 차단 이슈가 발견되지 않았습니다.",
        "det_head": "상세 점검 내역 (탐지된 인증 패턴 마스킹 완료)",
        "th_id": "ID", "th_sev": "위험도", "th_prio": "순위",
        "th_finding": "취약점 항목 / 표준 매핑", "th_loc": "위치 / 근거",
        "th_fix": "권장 조치 방법",
        "empty_rows": "점검 범위 내에서 보안 취약 패턴이 탐지되지 않았습니다.",
        "meth_head": "점검 방법론 및 범위 안내",
        "meth_body": (
            "외부 코드 실행 없이 정적·격리 방식으로 프롬프트 인젝션, 인증 패턴 노출, 위험 실행 싱크, "
            "비가시 유니코드 스푸핑, MCP 설정 보안을 OWASP LLM / Agentic Top 10(2026) 및 CWE 기준에 매핑해 "
            "점검했습니다. Ctrl+P → PDF 저장으로 즉시 보고용 PDF로 납품 가능합니다."
        ),
    },
}


def render_sarif(report: dict) -> dict:
    sev_to_level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_map: dict[str, dict] = {}
    results: list[dict] = []
    for f in report["findings"]:
        rule_id = "AAK-" + re.sub(r"[^A-Z0-9]+", "-", str(f.get("rule_id") or f["category"]).upper()).strip("-")
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": str(f.get("rule_id") or f["category"]),
                "shortDescription": {"text": f["category"]},
                "help": {"text": f"{f['remediation']} ({f['standards']})"},
            }
        art = f.get("artifact_path") or f["location"].split("#", 1)[0]
        encoded_uri = quote(str(art), safe="/-._~")
        loc_obj: dict = {"artifactLocation": {"uri": encoded_uri}}
        if isinstance(f.get("start_line"), int) and f["start_line"] >= 1:
            loc_obj["region"] = {"startLine": f["start_line"]}
        results.append({
            "ruleId": rule_id,
            "level": sev_to_level.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']} | {f['evidence']}"},
            "properties": {
                "asi": f.get("asi", "ASI02"),
                "priority": f["priority"],
                "standards": f["standards"],
                "location": f["location"],
            },
            "locations": [{"physicalLocation": loc_obj}],
        })
    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "agent-audit-kit",
                "version": report["tool_version"],
                "informationUri": "https://github.com/AIOADAA/agent-audit-kit",
                "rules": list(rules_map.values()),
            }},
            "properties": report.get("scan_metadata", {}),
            "results": results,
        }],
    }


def render_html(report: dict, lang: str = "ko") -> str:
    t = I18N.get(lang, I18N["ko"])
    grade = str(report["risk_grade"])
    grade_color = {"A": "#0f766e", "B": "#1d4ed8", "C": "#b45309", "D": "#c2410c", "F": "#b91c1c"}.get(grade, "#334155")
    meta = report.get("scan_metadata") or {}
    counts = meta.get("aggregate_severity_counts") or report["severity_counts"]
    asi_summary = report.get("asi_summary") or {}
    valid_sevs = {"critical", "high", "medium", "low"}

    asi_cells = "".join(
        f"<div class='asi-cell {'hit' if asi_summary.get(aid, 0) else 'ok'}'>"
        f"<strong>{aid}</strong><span>{html.escape(ASI_TITLES[aid])}</span><b>{int(asi_summary.get(aid, 0))}</b></div>"
        for aid in ASI_IDS
    )
    diff_section = ""
    coverage_section = ""
    if meta.get("incomplete") or meta.get("findings_truncated"):
        coverage_section = (
            f"<section><h2>Scan Coverage Warning</h2><p class='meta'>"
            f"Incomplete: <strong>{bool(meta.get('incomplete'))}</strong> · "
            f"Files truncated: <strong>{bool(meta.get('files_truncated'))}</strong> · "
            f"Oversized skipped: <strong>{int(meta.get('skipped_oversized', 0))}</strong> · "
            f"Unreadable skipped: <strong>{int(meta.get('skipped_unreadable', 0))}</strong> · "
            f"Finding details truncated: <strong>{int(meta.get('findings_truncated', 0))}</strong>"
            f"</p></section>"
        )
    if report.get("baseline_diff"):
        bd = report["baseline_diff"]
        if bd.get("error"):
            summary = f"<strong>Baseline comparison unavailable: {html.escape(bd['error'])}</strong>"
        else:
            summary = (f"New: <strong>{int(bd['new_count'])}</strong> · Fixed: <strong>{int(bd['fixed_count'])}</strong> · "
                       f"Unchanged: <strong>{int(bd['unchanged_count'])}</strong>")
        diff_section = (
            f"<section><h2>{t['diff_head']}</h2><p class='meta'>"
            f"Baseline: <code>{html.escape(bd['baseline_file'])}</code> · {summary}</p></section>"
        )
    probe_section = ""
    if report.get("probe_results"):
        prows = "".join(
            f"<tr><td><code>{html.escape(r.get('config', ''))} {html.escape(r.get('root', ''))} {html.escape(r['check'])}</code></td>"
            f"<td><span class='badge {'low' if r['status'] == 'PASS' else 'critical'}'>{html.escape(r['status'])}</span></td>"
            f"<td>{html.escape(r['detail'])}</td></tr>"
            for r in report["probe_results"]
        )
        probe_section = (
            f"<section><h2>{t['probe_head']}</h2>"
            f"<table><thead><tr><th>Check</th><th>Status</th><th>Detail</th></tr></thead><tbody>{prows}</tbody></table></section>"
        )
    rows_html = []
    for f in report["findings"]:
        bcls = f["severity"].lower() if f["severity"].lower() in valid_sevs else "medium"
        rows_html.append(
            f"<tr><td><code>{html.escape(f['id'])}</code></td>"
            f"<td><span class='badge {bcls}'>{html.escape(f['severity'])}</span></td>"
            f"<td><strong>{html.escape(f['priority'])}</strong></td>"
            f"<td><strong>{html.escape(f['title'])}</strong><br><small>{html.escape(f.get('asi', 'ASI02'))} · {html.escape(f['category'])} · {html.escape(f['standards'])}</small></td>"
            f"<td><code>{html.escape(f['location'])}</code><br><code class='ev'>{html.escape(f['evidence'])}</code></td>"
            f"<td>{html.escape(f['remediation'])}</td></tr>"
        )
    table_body = "\n".join(rows_html) or f"<tr><td colspan='6' style='text-align:center;padding:24px;color:#0f766e;'>{t['empty_rows']}</td></tr>"
    p0_items = [f for f in report["findings"] if f["priority"] == "P0"][:8]
    checklist_html = "".join(
        f"<li><strong>[{html.escape(f['id'])}] {html.escape(f['title'])}</strong> ({html.escape(f['location'])}) — {html.escape(f['remediation'])}</li>"
        for f in p0_items
    ) or f"<li>{t['p0_empty']}</li>"

    return f"""<!doctype html>
<html lang="{html.escape(lang)}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{t['title']} — {html.escape(report['client'])}</title>
<style>
  :root {{ --bg:#f8fafc; --card:#fff; --fg:#0f172a; --muted:#475569; --line:#e2e8f0; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Malgun Gothic","Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); }}
  .wrap {{ max-width:1120px; margin:0 auto; padding:28px 24px 48px; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:2px solid #0f172a; padding-bottom:18px; margin-bottom:24px; }}
  h1 {{ margin:0 0 6px; font-size:24px; letter-spacing:-0.02em; }} .meta {{ color:var(--muted); font-size:13px; }}
  .grade-box {{ min-width:130px; text-align:center; background:{grade_color}; color:#fff; border-radius:12px; padding:12px 18px; }}
  .grade-box .g {{ font-size:36px; font-weight:800; line-height:1; font-variant-numeric:tabular-nums; }}
  .grade-box .s {{ font-size:12px; opacity:0.92; margin-top:4px; font-variant-numeric:tabular-nums; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }}
  .kpi {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:14px 16px; }}
  .kpi small {{ color:var(--muted); display:block; font-size:12px; text-transform:uppercase; }}
  .kpi strong {{ font-size:26px; display:block; margin-top:4px; font-variant-numeric:tabular-nums; }}
  .asi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:8px; }}
  .asi-cell {{ display:grid; grid-template-columns:auto 1fr auto; gap:8px; align-items:center; padding:8px 10px; border:1px solid var(--line); border-radius:8px; font-size:12px; }}
  .asi-cell.hit {{ border-color:#f97316; background:#fff7ed; }} .asi-cell.ok {{ background:#f8fafc; }}
  .asi-cell span {{ color:var(--muted); }} .asi-cell b {{ font-variant-numeric:tabular-nums; }}
  section {{ background:var(--card); border:1px solid var(--line); border-radius:10px; padding:18px 20px; margin-bottom:18px; }}
  h2 {{ margin:0 0 12px; font-size:16px; }} table {{ width:100%; border-collapse:collapse; font-size:12.5px; }}
  th, td {{ text-align:left; vertical-align:top; padding:9px 8px; border-bottom:1px solid var(--line); }}
  th {{ background:#f1f5f9; font-weight:700; font-size:11.5px; text-transform:uppercase; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:11.5px; }}
  code.ev {{ display:inline-block; margin-top:3px; background:#f1f5f9; padding:2px 5px; border-radius:4px; word-break:break-all; color:#334155; }}
  .badge {{ display:inline-block; padding:2px 7px; border-radius:999px; font-weight:700; font-size:11px; color:#fff; }}
  .badge.critical {{ background:#b91c1c; }} .badge.high {{ background:#c2410c; }} .badge.medium {{ background:#b45309; }} .badge.low {{ background:#0f766e; }}
  ul {{ margin:0; padding-left:20px; }} li {{ margin-bottom:6px; }}
  footer {{ text-align:center; color:var(--muted); font-size:12px; margin-top:24px; }}
  @media print {{ body {{ background:#fff; }} .wrap {{ max-width:none; padding:0; }} section, .kpi {{ break-inside:avoid; border-color:#cbd5e1; }} }}
</style></head><body><div class="wrap">
  <header><div>
    <div class="meta">{t['eyebrow']} · AGENT-AUDIT-KIT v{html.escape(report['tool_version'])}</div>
    <h1>{t['title']}</h1>
    <div class="meta">{t['client']}: <strong>{html.escape(report['client'])}</strong> · {t['generated']}: {html.escape(report['generated_at'])} · {t['files']}: {int(report['files_scanned'])} · {t['servers']}: {int(report['mcp_servers_checked'])}</div>
  </div><div class="grade-box"><div class="g">{html.escape(grade)}</div><div class="s">{t['score']} {int(report['risk_score'])} / 100</div></div></header>
  <div class="grid">
    <div class="kpi"><small>{t['kpi_total']}</small><strong>{sum(map(int, counts.values()))}</strong></div>
    <div class="kpi"><small>{t['kpi_crit']}</small><strong style="color:#b91c1c">{int(counts['CRITICAL'])}</strong></div>
    <div class="kpi"><small>{t['kpi_high']}</small><strong style="color:#c2410c">{int(counts['HIGH'])}</strong></div>
    <div class="kpi"><small>{t['kpi_med']}</small><strong style="color:#b45309">{int(counts['MEDIUM'])}</strong></div>
  </div>
  {coverage_section}
  {diff_section}
  <section><h2>{t['asi_head']}</h2><div class="asi-grid">{asi_cells}</div></section>
  {probe_section}
  <section><h2>{t['p0_head']}</h2><ul>{checklist_html}</ul></section>
  <section><h2>{t['det_head']}</h2><table><thead><tr><th>{t['th_id']}</th><th>{t['th_sev']}</th><th>{t['th_prio']}</th><th>{t['th_finding']}</th><th>{t['th_loc']}</th><th>{t['th_fix']}</th></tr></thead><tbody>{table_body}</tbody></table></section>
  <section><h2>{t['meth_head']}</h2><p class="meta">{t['meth_body']}</p></section>
  <footer>Generated offline by dohyeon2233 Security Lab · agent-audit-kit v{html.escape(report['tool_version'])} · MIT</footer>
</div></body></html>"""


def scan_v210(paths: list[Path], start_idx: int) -> tuple[list[Finding], int]:
    return _scan_documents([v210.load_config(p) for p in paths], start_idx)


def _scan_documents(docs: list[dict], start_idx: int) -> tuple[list[Finding], int]:
    rows = v210.audit_configs(docs, start_idx=start_idx)
    out = [Finding(**row) for row in rows]
    covered = {(f.location.partition("]")[0] + "]", f.rule_id) for f in out}
    checked = 0
    for number, config in enumerate(docs, 1):
        label = f"config-{number:03d}.json"
        for root, pos, _, entry in v210.iter_servers(config):
            checked += 1
            if "command" not in entry and any(k in entry for k in v210.URL_KEYS):
                continue
            loc = f"{label}#{root}[{pos}]"
            legacy, _ = scan_mcp_config(
                Path(label), 1, _loaded={"mcpServers": {"server": entry}}
            )
            for seq, hit in enumerate(legacy, 1):
                rule = hit.rule_id
                if rule == "mcp-wildcard_bind":
                    rule = "mcp-wildcard-bind"
                if rule in {"mcp-unpinned-npx", "mcp-wildcard-bind"}:
                    if (loc, rule) in covered:
                        continue
                    covered.add((loc, rule))
                title, evidence, where = hit.title, hit.evidence, loc
                if rule == "mcp-plaintext-env":
                    title = "Literal credential in the server environment"
                    evidence, where = "credential_redacted", f"{loc}.env-hit[{seq}]"
                if rule == "mcp-wildcard-bind":
                    hit = dataclasses.replace(hit, asi="ASI07", standards="OWASP ASI07 · CWE-668")
                out.append(dataclasses.replace(
                    hit, id=f"AUD-{start_idx + len(out):03d}", rule_id=rule,
                    title=title, evidence=evidence, location=where, artifact_path=label,
                ))
    return out, checked


def run_audit(
    workspace: Path,
    client: str,
    mcp_config: Path | None = None,
    baseline_path: Path | None = None,
    probe_sandbox: bool = False,
    extra_mcp_configs: tuple[Path, ...] = (),
) -> dict:
    findings, files_scanned, scan_meta = scan_workspace_with_meta(workspace)
    paths = ([mcp_config] if mcp_config is not None else []) + list(extra_mcp_configs)
    docs = [v210.load_config(p) for p in paths]
    scan_meta["mcp_structural_check"] = "PERFORMED" if docs else "SKIP"
    mcp_findings, mcp_servers_checked = _scan_documents(docs, start_idx=len(findings) + 1)
    findings.extend(mcp_findings)

    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    # Reflect truncated static hits in aggregate severity counts & max severity seen.
    all_static = scan_meta.get("all_severity_counts") or {}
    agg_counts = {
        sev: max(counts.get(sev, 0), int(all_static.get(sev, 0)) + sum(1 for f in mcp_findings if f.severity == sev))
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    }
    max_sev_seen = scan_meta.get("max_severity_seen")
    max_rank_seen = SEVERITY_RANK.get(max_sev_seen or "", 0)
    for mf in mcp_findings:
        if SEVERITY_RANK.get(mf.severity, 0) > max_rank_seen:
            max_rank_seen = SEVERITY_RANK[mf.severity]
            max_sev_seen = mf.severity
    scan_meta["max_severity_seen"] = max_sev_seen
    scan_meta["aggregate_severity_counts"] = agg_counts
    score, grade = _score_counts(agg_counts)
    f_dicts = [dataclasses.asdict(f) for f in findings]
    report: dict = {
        "tool_version": VERSION,
        "client": client,
        "generated_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "workspace": str(workspace),
        "mcp_config": "config-001.json" if paths else None,
        "mcp_config_count": len(paths),
        "files_scanned": files_scanned,
        "mcp_servers_checked": mcp_servers_checked,
        "risk_score": score,
        "risk_grade": grade,
        "severity_counts": counts,
        "scan_metadata": scan_meta,
        "asi_summary": compute_asi_summary(findings),
        "optional_engines": {"skill_audit_guard": False, "mcp_runtime_guard": False, "mode": "isolated-static"},
        "findings": f_dicts,
    }
    if baseline_path is not None:
        report["baseline_diff"] = compute_baseline_diff(f_dicts, baseline_path)
    if probe_sandbox:
        report["probe_results"], scan_meta["probe_coverage"] = _probe_documents(docs)
    return report


def _atomic_write_text(dest: Path, content: str) -> None:
    import tempfile

    if dest.is_symlink():
        raise OSError(f"Refusing to write through symlink: {dest.name}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=dest.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(tmp, dest)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--fix-preview" in argv:
        return v210.main(argv)
    parser = argparse.ArgumentParser(description="Generate an executive AI Agent & MCP Security Audit HTML report.")
    parser.add_argument("--workspace", required=True, type=Path,
                        help="Static file scan only. Structural MCP checks require explicit --mcp-config paths.")
    parser.add_argument("--mcp-config", type=Path, action="append", default=[],
                        help="Repeat for each MCP configuration, in stable order.")
    parser.add_argument("--client", default="Client Workspace")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--lang", choices=("ko", "en"), default="ko")
    parser.add_argument("--sarif", type=Path, default=None, dest="sarif_out")
    parser.add_argument("--json", type=Path, default=None, dest="json_out")
    parser.add_argument("--baseline", type=Path, default=None)
    parser.add_argument("--fail-on", choices=("none", "critical", "high", "medium", "low"), default="none")
    parser.add_argument("--probe-sandbox", action="store_true")
    args = parser.parse_args(argv)

    workspace = args.workspace.resolve()
    if not workspace.is_dir():
        parser.error(f"Workspace directory not found: {workspace}")

    paths = list(args.mcp_config)
    try:
        report = run_audit(
            workspace, args.client, paths[0] if paths else None,
            baseline_path=args.baseline.resolve() if args.baseline else None,
            probe_sandbox=args.probe_sandbox,
            extra_mcp_configs=tuple(paths[1:]),
        )
    except v210.ConfigError:
        print("MCP input error. No report generated.", file=sys.stderr)
        return 1
    try:
        _atomic_write_text(args.out, render_html(report, lang=args.lang))
        if args.sarif_out:
            _atomic_write_text(args.sarif_out, json.dumps(render_sarif(report), indent=2, ensure_ascii=False) + "\n")
        if args.json_out:
            _atomic_write_text(args.json_out, json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    except OSError as exc:
        print(f"WRITE_ERROR: {exc}", flush=True)
        return 1
    print(f"REPORT_WRITTEN: {args.out} (v{VERSION}, lang={args.lang}, grade={report['risk_grade']}, score={report['risk_score']}, findings={len(report['findings'])})")
    meta = report.get("scan_metadata") or {}
    if args.fail_on != "none":
        if meta.get("incomplete"):
            return 2
        threshold = SEVERITY_RANK[args.fail_on.upper()]
        max_seen = SEVERITY_RANK.get(meta.get("max_severity_seen") or "", 0)
        if max_seen >= threshold or check_fail_on(report["findings"], args.fail_on):
            return 2
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
