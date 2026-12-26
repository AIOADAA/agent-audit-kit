# SPDX-License-Identifier: MIT
"""Read-only MCP remediation previews. Output is a review template, never a patch to apply.

Both sides of each diff are constructed from an allowlist, not a copy of the
input. Opaque strings, user-selected keys and URI paths cannot become context.
"""
from __future__ import annotations

import difflib
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from . import aak_http_sse_auditor as audit
else:
    import aak_http_sse_auditor as audit


_TOKEN = "${MCP_AUTH_TOKEN}"
_MASK = "[REDACTED]"
_HEADER_NAMES = {
    "authorization": "Authorization", "proxy-authorization": "Proxy-Authorization",
    "cookie": "Cookie", "x-api-key": "x-api-key", "x-auth-token": "x-auth-token",
    "api-key": "api-key", "accept": "Accept", "content-type": "Content-Type",
}
_SECRET_HEADER_RE = re.compile(
    r"(?i)^(?:--header[= ]+|-H[= ]+)?("
    + "|".join(re.escape(k) for k in sorted(
        ("authorization", "proxy-authorization", "cookie", "x-api-key", "x-auth-token", "api-key"),
        key=len, reverse=True,
    ))
    + r")\s*:",
)
_OPTIONS = audit.BIND_FLAGS | audit.CORS_FLAGS | {
    "--url", "--endpoint", "--sse-url", "--server-url", "--header", "--package",
    "--from", "--with", "--port", "--", "--yes", "-y", "-p",
}
_COMMANDS = {"npx", "uvx", "python", "python3", "node", "docker", "mcp-runtime-guard"}


def _json(data: dict) -> str:
    return json.dumps(data, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True) + "\n"


def _header(pos: int, name: str, value: str, after: bool) -> tuple[str, str]:
    field = _HEADER_NAMES.get(name.lower(), f"X-Field-{pos:03d}")
    prefix = ""
    match = audit._AUTH.match(value.strip())
    if match:
        prefix = match.group(1).title() + " "
    if audit.header_literal(name, value):
        return field, prefix + (_TOKEN if after else _MASK)
    if prefix or audit.secret_name(name):
        return field, prefix + ("${EXISTING_ENV}" if value.strip() else "")
    return field, _MASK


def _url(raw: str, after: bool) -> str:
    t = audit.inspect_target(raw)
    if t.kind == "dynamic":
        return "${MCP_ENDPOINT}"
    local = t.kind == "loopback"
    scheme = t.scheme if t.scheme in {"http", "https"} else "https"
    if after and not local:
        scheme = "https"
    if local:
        host = "127.0.0.1"
    elif t.kind in {"internal", "metadata"} or t.invalid:
        host = "approved.invalid" if after else "blocked.invalid"
    else:
        host = "remote.invalid"
    path = "/mcp"
    try:
        parts = urlsplit(raw)
        if parts.path.lower().rstrip("/") == "/sse":
            path = "/sse"
        if local:
            if parts.hostname == "::1":
                host = "[::1]"
            elif parts.hostname == "localhost":
                host = "localhost"
            if parts.port is not None:
                host += f":{parts.port}"
    except ValueError:
        pass
    if not after and t.userinfo:
        host = "REDACTED@" + host
    suffix = "?token=REDACTED" if t.query_secret and not after else ""
    return f"{scheme}://{host}{path}{suffix}"


def _args(entry: dict, after: bool) -> list[str]:
    raw = entry.get("args", [])
    unsafe = {i: (issue, size) for i, issue, size in audit.unsafe_args(raw)}
    packages = dict(audit.package_issues(entry))
    cmd, _, offset = audit.launcher(entry)
    result = []
    i = 0
    while i < len(raw):
        token = raw[i].strip()
        flag, val = audit.option_pair(token)
        if i in unsafe:
            issue, size = unsafe[i]
            if issue == "mcp-wildcard-bind":
                if flag in audit.BIND_FLAGS:
                    result.append(flag)
                address = raw[i + 1] if size == 2 else (val or token)
                m = audit.wildcard(address)
                result.append(("127.0.0.1" if after else m[1]) + (m[2] or ""))
            elif not after:
                result.extend(["--cors", "*"] if issue == "mcp-open-cors" else ["--no-auth"])
            i += size
            continue
        if i in packages:
            prefix = flag + "=" if flag in {"--package", "-p", "--from", "--with"} and val else ""
            if cmd == "npx":
                spec = "${REVIEWED_NPM_PACKAGE}@${EXACT_SEMVER}" if after else "UNPINNED_NPM_PACKAGE"
            else:
                spec = "${VERIFIED_IMMUTABLE_SOURCE}" if after else "UNPINNED_REMOTE_SOURCE"
            result.append(prefix + spec)
        elif (cmd == "npx" and i >= offset and token in audit._YES
              and any(p > i for p in packages)):
            if not after:
                result.append("-y")
        elif flag in audit.OPEN_FLAGS and val in {"off", "false", "no", "0"}:
            result.append(flag + "=false")
        elif flag in _OPTIONS and val is None:
            result.append("-H" if token == "-H" else flag)
        elif token == "-H":
            result.append("-H")
        elif _SECRET_HEADER_RE.match(token):
            key, _, value = re.sub(r"^(?:--header|-H)[= ]+", "", token, flags=re.IGNORECASE).partition(":")
            key, value = _header(i + 1, key.strip(), value.strip(), after)
            prefix = "--header=" if token.startswith(("--header", "-H")) else ""
            result.append(f"{prefix}{key}: {value}")
        elif match := audit._HTTP.search(token):
            prefix = flag + "=" if audit._URL_FLAG.fullmatch(flag) and val else ""
            result.append(prefix + _url(match.group(), after))
        elif audit.inspect_target(val or token).kind in {"internal", "metadata"}:
            result.append("${APPROVED_HOST}" if after else "BLOCKED_HOST")
        elif token == "proxy" or token in _COMMANDS:
            result.append(token)
        else:
            result.append("${ARG}")
        i += 1
    return result


def _entry(entry: dict, after: bool) -> dict:
    out = {}
    for key in ("transport", "type"):
        if key in entry and entry[key].lower() in audit.TRANSPORTS | {"stdio"}:
            out[key] = entry[key].lower()
    for key in audit.URL_KEYS:
        if key in entry:
            out[key] = _url(entry[key], after)
    if "command" in entry:
        cmd = audit.executable(entry["command"])
        out["command"] = cmd if cmd in _COMMANDS else "${MCP_COMMAND}"
    if "args" in entry:
        out["args"] = _args(entry, after)
    if "headers" in entry:
        headers = {}
        for i, (name, val) in enumerate(audit.header_items(entry), 1):
            key, rendered = _header(i, name, val, after)
            if key in headers:
                key = f"X-Field-{i:03d}"
            headers[key] = rendered
        out["headers"] = headers
    # Do not invent a timeout unit or imply that every client honors these keys.
    if audit.valid_timeout(entry.get("timeout")):
        out["timeout"] = entry["timeout"]
    if audit.valid_retries(entry.get("maxRetries")):
        out["maxRetries"] = entry["maxRetries"]
    return out


def _project(config: dict, after: bool) -> dict:
    result = {root: {} for root in audit.ROOTS if root in config}
    for root, index, _, entry in audit.iter_servers(config):
        result[root][f"server-{index:03d}"] = _entry(entry, after)
    return result


def harden_config(config: dict) -> dict:
    """Build a fresh, redacted JSON-compatible suggestion for manual review."""
    audit.validate_config(config)
    return _project(config, True)


def _bounded_diff(before: dict, after: dict) -> str:
    """Linear-time per-server unified diff to avoid quadratic SequenceMatcher blowup."""
    chunks: list[str] = []
    header_emitted = False
    for root in sorted(set(before) | set(after)):
        b_map = before.get(root, {})
        a_map = after.get(root, {})
        for name in sorted(set(b_map) | set(a_map)):
            b_val = b_map.get(name)
            a_val = a_map.get(name)
            if b_val == a_val:
                continue
            b_lines = _json({root: {name: b_val}}).splitlines(True) if b_val is not None else []
            a_lines = _json({root: {name: a_val}}).splitlines(True) if a_val is not None else []
            d = list(difflib.unified_diff(
                b_lines, a_lines,
                fromfile="a/redacted.json", tofile="b/suggested.json", n=2,
            ))
            if not d:
                continue
            if not header_emitted:
                chunks.extend(d)
                header_emitted = True
            else:
                chunks.extend(d[2:])
    return "".join(chunks)


def fix_preview(config: dict) -> dict:
    """Return a safe unified diff, hardened template and outstanding review IDs."""
    audit.validate_config(config)
    before, after = _project(config, False), _project(config, True)
    return {"diff": _bounded_diff(before, after), "hardened": after,
            "review": sorted({row["rule_id"] for row in audit.audit_config(config)}),
            "template_only": True}


def preview_file(path: str | Path) -> dict:
    return fix_preview(audit.load_config(path))


def main(argv: list[str] | None = None) -> int:
    parser = audit._Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("config", type=Path)
    parser.add_argument("--fix-preview", action="store_true", help="Default mode (read only)")
    parser.add_argument("--format", choices=("both", "json", "diff"), default="both",
                        help="both = JSON envelope, json = just the suggested template")
    args = parser.parse_args(argv)
    try:
        cfg = audit.load_config(args.config)
        if args.format == "json":
            sys.stdout.write(_json(harden_config(cfg)))
            return 0
        result = fix_preview(cfg)
    except audit.ConfigError:
        print("MCP input error. No preview generated.", file=sys.stderr)
        return 1
    if args.format == "diff":
        sys.stdout.write(result["diff"])
    else:
        sys.stdout.write(_json(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
