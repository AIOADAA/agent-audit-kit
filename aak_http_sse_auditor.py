# SPDX-License-Identifier: MIT
"""Offline MCP configuration checks for agent-audit-kit 2.3.0, Python 3.11+.

All public findings have the fields of agent_audit_pro.Finding. Only trusted
rule text and positional identifiers are serialized. No DNS, interpolation,
process creation, package resolution or connection to a configured service.
"""
from __future__ import annotations

import argparse
import ipaddress as ip
import json
import math
import re
import sys
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

VERSION = "2.3.0"
MAX_FILE_BYTES = 512 * 1024
ROOTS = ("mcpServers", "servers")
URL_KEYS = ("url", "endpoint", "serverUrl", "serverURL", "httpUrl", "httpURL")
TRANSPORTS = {"http", "https", "sse", "streamable-http", "streamablehttp", "http-sse"}


class ConfigError(ValueError):
    """Deliberately carries no original input or filesystem path."""


def _reject(*_):
    raise ConfigError("Invalid or unsupported MCP configuration.")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _reject()
        result[key] = value
    return result


def _check_tree(value, depth=0):
    if depth > 64:
        _reject()
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                _reject()
            _check_tree(item, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _check_tree(item, depth + 1)
    elif isinstance(value, float):
        if not math.isfinite(value):
            _reject()
    elif value is not None and not isinstance(value, (str, int, bool)):
        _reject()


def validate_config(config: dict) -> None:
    """Reject ambiguous input instead of silently treating it as a clean scan."""
    _check_tree(config)
    _validate_servers(config)


def _validate_servers(config: dict) -> None:
    if not isinstance(config, dict) or not any(key in config for key in ROOTS):
        _reject()
    for root in ROOTS:
        servers = config.get(root, {})
        if not isinstance(servers, dict):
            _reject()
        for name, entry in servers.items():
            if not name.strip() or not isinstance(entry, dict):
                _reject()
            args = entry.get("args", [])
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                _reject()
            for key in (*URL_KEYS, "command", "type", "transport"):
                if key in entry and (not isinstance(entry[key], str) or not entry[key].strip()):
                    _reject()
            headers = entry.get("headers", {})
            if isinstance(headers, dict):
                if not all(isinstance(v, (str, int, float)) for v in headers.values()):
                    _reject()
            elif not (isinstance(headers, list) and
                      all(isinstance(h, str) and ":" in h for h in headers)):
                _reject()
            if not isinstance(entry.get("env", {}), dict):
                _reject()
            if not any(k in entry for k in (*URL_KEYS, "command", "args")):
                _reject()


def load_strict_json(raw: bytes, max_bytes: int):
    if len(raw) > max_bytes:
        _reject()
    doc = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique, parse_constant=_reject)
    _check_tree(doc)
    return doc


def loads_config(raw: str | bytes) -> dict:
    try:
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        doc = load_strict_json(raw, MAX_FILE_BYTES)
        _validate_servers(doc)
        return doc
    except (ValueError, RecursionError, OverflowError):
        pass
    # Raise outside the handler so even __context__ carries no decoder input.
    raise ConfigError("Invalid, duplicated, oversized or unsupported MCP JSON.")


def load_config(path: str | Path) -> dict:
    try:
        src = Path(path)
        if src.is_file():
            with src.open("rb") as stream:
                return loads_config(stream.read(MAX_FILE_BYTES + 1))
    except (OSError, ValueError):
        pass
    raise ConfigError("Cannot read a valid MCP configuration.")


def iter_servers(config: dict) -> Iterator[tuple[str, int, str, dict]]:
    """Yield trusted root, 1-based position, raw name and entry for local use."""
    for root in ROOTS:
        for pos, (name, entry) in enumerate(config.get(root, {}).items(), 1):
            yield root, pos, name, entry


_ENV = re.compile(
    r"(?:\$[A-Za-z_]\w*|\$\{(?:env:)?[A-Za-z_]\w*\}|ENV:[A-Za-z_]\w*)",
    re.ASCII | re.IGNORECASE,
)
_AUTH = re.compile(r"^(bearer|basic|token|digest)\s+", re.IGNORECASE)
_SECRET_NAMES = {
    "authorization", "proxyauthorization", "cookie", "setcookie", "key", "auth",
    "apikey", "xapikey", "xauth", "token", "accesstoken", "refreshtoken", "idtoken",
    "authtoken", "password", "secret", "clientsecret", "credential", "signature", "sig",
}


def is_placeholder(value: str) -> bool:
    return bool(_ENV.fullmatch(value.strip()))


def secret_name(name: str) -> bool:
    key = re.sub("[^a-z0-9]", "", name.casefold())
    return key in _SECRET_NAMES or key.endswith(
        ("apikey", "token", "secret", "password", "authorization", "credential")
    )


def header_literal(name: str, value: str) -> bool:
    value = value.strip()
    if not value or is_placeholder(value):
        return False
    if not secret_name(name) and not _AUTH.match(value):
        return False
    if name.strip().casefold() == "cookie":
        parts = [p.strip() for p in value.split(";") if p.strip()]
        return any("=" not in p or not is_placeholder(p.partition("=")[2]) for p in parts)
    return not is_placeholder(_AUTH.sub("", value, count=1))


def header_items(entry: dict) -> Iterator[tuple[str, str]]:
    fields = entry.get("headers", {})
    if isinstance(fields, dict):
        for key, value in fields.items():
            yield key.strip(), str(value)
    else:
        for field in fields:
            key, _, value = field.partition(":")
            yield key.strip(), value.strip()


def query_literal(text: str) -> bool:
    query = text.partition("?")[2].partition("#")[0]
    if not query:
        return False
    # Check BOTH standard ampersand-delimited and legacy semicolon-delimited parsing
    for candidate in (query, query.replace(";", "&")):
        if any(secret_name(k) and v.strip() and not is_placeholder(v)
               for k, v in parse_qsl(candidate, keep_blank_values=True)):
            return True
    return False


_PRIVATE = tuple(map(ip.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16", "0.0.0.0/8", "fc00::/7", "fe80::/10", "::/128",
)))
_METADATA = frozenset(map(ip.ip_address, (
    "169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "fd20:ce::254",
)))
_NUMBER = re.compile(r"(?:[0-9]+|0[xX][0-9a-fA-F]*)")


def _legacy_ipv4(host: str, *, octal: bool) -> ip.IPv4Address | None:
    """Parse the legacy 8/8/8/8, 8/8/16, 8/24 and 32-bit numeric forms."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    result = 0
    for i, part in enumerate(parts):
        if not _NUMBER.fullmatch(part):
            return None
        base = 16 if part.lower().startswith("0x") else (
            8 if octal and len(part) > 1 and part.startswith("0") else 10
        )
        digits = (part[2:] if base == 16 else part).lstrip("0") or "0"
        if len(digits) > 11:
            return None
        try:
            number = int(digits, base)
        except ValueError:
            return None
        width = 8 if i + 1 < len(parts) else 32 - 8 * i
        if number >= 1 << width:
            return None
        result = result << width | number
    return ip.IPv4Address(result)


def _safe_nfkc(text: str, limit: int = 255) -> str:
    """Reject oversized strings or adversarial combining-mark runs before NFKC."""
    if len(text) > limit:
        raise ConfigError("Oversized identifier")
    run = 0
    for ch in text:
        if ord(ch) >= 0x300 and unicodedata.combining(ch):
            run += 1
            if run > 32:
                raise ConfigError("Invalid combining-mark sequence")
        else:
            run = 0
    return unicodedata.normalize("NFKC", text)


def classify_host(raw: str) -> str:
    """Classify a host without resolving it. Treat disguised loopback as sensitive."""
    unquoted = unquote(raw)
    if len(unquoted) > 512:
        return "internal"
    # Check NFKC + casefold AND IDNA-stripped form (catches soft hyphens like \u00ad)
    try:
        nfkc = _safe_nfkc(unquoted, limit=512).casefold().strip()
    except ConfigError:
        return "internal"
    variants = [nfkc]
    try:
        idna_ascii = nfkc.encode("idna").decode("ascii").casefold().strip()
        if idna_ascii != nfkc:
            variants.append(idna_ascii)
    except (UnicodeError, ValueError):
        pass
    stripped_cf = "".join(ch for ch in nfkc if unicodedata.category(ch) != "Cf")
    if stripped_cf != nfkc:
        variants.append(stripped_cf)
    rank = ("public", "loopback", "internal", "metadata")
    best = "public"
    for candidate in variants:
        host = candidate.replace("\u3002", ".").replace("\uff61", ".").rstrip(".")
        host = host.removeprefix("[").removesuffix("]")
        kind = "public"
        if host == "localhost":
            kind = "loopback"
        elif host in {"metadata.google.internal", "metadata.goog"}:
            kind = "metadata"
        elif host == "*":
            kind = "internal"
        else:
            h_addr = host.partition("%")[0] if ":" in host else host
            try:
                addr = ip.ip_address(h_addr)
                kind = _ip_kind(addr, disguised=raw.strip("[]").lower().rstrip(".") != h_addr)
            except ValueError:
                for octal in (True, False):
                    addr = _legacy_ipv4(h_addr, octal=octal)
                    if addr is not None:
                        k2 = _ip_kind(addr, disguised=True)
                        if k2 != "public":
                            kind = k2
                            break
        if rank.index(kind) > rank.index(best):
            best = kind
    return best


def _ip_kind(addr, *, disguised: bool) -> str:
    if isinstance(addr, ip.IPv6Address) and addr.ipv4_mapped is not None:
        addr, disguised = addr.ipv4_mapped, True
    if addr in _METADATA:
        return "metadata"
    if addr.is_loopback:
        return "internal" if disguised else "loopback"
    if any(addr in block for block in _PRIVATE):
        return "internal"
    return "public"


_HTTP = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)
_URL_FLAG = re.compile(r"^--?(?:url|endpoint|server-url|remote|target|upstream|sse-url)$", re.IGNORECASE)


@dataclass(frozen=True)
class Target:
    scheme: str
    kind: str
    userinfo: bool = False
    query_secret: bool = False
    invalid: bool = False


def inspect_target(text: str) -> Target:
    """The result deliberately contains no URI, path, credentials or hostname."""
    raw = text.strip().replace("\r", "").replace("\n", "").replace("\t", "")
    if "\\" in raw:
        # Parsers disagree on whether a backslash ends the authority. Preserve
        # the highest-risk interpretation and require explicit human review.
        first = _parse_target(raw)
        second = _parse_target(raw.replace("\\", "/"))
        rank = ("loopback", "dynamic", "public", "unknown", "internal", "metadata")
        kind = max((first.kind, second.kind), key=rank.index)
        return Target(first.scheme or second.scheme, kind, first.userinfo or second.userinfo,
                      first.query_secret or second.query_secret, True)
    return _parse_target(raw)


def _parse_target(raw: str) -> Target:
    secret = query_literal(raw)
    scheme = raw.partition("://")[0].lower() if "://" in raw else ""
    if is_placeholder(raw):
        return Target("", "dynamic")
    if not scheme and raw.count(":") >= 2 and not raw.startswith("["):
        # Bare IPv6 as an argument, with no bracket/port ambiguity.
        kind = classify_host(raw)
        if kind != "public":
            return Target("", kind, query_secret=secret)
    candidate = raw if scheme or raw.startswith("//") else "//" + raw
    try:
        parsed = urlsplit(candidate)
        host = parsed.hostname or ""
        kind = classify_host(host)
        authority = parsed.netloc.rsplit("@", 1)[-1]
        unbracketed = not authority.startswith("[") and authority.count(":") > 1
        if unbracketed:
            alternate = classify_host(authority)
            if alternate in {"metadata", "internal"}:
                kind = alternate
        userinfo = any(v and not is_placeholder(unquote(v))
                       for v in (parsed.username, parsed.password))
        invalid = unbracketed or not host or bool(re.search(r"[\s\x00-\x1f/\\@?#]", unquote(host)))
        try:
            _ = parsed.port
        except ValueError:
            invalid = True
        return Target(parsed.scheme, kind, userinfo, secret, invalid)
    except ValueError:
        return Target(scheme, "unknown", "@" in raw.partition("?")[0], secret, True)


def arg_targets(args: list[str]) -> Iterator[tuple[int, Target]]:
    for index, arg in enumerate(args):
        text = arg.strip().strip("'\"")
        flag, eq, value = text.partition("=")
        if not eq or not flag.startswith("-"):
            flag, value = (args[index - 1] if index else ""), text
        # Inspect complete recognized URL option values or protocol-relative arguments FIRST
        # so an embedded ?next=https://example.com never hides the enclosing target.
        emitted_enclosing = False
        if flag.lower() not in BIND_FLAGS and flag.lower() not in CORS_FLAGS and not wildcard(value) and (_URL_FLAG.fullmatch(flag) and value or value.startswith("//")):
            yield index, inspect_target(value)
            emitted_enclosing = True
        matches = list(_HTTP.finditer(text))
        if matches:
            for match in matches:
                # Avoid double-emitting identical full URL already yielded above
                if emitted_enclosing and match.group() == value:
                    continue
                yield index, inspect_target(match.group())
            continue
        if emitted_enclosing:
            continue
        if flag.lower() in BIND_FLAGS or flag.lower() in CORS_FLAGS:
            continue
        if wildcard(value):
            continue
        if (value.startswith("//") or "." in value or ":" in value or
              len(value) >= 7 and _NUMBER.fullmatch(value)):
            target = inspect_target(value)
            if target.kind in {"metadata", "internal"}:
                yield index, target


BIND_FLAGS = {"--bind", "--host", "--listen", "--address", "--bind-address", "-b"}
CORS_FLAGS = {"--cors", "--cors-origin", "--allow-origin", "--allow-origins"}
OPEN_FLAGS = {"--no-auth", "--allow-all-origins"}
_WILDCARD = re.compile(r"(0\.0\.0\.0|\[::\]|::|\*)(:\d{1,5})?")


def wildcard(value: str) -> re.Match | None:
    return _WILDCARD.fullmatch(value.strip().strip("'\""))


def option_pair(arg: str) -> tuple[str, str | None]:
    parts = re.split(r"[=\s]+", arg.strip(), maxsplit=1)
    return parts[0].lower(), (parts[1].strip("'\"") if len(parts) > 1 else None)


def unsafe_args(args: list[str]) -> Iterator[tuple[int, str, int]]:
    """Yield (start, issue, consumed tokens) so both modes use the same grammar."""
    i = 0
    while i < len(args):
        flag, value = option_pair(args[i])
        span = 1
        if flag in BIND_FLAGS | CORS_FLAGS and value is None and i + 1 < len(args):
            value, span = args[i + 1].strip().strip("'\""), 2
        if (flag in OPEN_FLAGS and value is None and i + 1 < len(args)
                and args[i + 1].lower() in {"false", "0", "off", "no"}):
            i += 2
            continue
        if flag in OPEN_FLAGS and (value or "true").lower() not in {"false", "0", "off", "no"}:
            yield i, ("mcp-no-auth" if flag == "--no-auth" else "mcp-open-cors"), 1
        elif flag in CORS_FLAGS and value == "*":
            yield i, "mcp-open-cors", span
            i += span - 1
        elif flag in BIND_FLAGS and value and wildcard(value):
            yield i, "mcp-wildcard-bind", span
            i += span - 1
        elif wildcard(args[i]) and (args[i].strip() != "*" or i == 0 or
                                   not args[i - 1].startswith("-")):
            yield i, "mcp-wildcard-bind", 1
        i += 1


def executable(cmd: str) -> str:
    return cmd.strip().strip('"').replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(
        ".exe").removesuffix(".cmd")


def launcher(entry: dict) -> tuple[str, list[str], int]:
    """Return effective launcher, arguments and their offset into the original argv."""
    cmd, args = executable(entry.get("command", "")), entry.get("args", [])
    if cmd in {"mcp-runtime-guard", "py", "python", "python3"} and "--" in args:
        end = args.index("--")
        if "proxy" in args[:end] and end + 1 < len(args):
            child = executable(args[end + 1])
            if child in {"uvx", "npx"}:
                return child, args[end + 2:], end + 2
    return cmd, args, 0


_VERSION = r"(?:0|[1-9][0-9]*)"
_PRE = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_PIN = re.compile(
    rf"(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+@{_VERSION}\.{_VERSION}\.{_VERSION}"
    rf"(?:-{_PRE}(?:\.{_PRE})*)?(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
)
_YES = {"-y", "--yes", "--yes=true"}
_VALUE_OPTIONS = {
    "--registry", "--cache", "--userconfig", "--prefix", "--loglevel",
    "--npm", "--index", "--index-url", "--default-index", "--python", "--directory",
    "--extra-index-url", "--cache-dir", "--with", "--env-file",
}
_REMOTE_SOURCE = re.compile(r"(?i)(?:^|@\s*)(?:git\+|git://|https?://|ssh://|git@)")
_COMMIT = re.compile(r"@(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})(?=[?#]|$)")
_HASH = re.compile(r"(?:^|&)sha256=[0-9a-fA-F]{64}(?=&|$)", re.IGNORECASE)


def _uv_unpinned(spec: str) -> bool:
    if not _REMOTE_SOURCE.search(spec):
        return False
    source, _, fragment = spec.partition("#")
    path = source.partition("?")[0]
    if ("git+" in path.lower() or re.search(r"\.git(?:@|$)", path, re.IGNORECASE)
            or path.lower().startswith(("git:", "git@", "ssh:"))):
        return not _COMMIT.search(path)
    return not _HASH.search(fragment)


def _selectors(entry: dict) -> Iterator[tuple[int, str | None]]:
    """Identify even safe selectors so they never acquire endpoint retry policy."""
    cmd, args, offset = launcher(entry)
    if cmd not in {"npx", "uvx"}:
        return
    yes = False
    if cmd == "npx":
        env = entry.get("env")
        if isinstance(env, dict):
            for ek, ev in env.items():
                if str(ek).lower() in {"npm_config_yes", "npm_config_y"} and str(ev).strip().lower() in {"1", "true", "yes"}:
                    yes = True
                    break
    specs = []
    explicit = False
    i = 0
    while i < len(args):
        token = args[i]
        flag, eq, value = token.partition("=")
        if token in _YES:
            yes = True
        elif token in {"--no-yes", "--yes=false"}:
            yes = False
        elif flag in ({"-p", "--package"} if cmd == "npx" else {"--from", "--with"}):
            explicit = explicit or flag != "--with"
            if not eq and i + 1 < len(args):
                i += 1
                value = args[i]
            specs.append((i, value))
        elif flag in _VALUE_OPTIONS:
            i += int(not eq)
        elif token == "--":
            if not explicit and i + 1 < len(args):
                specs.append((i + 1, args[i + 1]))
            break
        elif not token.startswith("-"):
            if not explicit:
                specs.append((i, token))
            break
        i += 1
    for index, spec in specs:
        issue = None
        if cmd == "npx" and yes and not _PIN.fullmatch(spec):
            issue = "mcp-unpinned-npx"
        elif cmd == "uvx" and _uv_unpinned(spec):
            issue = "mcp-unpinned-uvx"
        yield index + offset, issue


def package_issues(entry: dict) -> Iterator[tuple[int, str]]:
    for index, issue in _selectors(entry):
        if issue:
            yield index, issue


def valid_timeout(value) -> bool:
    return (type(value) is int and value > 0) or (
        type(value) is float and math.isfinite(value) and value > 0
    )


def valid_retries(value) -> bool:
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class Rule:
    severity: str
    asi: str
    cwe: str
    title: str
    remedy: str


RULES = {
    "mcp-http-plaintext": Rule("HIGH", "ASI07", "319", "Cleartext remote HTTP",
                               "Verify TLS support and use an authenticated HTTPS endpoint."),
    "mcp-imds": Rule("CRITICAL", "ASI02", "918", "Cloud metadata destination",
                     "Remove the metadata target and restrict outbound destinations."),
    "mcp-ssrf": Rule("CRITICAL", "ASI02", "918", "Internal or disguised local destination",
                     "Confirm intent, allowlist approved origins and restrict network egress."),
    "mcp-header-secret": Rule("HIGH", "ASI03", "798", "Literal credential in an HTTP header",
                              "Rotate the value and supply credentials at runtime."),
    "mcp-query-secret": Rule("HIGH", "ASI03", "598", "Literal credential in a URL query",
                             "Rotate the value and remove credentials from the URL."),
    "mcp-url-userinfo": Rule("HIGH", "ASI03", "598", "Literal URL user information",
                             "Remove URL credentials and configure an authorized secret provider."),
    "mcp-wildcard-bind": Rule("HIGH", "ASI07", "668", "Wildcard listener",
                              "Bind to loopback or a specifically approved interface."),
    "mcp-open-cors": Rule("HIGH", "ASI07", "942", "Unrestricted cross-origin access",
                          "Remove wildcard CORS and allowlist trusted origins."),
    "mcp-no-auth": Rule("HIGH", "ASI07", "306", "Authentication disabled",
                        "Remove the disabling flag and verify authentication is enforced."),
    "mcp-name-shadow": Rule("HIGH", "ASI01", "706", "Conflicting MCP server identity",
                            "Compare launches and assign a unique name to each approved server."),
    "mcp-unpinned-npx": Rule("HIGH", "ASI04", "1357", "Automatic npx install lacks an exact version",
                             "Remove automatic consent and pin a reviewed SemVer."),
    "mcp-unpinned-uvx": Rule("HIGH", "ASI04", "1357", "Floating uvx remote package",
                             "Verify and pin a full Git commit or an archive SHA-256 digest."),
    "mcp-timeout": Rule("MEDIUM", "ASI08", "400", "Missing or invalid request timeout",
                         "Set a positive deadline in the client or supervising transport."),
    "mcp-max-retries": Rule("MEDIUM", "ASI08", "400", "Missing or invalid retry limit",
                             "Set a finite nonnegative integer retry budget with backoff."),
    "mcp-invalid-endpoint": Rule("HIGH", "ASI07", "20", "Malformed or unsupported remote endpoint",
                                  "Supply an unambiguous HTTP or HTTPS endpoint and verify its host."),
}


def server_issues(entry: dict) -> Iterator[tuple[str, str]]:
    """Emit only catalog IDs and schema-controlled locations, never config values."""
    declared_remote = any(entry.get(k, "").lower() in TRANSPORTS for k in ("type", "transport"))
    remote = False
    has_target = False
    args = entry.get("args", [])
    for key, val in header_items(entry):
        if header_literal(key, val):
            yield "mcp-header-secret", "headers"
            break
    for i, arg in enumerate(args):
        value = re.sub(r"^(?:--header|-H)[= ]+", "", arg, flags=re.IGNORECASE)
        name, colon, val = value.partition(":")
        if colon and header_literal(name, val):
            yield "mcp-header-secret", f"args[{i}]"
        if "?" in arg and query_literal(arg):
            yield "mcp-query-secret", f"args[{i}]"
    for i, issue, _ in unsafe_args(args):
        yield issue, f"args[{i}]"
    packages = dict(_selectors(entry))
    for i, issue in packages.items():
        if issue:
            yield issue, f"args[{i}]"

    def targets():
        for key in URL_KEYS:
            if key in entry:
                yield key, inspect_target(entry[key]), True
        for i, target in arg_targets(args):
            flag = option_pair(args[i])[0]
            previous = args[i - 1].lower() if i else ""
            ignored = CORS_FLAGS | {"--registry", "--index-url", "--extra-index-url", "--default-index"}
            yield f"args[{i}]", target, i not in packages and {flag, previous}.isdisjoint(ignored)

    for field, target, service in targets():
        has_target = True
        remote |= service and target.kind != "loopback"
        if target.invalid or (field in URL_KEYS and target.kind != "dynamic"
                              and target.scheme not in {"http", "https"}
                              and target.kind not in {"metadata", "internal"}):
            yield "mcp-invalid-endpoint", field
        if target.scheme == "http" and target.kind != "loopback":
            yield "mcp-http-plaintext", field
        if target.kind in {"internal", "metadata"}:
            yield ("mcp-imds" if target.kind == "metadata" else "mcp-ssrf"), field
        if target.query_secret:
            yield "mcp-query-secret", field
        if target.userinfo:
            yield "mcp-url-userinfo", field
    if declared_remote and not has_target:
        yield "mcp-invalid-endpoint", "transport"
        remote = True
    if remote:
        if not valid_timeout(entry.get("timeout")):
            yield "mcp-timeout", "timeout"
        if not valid_retries(entry.get("maxRetries")):
            yield "mcp-max-retries", "maxRetries"


def _identity(entry: dict) -> tuple:
    """Ignore endpoint spelling aliases, header changes and timeout tuning."""
    urls = []
    for key in URL_KEYS:
        if key not in entry:
            continue
        url = entry[key].strip()
        try:
            u = urlsplit(url)
            port = u.port
            if (u.scheme, port) in {("https", 443), ("http", 80)}:
                port = None
            if u.hostname:
                url = (u.scheme, u.hostname.casefold().rstrip("."), port, u.path or "/", u.query)
        except ValueError:
            pass
        urls.append(url)
    return (entry.get("command", "").strip(), tuple(entry.get("args", [])), frozenset(urls))


def _finding(rule_id, number, doc_id, location, related="") -> dict:
    rule = RULES[rule_id]
    standards = rule.asi + (" · ASI07" if rule_id in {"mcp-imds", "mcp-ssrf"} else "")
    return {"id": f"AUD-{number:03d}", "rule_id": rule_id, "severity": rule.severity,
                "category": "MCP HTTP/SSE", "title": rule.title, "location": location,
                "evidence": ("first_definition=" + related if related else rule_id),
                "standards": f"OWASP {standards} · CWE-{rule.cwe}", "remediation": rule.remedy,
                "priority": "P1" if rule.severity == "MEDIUM" else "P0", "asi": rule.asi,
                "artifact_path": doc_id, "start_line": None}


def audit_configs(configs: Iterable[dict] | Mapping[str, dict], *, start_idx: int = 1) -> list[dict]:
    """Scan ordered documents together. Mapping labels and file paths stay private."""
    if type(start_idx) is not int or start_idx < 1:
        raise ValueError("start_idx must be a positive integer")
    if isinstance(configs, Mapping):
        configs = configs.values()
    results = []
    seen = {}
    for n, config in enumerate(configs, 1):
        validate_config(config)
        doc = f"config-{n:03d}.json"
        for root, pos, name, entry in iter_servers(config):
            loc = f"{doc}#{root}[{pos}]"
            key = _safe_nfkc(name, limit=255).strip().casefold()
            identity = _identity(entry)
            first, ref = seen.setdefault(key, (identity, loc))
            if first != identity:
                results.append(_finding("mcp-name-shadow", start_idx + len(results), doc, loc, ref))
            for rule_id, field in dict.fromkeys(server_issues(entry)):
                results.append(_finding(rule_id, start_idx + len(results), doc, f"{loc}.{field}"))
    return results


def audit_config(config: dict, *, start_idx: int = 1) -> list[dict]:
    return audit_configs([config], start_idx=start_idx)


def audit_files(paths: Iterable[str | Path], *, start_idx: int = 1) -> list[dict]:
    return audit_configs((load_config(p) for p in paths), start_idx=start_idx)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments. Use --help for syntax.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("files", nargs="+", type=Path, metavar="CONFIG")
    parser.add_argument("--fix-preview", action="store_true", help="Print redacted suggestions only")
    parser.add_argument("--fail-on", choices=("none", "critical", "high", "medium"), default="none")
    args = parser.parse_args(argv)
    try:
        docs = [load_config(path) for path in args.files]
        rows = audit_configs(docs)
        report = {"version": VERSION, "configs": len(docs),
                  "servers": sum(1 for d in docs for _ in iter_servers(d)), "findings": rows}
        if args.fix_preview:
            if __package__:
                from .aak_fix_preview import fix_preview
            else:
                from aak_fix_preview import fix_preview
            report["previews"] = [fix_preview(d) for d in docs]
        print(json.dumps(report, ensure_ascii=True, allow_nan=False, indent=2))
    except ConfigError:
        print("MCP input error. No report generated.", file=sys.stderr)
        return 1
    levels = ("medium", "high", "critical", "none")
    return 2 if any(levels.index(f["severity"].lower()) >= levels.index(args.fail_on)
                    for f in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
