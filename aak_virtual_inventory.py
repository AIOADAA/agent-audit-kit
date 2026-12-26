"""Clean-room v2.2.0 virtual archive containment and config overlay checker (stdlib only).

Metadata-only validation (never extracts archives, follows host symlinks, or runs package managers):
  - validate_virtual_archive: parent-relative symlink resolution without collapsing `..` first,
    root-escape refusal, backslashes/drives/NUL/device-name refusal, NFC+casefold collision checks.
  - check_config_overlay: project-vs-user shadowing refusal, cross-layer merge prohibition,
    exact 3-part semver pin enforcement (`PIN_REQUIRED` vs `PIN_MATCH`).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

MAX_ENTRIES = 4_096
MAX_PATH_BYTES = 1_024
MAX_LINK_HOPS = 16
MAX_COMPONENT_VISITS = 262_144
_EXACT_SEMVER_RE = re.compile(r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$")
_WIN_DEVICE_RE = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class InventoryDecision:
    outcome: str  # "BLOCK" | "REVIEW" | "PASS"
    reason: str
    resolved: str = ""


def _bad_component(part: str, *, allow_dot_parent: bool = False) -> bool:
    if allow_dot_parent and part in {".", ".."}:
        return False
    if not part or "\x00" in part or "\\" in part or ":" in part:
        return True
    if part in {".", ".."}:
        return True
    return bool(part.endswith((".", " ")) or _WIN_DEVICE_RE.fullmatch(part))


def _validate_member_path(path: str, *, allow_dot_parent: bool = False) -> list[str] | None:
    if not isinstance(path, str) or not path or path.startswith("/") or len(path.encode("utf-8", "replace")) > MAX_PATH_BYTES:
        return None
    parts = path.split("/")
    if any(_bad_component(p, allow_dot_parent=allow_dot_parent) for p in parts):
        return None
    return parts


def validate_virtual_archive(
    files: list[str],
    link: str | None = None,
    target: str | None = None,
) -> InventoryDecision:
    """Validate virtual regular files and an optional parent-relative symlink target."""
    if len(files) > MAX_ENTRIES:
        return InventoryDecision("BLOCK", "ENTRY_LIMIT")
    folded: dict[str, str] = {}
    regular: set[str] = set()
    dirs: set[str] = set()
    for f in files:
        parts = _validate_member_path(f, allow_dot_parent=False)
        if parts is None:
            return InventoryDecision("BLOCK", "INVALID_PATH")
        key = unicodedata.normalize("NFC", f).casefold()
        if key in folded and folded[key] != f:
            return InventoryDecision("BLOCK", "CASEFOLD_COLLISION")
        folded[key] = f
        regular.add(f)
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))

    # Reject file/directory prefix conflicts
    if regular & dirs:
        return InventoryDecision("BLOCK", "TYPE_CONFLICT")

    if link is None and target is None:
        return InventoryDecision("PASS", "INVENTORY_OK")
    if link is None or target is None:
        return InventoryDecision("BLOCK", "INVALID_LINK")

    link_parts = _validate_member_path(link, allow_dot_parent=False)
    target_parts = _validate_member_path(target, allow_dot_parent=True)
    if link_parts is None or target_parts is None:
        return InventoryDecision("BLOCK", "INVALID_LINK")

    # Resolve strictly from the link's parent directory stack without collapsing `..` first
    stack = list(link_parts[:-1])
    visits = 0
    for comp in target_parts:
        visits += 1
        if visits > MAX_COMPONENT_VISITS:
            return InventoryDecision("BLOCK", "WORK_LIMIT")
        if comp == ".":
            continue
        if comp == "..":
            if not stack:
                return InventoryDecision("BLOCK", "ROOT_ESCAPE")
            stack.pop()
        else:
            stack.append(comp)
    resolved = "/".join(stack)
    if not resolved or resolved not in regular and resolved not in dirs:
        return InventoryDecision("BLOCK", "MISSING_TARGET")
    return InventoryDecision("PASS", "LINK_CONTAINED", resolved=resolved)


def check_exact_pin(version: str, locked_version: str | None = None) -> InventoryDecision:
    """Require an exact 3-part ASCII decimal semver matching an optional independent lock."""
    if not isinstance(version, str) or not _EXACT_SEMVER_RE.fullmatch(version):
        return InventoryDecision("BLOCK", "PIN_REQUIRED")
    if locked_version is not None and version != locked_version:
        return InventoryDecision("BLOCK", "PIN_MISMATCH")
    return InventoryDecision("PASS", "PIN_MATCH", resolved=version)


def check_config_overlay(
    user_version: str,
    project_version: str | None = None,
    *,
    winner: str = "user",
    locked_version: str | None = None,
    approved_project_replacement: bool = False,
) -> InventoryDecision:
    """Evaluate user-vs-project config precedence without silent fallback."""
    if project_version is not None and winner != "approved-project" and not approved_project_replacement:
        return InventoryDecision("BLOCK", "UNAPPROVED_SHADOW")
    effective = project_version if (project_version is not None and (winner == "approved-project" or approved_project_replacement)) else user_version
    return check_exact_pin(effective, locked_version=locked_version)
