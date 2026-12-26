"""Clean-room v2.2.0 virtual archive containment and config overlay checker (Wave 6 hardened).

Metadata-only validation (never extracts archives, follows host symlinks, or runs package managers):
  - validate_virtual_archive: component-trie namespace collision detection (NFC+casefold on
    ALL prefixes including implied dirs & symlink), cumulative component budget, Windows
    superscript device names (COM¹²³/LPT¹²³), and step-by-step symlink resolution enforcing
    missing/non-directory intermediates, ELOOP self-loops, and MAX_LINK_HOPS.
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
_WIN_DEVICE_RE = re.compile(r"^(?:CON|PRN|AUX|NUL|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])(?:\..*)?$", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class InventoryDecision:
    outcome: str  # "BLOCK" | "REVIEW" | "PASS"
    reason: str
    resolved: str = ""


def _bad_component(part: str, *, allow_dot_parent: bool = False) -> bool:
    if allow_dot_parent and part in {".", ".."}:
        return False
    if not part or "\x00" in part or "\\" in part or ":" in part or part in {".", ".."}:
        return True
    return bool(part.endswith((".", " ")) or _WIN_DEVICE_RE.fullmatch(part))


def _validate_member_path(path: str, *, allow_dot_parent: bool = False) -> list[str] | None:
    if not isinstance(path, str) or not path or path.startswith("/") or len(path.encode("utf-8", "replace")) > MAX_PATH_BYTES:
        return None
    parts = path.split("/")
    if any(_bad_component(p, allow_dot_parent=allow_dot_parent) for p in parts):
        return None
    return parts


def _fold(comp: str) -> str:
    return unicodedata.normalize("NFC", comp).casefold()


def validate_virtual_archive(
    files: list[str],
    link: str | None = None,
    target: str | None = None,
) -> InventoryDecision:
    """Validate virtual regular files and an optional parent-relative symlink target."""
    if len(files) > MAX_ENTRIES:
        return InventoryDecision("BLOCK", "ENTRY_LIMIT")

    # Component trie: node = {"__kind__": "dir"|"file"|"link", "__raw__": str, "__children__": dict}
    root: dict = {"__kind__": "dir", "__children__": {}}
    visits = 0

    def _insert(parts: list[str], leaf_kind: str) -> InventoryDecision | None:
        nonlocal visits
        cur = root
        for i, raw in enumerate(parts):
            visits += 1
            if visits > MAX_COMPONENT_VISITS:
                return InventoryDecision("BLOCK", "WORK_LIMIT")
            fkey = _fold(raw)
            is_last = i == len(parts) - 1
            ch = cur["__children__"]
            if fkey in ch:
                existing = ch[fkey]
                if existing["__raw__"] != raw:
                    return InventoryDecision("BLOCK", "CASEFOLD_COLLISION")
                if is_last:
                    return InventoryDecision("BLOCK", "TYPE_CONFLICT")
                if existing["__kind__"] != "dir":
                    return InventoryDecision("BLOCK", "TYPE_CONFLICT")
                cur = existing
            else:
                node = {"__kind__": leaf_kind if is_last else "dir", "__raw__": raw, "__children__": {}}
                ch[fkey] = node
                cur = node
        return None

    for f in files:
        parts = _validate_member_path(f, allow_dot_parent=False)
        if parts is None:
            return InventoryDecision("BLOCK", "INVALID_PATH")
        err = _insert(parts, "file")
        if err is not None:
            return err

    if link is None and target is None:
        return InventoryDecision("PASS", "INVENTORY_OK")
    if link is None or target is None:
        return InventoryDecision("BLOCK", "INVALID_LINK")

    link_parts = _validate_member_path(link, allow_dot_parent=False)
    target_parts = _validate_member_path(target, allow_dot_parent=True)
    if link_parts is None or target_parts is None:
        return InventoryDecision("BLOCK", "INVALID_LINK")

    err = _insert(link_parts, "link")
    if err is not None:
        return err

    # Step-by-step resolution from link's parent stack verifying every intermediate node
    stack = list(link_parts[:-1])
    hops = 0
    seen_links: set[tuple[str, ...]] = set()
    queue = list(target_parts)
    while queue:
        visits += 1
        if visits > MAX_COMPONENT_VISITS:
            return InventoryDecision("BLOCK", "WORK_LIMIT")
        comp = queue.pop(0)
        if comp == ".":
            continue
        if comp == "..":
            if not stack:
                return InventoryDecision("BLOCK", "ROOT_ESCAPE")
            stack.pop()
            continue
        cand = [*stack, comp]
        cur = root
        node = None
        for p in cand:
            node = cur["__children__"].get(_fold(p))
            if node is None or node["__raw__"] != p:
                return InventoryDecision("BLOCK", "MISSING_TARGET")
            cur = node
        if node is None:
            return InventoryDecision("BLOCK", "MISSING_TARGET")
        if node["__kind__"] == "link":
            hops += 1
            key = (tuple(cand), tuple(queue))
            if hops > MAX_LINK_HOPS or key in seen_links:
                return InventoryDecision("BLOCK", "SYMLINK_LOOP")
            seen_links.add(key)
            # Only one symlink registered in this metadata API; hitting it again is a self-loop.
            return InventoryDecision("BLOCK", "SYMLINK_LOOP")
        if queue and node["__kind__"] != "dir":
            return InventoryDecision("BLOCK", "NOT_DIRECTORY")
        stack.append(comp)

    resolved = "/".join(stack)
    if not resolved:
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
    effective = (
        project_version
        if (project_version is not None and (winner == "approved-project" or approved_project_replacement))
        else user_version
    )
    return check_exact_pin(effective, locked_version=locked_version)
