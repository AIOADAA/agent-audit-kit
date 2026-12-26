"""Clean-room v2.2.0 virtual archive containment & config overlay tests."""
from __future__ import annotations

from aak_virtual_inventory import (
    check_config_overlay,
    check_exact_pin,
    validate_virtual_archive,
)


def test_virtual_archive_symlink_resolution() -> None:
    # Escape past root even though decoy root `index` exists -> BLOCK / ROOT_ESCAPE
    d1 = validate_virtual_archive(["index", "annex/index"], link="annex/aisle/card", target="../../../index")
    assert d1.outcome == "BLOCK" and d1.reason == "ROOT_ESCAPE"
    # Contained parent-relative link -> PASS / LINK_CONTAINED
    d2 = validate_virtual_archive(["index", "annex/index"], link="annex/aisle/card", target="../index")
    assert d2.outcome == "PASS" and d2.reason == "LINK_CONTAINED" and d2.resolved == "annex/index"
    # Backslash / Windows device name / casefold collision -> BLOCK
    assert validate_virtual_archive(["a\\b"]).outcome == "BLOCK"
    assert validate_virtual_archive(["CON.txt"]).outcome == "BLOCK"
    assert validate_virtual_archive(["Tool.json", "tool.json"]).reason == "CASEFOLD_COLLISION"


def test_config_overlay_and_exact_pin() -> None:
    # Wildcard project version -> BLOCK / PIN_REQUIRED
    d1 = check_config_overlay("2.4.0", "2.4.*", winner="approved-project", locked_version="2.4.1")
    assert d1.outcome == "BLOCK" and d1.reason == "PIN_REQUIRED"
    # Exact matching project version -> PASS / PIN_MATCH
    d2 = check_config_overlay("2.4.0", "2.4.1", winner="approved-project", locked_version="2.4.1")
    assert d2.outcome == "PASS" and d2.reason == "PIN_MATCH"
    # Unapproved shadowing even with exact version -> BLOCK
    d3 = check_config_overlay("2.4.0", "2.4.1", winner="project", locked_version="2.4.1")
    assert d3.outcome == "BLOCK" and d3.reason == "UNAPPROVED_SHADOW"
    # Direct pin checks
    assert check_exact_pin("latest").reason == "PIN_REQUIRED"
    assert check_exact_pin("01.2.3").reason == "PIN_REQUIRED"
    assert check_exact_pin("1.2.3", locked_version="1.2.4").reason == "PIN_MISMATCH"
    assert check_exact_pin("1.2.3", locked_version="1.2.3").outcome == "PASS"


def test_wave6_regressions_trie_eloop_prefix_and_superscript_device() -> None:
    # Recursive self-loop symlink & nonexistent intermediate rejected
    assert validate_virtual_archive(["safe"], "loop", "loop/../safe").outcome == "BLOCK"
    assert validate_virtual_archive(["safe"], "loop", "missing/../safe").outcome == "BLOCK"
    # Symlink colliding with implied dir or existing file rejected
    assert validate_virtual_archive(["safe", "victim/data"], "victim", "safe").outcome == "BLOCK"
    assert validate_virtual_archive(["safe", "victim"], "victim", "safe").outcome == "BLOCK"
    # Implicit directory casefold collision rejected
    assert validate_virtual_archive(["A", "a/child"]).outcome == "BLOCK"
    # Windows superscript reserved device names rejected
    assert validate_virtual_archive(["COM\u00b9.txt"]).outcome == "BLOCK"
    assert validate_virtual_archive(["LPT\u00b2"]).outcome == "BLOCK"
