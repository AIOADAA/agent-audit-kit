"""Regression tests for Dual-Key Chonnam Adversarial Code Audit (2026-12-26)."""
import json

import pytest

import aak_fix_preview as fp
import aak_http_sse_auditor as aud


def test_f1_idna_soft_hyphen_imds_detected():
    cfg = aud.loads_config(json.dumps({
        "mcpServers": {"x": {"url": "https://metadata.google.in\u00adternal/", "timeout": 10, "maxRetries": 0}}
    }))
    rows = aud.audit_config(cfg)
    assert any(r["rule_id"] == "mcp-imds" for r in rows), rows


def test_f2_empty_hex_ipv4_internal_detected():
    cfg = aud.loads_config(json.dumps({
        "mcpServers": {"x": {"url": "https://10.0x.0.1/", "timeout": 10, "maxRetries": 0}}
    }))
    rows = aud.audit_config(cfg)
    assert any(r["rule_id"] == "mcp-ssrf" for r in rows), rows


def test_f3_embedded_http_url_does_not_hide_protocol_relative_imds():
    cfg = aud.loads_config(json.dumps({
        "mcpServers": {"x": {"command": "client", "args": ["--url=//169.254.169.254/latest/meta-data/?next=https://example.com"], "timeout": 10, "maxRetries": 0}}
    }))
    rows = aud.audit_config(cfg)
    assert any(r["rule_id"] == "mcp-imds" and r["location"].endswith(".args[0]") for r in rows), rows


def test_f4_semicolon_in_query_does_not_hide_literal_secret():
    assert aud.query_literal("https://example.com/?token=;hardcodedSecret123") is True


def test_f5_npm_config_yes_env_flags_unpinned_npx():
    issues = list(aud.package_issues({"command": "npx", "args": ["fixture@latest"], "env": {"npm_config_yes": "true"}}))
    assert issues == [(0, "mcp-unpinned-npx")], issues


def test_f6_oversized_server_name_rejected_before_nfkc():
    with pytest.raises(aud.ConfigError):
        aud.audit_config({"mcpServers": {"x" * 256: {"command": "fixture"}}})


def test_fix_preview_f1_linear_diff_and_json_cli_skips_diff(tmp_path, monkeypatch):
    cfg = {"mcpServers": {f"s{i}": {"url": "http://example.org"} for i in range(100)}}
    res = fp.fix_preview(cfg)
    assert "http://remote.invalid" in res["diff"] and "https://remote.invalid" in res["diff"]
    p = tmp_path / "cfg.json"
    p.write_text(json.dumps({"mcpServers": {"s0": {"url": "http://example.org"}}}), encoding="utf-8")
    called = []
    monkeypatch.setattr(fp, "_bounded_diff", lambda *a, **k: called.append(1) or "")
    assert fp.main([str(p), "--format", "json"]) == 0
    assert called == []


def test_fix_preview_f2_api_key_header_args_remediated():
    raw_secret = "sk-live-1234567890abcdef"
    res1 = fp.fix_preview({"mcpServers": {"s": {"command": "node", "args": ["--header", f"api-key: {raw_secret}"]}}})
    assert res1["hardened"]["mcpServers"]["server-001"]["args"] == ["--header", "api-key: ${MCP_AUTH_TOKEN}"], res1
    assert raw_secret not in res1["diff"] and raw_secret not in json.dumps(res1["hardened"])
    res2 = fp.fix_preview({"mcpServers": {"s": {"command": "node", "args": [f"--header=api-key: {raw_secret}"]}}})
    assert res2["hardened"]["mcpServers"]["server-001"]["args"] == ["--header=api-key: ${MCP_AUTH_TOKEN}"], res2
