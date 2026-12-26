"""Regression tests for Dual-Key Chonnam Adversarial Audit Wave 2 (2026-12-26)."""
import agent_audit_pro as aap


def test_w2_atomic_write_uses_mkstemp_not_predictable_tmp(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("ORIGINAL", encoding="utf-8")
    pred = tmp_path / ".report.html.tmp"
    # Even if attacker pre-creates a predictable .tmp file/symlink, destination is untouched via mkstemp
    pred.write_text("PLANTED", encoding="utf-8")
    dest = tmp_path / "report.html"
    aap._atomic_write_text(dest, "SAFE")
    assert dest.read_text(encoding="utf-8") == "SAFE"
    assert pred.read_text(encoding="utf-8") == "PLANTED"


def test_w2_attached_python_c_does_not_spoof_runtime_guard():
    wrapped, _, _ = aap._parse_proxy_wrapper("python3", ["-cprint(123)#/mcp_runtime_guard.py", "proxy", "--", "safe-server"])
    assert wrapped is False


def test_w2_docker_privileged_true_and_publish_wildcard():
    issues = aap._find_isolation_issues("docker", ["run", "--privileged=true", "-p", "0.0.0.0:8080:80", "nginx"])
    assert "docker_privileged" in issues
    assert "wildcard_bind" in issues


def test_w2p2_max_files_incomplete_fails_closed_ci_gate(tmp_path, monkeypatch):
    import agent_audit_pro as aap
    monkeypatch.setattr(aap, "MAX_FILES", 1)
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
    (ws / "b.py").write_text("eval(user_input)\n", encoding="utf-8")
    out_html = tmp_path / "report.html"
    out_json = tmp_path / "report.json"
    rc = aap.main([
        "--workspace", str(ws),
        "--out", str(out_html),
        "--json", str(out_json),
        "--fail-on", "high",
    ])
    assert rc == 2
    import json
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["scan_metadata"]["incomplete"] is True
    assert data["scan_metadata"]["files_truncated"] is True


def test_w2p2_finding_detail_cap_preserves_counts_and_max_severity(tmp_path):
    import agent_audit_pro as aap
    ws = tmp_path / "ws_cap"
    ws.mkdir()
    # Two zero-width lines followed by a HIGH finding (eval) — cap at 1 retained detail
    (ws / "noisy.py").write_text("\u200b\n\u200b\neval(user_input)\n", encoding="utf-8")
    findings, scanned, meta = aap.scan_workspace_with_meta(
        ws, max_findings_per_file=1, max_total_findings=1
    )
    assert scanned == 1
    assert len(findings) == 1
    assert meta["findings_truncated"] >= 2
    assert meta["total_rule_hits"] >= 3
    assert meta["max_severity_seen"] in {"HIGH", "CRITICAL"}
