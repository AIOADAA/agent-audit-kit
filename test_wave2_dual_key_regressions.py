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
