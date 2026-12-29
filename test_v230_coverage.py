import json
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest

import aak_http_sse_auditor as mcp
import agent_audit_pro as audit


def test_versions(tmp_path):
    project = tomllib.loads(Path(__file__).with_name('pyproject.toml').read_text('utf8'))['project']
    assert project['version'] == audit.VERSION == mcp.VERSION == '2.3.0'
    assert project['dependencies'] == []
    assert audit.render_sarif(audit.run_audit(tmp_path, 'test'))['version'] == '2.1.0'


@pytest.mark.parametrize('reverse', [False, True])
def test_probe_coverage(tmp_path, reverse):
    paths = []
    for name, root in [('.mcp.json', 'servers'), ('.vscode/mcp.json', 'mcpServers'),
                       ('.cursor/mcp.json', 'servers')]:
        path = tmp_path / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({root: {'app': {'command': 'node'}}}), 'utf8')
        paths.append(path)
    if reverse:
        paths.reverse()
    with patch.object(mcp, 'load_config', wraps=mcp.load_config) as load:
        report = audit.run_audit(tmp_path, 'test', paths[0], extra_mcp_configs=tuple(paths[1:]), probe_sandbox=True)
        assert load.call_count == 3
    coverage = report['scan_metadata']['probe_coverage']
    assert [c['root'] for c in coverage] == ['servers', 'mcpServers', 'servers']
    assert sum(c['target_count'] for c in coverage) == report['mcp_servers_checked'] == 3
    assert all(c['performed_count'] == 1 for c in coverage)
    assert len([r for r in report['probe_results'] if r['status'] == 'FAIL']) == 3


def test_empty_and_omitted(tmp_path):
    path = tmp_path / '.mcp.json'
    path.write_text('{"servers":{},"mcpServers":{}}', 'utf8')
    for config in (None, path):
        report = audit.run_audit(tmp_path, 'test', config, probe_sandbox=True)
        assert report['scan_metadata']['mcp_structural_check'] == ('SKIP' if config is None else 'PERFORMED')
        assert {r['status'] for r in report['probe_results']} == {'SKIP'}
        assert all(c['target_count'] == c['performed_count'] == 0 for c in report['scan_metadata']['probe_coverage'])


@pytest.mark.parametrize('host,expected', [
    ('metadata.goog', 'mcp-imds'), ('MeTaDaTa.GoOg.', 'mcp-imds'),
    ('metadata.google.internal', 'mcp-imds'), ('169.254.170.2', 'mcp-imds'),
    ('169.254.170.3', 'mcp-ssrf'), ('notmetadata.goog', None), ('metadata.goog.example.org', None),
    ('169.254.169.254', 'mcp-imds'), ('100.100.100.200', 'mcp-imds'),
    ('[fd00:ec2::254]', 'mcp-imds'), ('[::ffff:169.254.169.254]', 'mcp-imds'),
    ('[fd00:ec2::254%25eth0]', 'mcp-imds'), ('2852039166', 'mcp-imds'),
    ('0xa9fea9fe', 'mcp-imds'), ('0251.0376.0251.0376', 'mcp-imds'), ('example.org', None),
])
def test_destination_and_transport(host, expected):
    for scheme in ('http', 'https'):
        entry = {'url': f'{scheme}://{host}/', 'timeout': 10, 'maxRetries': 0}
        rules = {rule for rule, _ in mcp.server_issues(entry)}
        assert rules & {'mcp-imds', 'mcp-ssrf'} == ({expected} if expected else set())
        assert ('mcp-http-plaintext' in rules) == (scheme == 'http')


def test_coverage_and_baseline(tmp_path):
    base = tmp_path / 'baseline.json'
    base.write_text('{"findings":[]}', 'utf8')
    (tmp_path / 'big.md').write_bytes(b'x' * (audit.MAX_FILE_BYTES + 1))
    report = audit.run_audit(tmp_path, 'test', baseline_path=base)
    for lang in ('ko', 'en'):
        page = audit.render_html(report, lang)
        assert 'Scan Coverage Warning' in page and audit.I18N[lang]['diff_head'] in page


def test_walk_error(tmp_path, monkeypatch):
    def denied(root, *, onerror=None, **kwargs):
        if onerror:
            onerror(PermissionError())
        return iter(())
    monkeypatch.setattr(audit.os, 'walk', denied)
    out = tmp_path / 'report.json'
    assert audit.main(['--workspace', str(tmp_path), '--out', str(tmp_path / 'out.html'),
                       '--json', str(out), '--fail-on', 'critical']) == 2
    meta = json.loads(out.read_text('utf8'))['scan_metadata']
    assert meta['incomplete'] and meta['skipped_unreadable'] == 1


@pytest.mark.parametrize('extra', ['"findings":[]', '"x":{"a":1,"a":2}', '"x":NaN',
                                   '"x":Infinity', '"x":-Infinity', '"x":1e999',
                                   '"x":' + '[' * 65 + ']' * 65, '"x":' + '[' * 1500 + ']' * 1500])
def test_invalid_baseline(tmp_path, extra):
    base = tmp_path / 'base.json'
    base.write_text('{"findings":[],' + extra + '}', 'utf8')
    assert audit.compute_baseline_diff([], base)['error'] == 'invalid_baseline_json'


def test_baseline_bytes(tmp_path):
    base = tmp_path / 'base.json'
    for delta in (-1, 0, 1):
        base.write_bytes(b'{"findings":[]}'.ljust(4 * 1024**2 + delta))
        assert ('error' in audit.compute_baseline_diff([], base)) == (delta > 0)


def test_capped_details(tmp_path, monkeypatch):
    (tmp_path / 'file.py').write_text('eval("1")\n' * 3, 'utf8')
    full = audit.run_audit(tmp_path, 'test')
    monkeypatch.setattr(audit, 'MAX_TOTAL_FINDINGS', 1)
    report = audit.run_audit(tmp_path, 'test')
    assert len(report['findings']) == 1
    assert report['risk_score'] == full['risk_score']
    assert 'color:#c2410c">3</strong>' in audit.render_html(report)
