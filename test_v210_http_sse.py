# SPDX-License-Identifier: MIT
"""Offline regression tests. All names, credentials and input files are synthetic."""
from __future__ import annotations

import ast
import contextlib
import copy
import dataclasses
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import aak_fix_preview as fix
import aak_http_sse_auditor as audit

CANARY = "SIMULATED_VALUE_9df81c7"
HERE = Path(__file__).resolve().parent
GUARDS = {"timeout": 12, "maxRetries": 0}


def doc(entry, *, name="demo", root="mcpServers"):
    return {root: {name: entry}}


def ids(entry):
    return [x["rule_id"] for x in audit.audit_config(doc(entry))]


def url_ids(url):
    return ids({"url": url, **GUARDS})


class Destinations(unittest.TestCase):
    def critical(self, url, rule="mcp-ssrf", field="url"):
        results = audit.audit_config(doc({field: url, **GUARDS}))
        row, = [r for r in results if r["rule_id"] == rule]
        self.assertEqual((row["severity"], row["asi"]), ("CRITICAL", "ASI02"))
        self.assertIn("ASI07", row["standards"])

    def test_plaintext_nonlocal(self):
        r, = audit.audit_config(doc({"url": "http://tools.example.com/mcp", **GUARDS}))
        self.assertEqual((r["rule_id"], r["severity"], r["asi"]),
                         ("mcp-http-plaintext", "HIGH", "ASI07"))

    def test_uppercase_scheme(self):
        self.assertEqual(url_ids("HTTP://EXAMPLE.COM:8000/mcp"), ["mcp-http-plaintext"])

    def test_aws_ipv4(self):
        self.critical("http://169.254.169.254/latest/", "mcp-imds")

    def test_alibaba_https_endpoint(self):
        self.critical("https://100.100.100.200/test", "mcp-imds", "endpoint")

    def test_metadata_dns_case_and_trailing_dot(self):
        self.critical("https://METADATA.Google.Internal.:443/", "mcp-imds")

    def test_aws_ipv6(self):
        self.critical("http://[fd00:ec2::254]:80/x", "mcp-imds")

    def test_ipv6_expanded(self):
        self.critical("https://[FD00:0EC2:0:0:0:0:0:0254]/", "mcp-imds")

    def test_bare_ipv6_arg(self):
        self.assertIn("mcp-imds", ids({"args": ["--endpoint", "fd00:ec2::254"]}))

    def test_unbracketed_imds_url_preserves_both_signals(self):
        self.assertCountEqual(url_ids("https://fd00:ec2::254/mcp"),
                              ["mcp-invalid-endpoint", "mcp-imds"])

    def test_ambiguous_backslash_authority(self):
        self.assertCountEqual(url_ids(r"https://127.0.0.1\@169.254.169.254/mcp"),
                              ["mcp-invalid-endpoint", "mcp-url-userinfo", "mcp-imds"])

    def test_ambiguous_backslash_opposite_direction(self):
        self.critical(r"https://10.0.0.1\@example.org")

    def test_mapped_ipv4_dotted(self):
        self.critical("https://[::ffff:192.168.0.41]/sse")

    def test_mapped_ipv4_hex(self):
        self.critical("http://[::FFFF:a9fe:a9fe]/", "mcp-imds")

    def test_mapped_loopback_review(self):
        self.critical("http://[::ffff:127.0.0.1]/mcp")

    def test_decimal_imds(self):
        self.critical("http://2852039166/", "mcp-imds")

    def test_octal_imds(self):
        self.critical("http://0251.0376.0251.0376/", "mcp-imds")

    def test_hex_imds(self):
        self.critical("https://0xa9fea9fe/", "mcp-imds")

    def test_single_octal_loopback(self):
        self.critical("http://017700000001/")

    def test_decimal_loopback(self):
        self.critical("https://2130706433:8000")

    def test_short_form_loopback(self):
        self.critical("https://127.1/mcp")

    def test_mixed_radix_private(self):
        self.critical("http://0xC0.0250.1.8/")

    def test_leading_zero_ambiguity(self):
        self.critical("https://010.000.000.001")

    def test_percent_encoded_host(self):
        self.critical("https://%31%36%39.254.169.254/", "mcp-imds")

    def test_rfc1918_10(self):
        self.critical("https://10.0.8.5")

    def test_rfc1918_172_end(self):
        self.critical("https://172.31.255.255")

    def test_rfc1918_192(self):
        self.critical("https://192.168.13.8")

    def test_tailnet_v4_start(self):
        self.critical("https://100.64.0.0")

    def test_tailnet_v4_end(self):
        self.critical("https://100.127.255.255")

    def test_tailnet_v6(self):
        self.critical("https://[fd7a:115c:a1e0::a]/mcp")

    def test_link_local_scoped(self):
        self.critical("https://[fe80::1%25en0]/mcp")

    def test_zero_address_target(self):
        self.critical("http://0.0.0.0:8080/")

    def test_url_userinfo_cannot_hide_host(self):
        found = url_ids("http://localhost@" + "169.254.169.254/")
        self.assertCountEqual(found, ["mcp-imds", "mcp-http-plaintext", "mcp-url-userinfo"])

    def test_arg_assignment(self):
        rows = ids({"command": "adapter", "args": ["--url=https://10.11.0.2"], **GUARDS})
        self.assertEqual(rows, ["mcp-ssrf"])

    def test_bare_arg_metadata_name(self):
        self.assertIn("mcp-imds", ids({"args": ["metadata.google.internal"]}))

    def test_bare_decimal_arg(self):
        self.assertIn("mcp-imds", ids({"args": ["--target", "2852039166"]}))

    def test_multiple_destinations(self):
        got = ids({"url": "https://example.com", "endpoint": "http://example.com",
                   "args": ["--url", "https://metadata.google.internal"], **GUARDS})
        self.assertCountEqual(got, ["mcp-imds", "mcp-http-plaintext"])

    def test_invalid_brackets_reported_without_traceback(self):
        self.assertIn("mcp-invalid-endpoint", url_ids("https://[broken/"))

    def test_invalid_port_still_inspects_host(self):
        got = url_ids("https://10.0.0.1:65538")
        self.assertCountEqual(got, ["mcp-invalid-endpoint", "mcp-ssrf"])


class BenignAndGuardrails(unittest.TestCase):
    def test_loopback_example_without_limits(self):
        self.assertEqual(ids({"url": "http://127.0.0.1:8080/mcp"}), [])

    def test_ipv6_loopback(self):
        self.assertEqual(ids({"endpoint": "http://[::1]:8080/sse", "type": "sse"}), [])

    def test_localhost_uppercase_with_dot(self):
        self.assertEqual(ids({"url": "HTTP://LOCALHOST.:8123/"}), [])

    def test_localhost_suffix_is_remote(self):
        self.assertEqual(url_ids("http://localhost.example.com/"), ["mcp-http-plaintext"])

    def test_metadata_suffix_is_different(self):
        self.assertEqual(url_ids("https://metadata.google.internal.example.com"), [])

    def test_internal_ip_in_path_only(self):
        self.assertEqual(url_ids("https://example.org/docs/169.254.169.254?note=10.0.0.1"), [])

    def test_cgnat_boundaries(self):
        self.assertEqual(url_ids("https://100.63.255.255"), [])
        self.assertEqual(url_ids("https://100.128.0.0"), [])

    def test_private_boundaries(self):
        self.assertEqual(url_ids("https://172.15.255.255"), [])
        self.assertEqual(url_ids("https://172.32.0.1"), [])

    def test_documentation_address_is_not_rfc1918(self):
        self.assertEqual(url_ids("https://192.0.2.1/mcp"), [])

    def test_mapped_public_ipv4(self):
        self.assertEqual(url_ids("https://[::ffff:8.8.8.8]/mcp"), [])

    def test_public_https_streamable(self):
        self.assertEqual(ids({"url": "https://example.com", "type": "streamable-http", **GUARDS}), [])

    def test_stdio_no_limits_needed(self):
        self.assertEqual(ids({"command": "python", "args": ["app.py", "--port", "8080"]}), [])

    def test_no_remote_limits(self):
        self.assertCountEqual(ids({"type": "sse", "url": "https://tools.example.org/sse"}),
                              ["mcp-timeout", "mcp-max-retries"])

    def test_retry_zero_is_valid(self):
        self.assertEqual(ids({"url": "https://example.org", "maxRetries": 0}), ["mcp-timeout"])

    def test_missing_retries(self):
        self.assertEqual(ids({"endpoint": "https://example.org", "timeout": 0.125}),
                         ["mcp-max-retries"])

    def test_bool_is_not_integer_budget(self):
        self.assertCountEqual(ids({"url": "https://example.org", "timeout": True, "maxRetries": False}),
                              ["mcp-timeout", "mcp-max-retries"])

    def test_negative_limits(self):
        self.assertCountEqual(ids({"url": "https://example.org", "timeout": -1, "maxRetries": -2}),
                              ["mcp-timeout", "mcp-max-retries"])

    def test_affects_vscode_servers(self):
        rows = audit.audit_config(doc({"type": "http", "url": "http://example.org", **GUARDS},
                                      root="servers"))
        self.assertEqual(rows[0]["location"], "config-001.json#servers[1].url")

    def test_windsurf_server_url(self):
        self.assertIn("mcp-imds", ids({"serverUrl": "https://169.254.169.254"}))

    def test_http_url_alias(self):
        self.assertIn("mcp-ssrf", ids({"httpUrl": "http://10.6.4.2"}))


class Credentials(unittest.TestCase):
    def check_header(self, headers, expected):
        found = ids({"command": "bridge", "headers": headers})
        self.assertEqual(found, ["mcp-header-secret"] if expected else [])

    def test_bearer(self):
        self.check_header({"Authorization": "Bearer " + CANARY}, True)

    def test_api_key_mixed_case(self):
        self.check_header({"X-Api-Key": CANARY}, True)

    def test_cookie(self):
        self.check_header({"Cookie": "session=" + CANARY}, True)

    def test_basic_auth(self):
        self.check_header({"proxy-authorization": "Basic " + CANARY}, True)

    def test_custom_token(self):
        self.check_header({"x-service-token": CANARY}, True)

    def test_header_list(self):
        self.check_header(["Authorization: Bearer " + CANARY], True)

    def test_nonsecret_headers(self):
        self.check_header({"Accept": "text/event-stream", "Content-Type": "application/json",
                           "X-Request-Id": "synthetic"}, False)

    def test_braced_variable(self):
        self.check_header({"Authorization": "Bearer ${ENV_VAR}"}, False)

    def test_dollar_variable(self):
        self.check_header({"Authorization": "Bearer $TOKEN", "x-api-key": "$API_KEY"}, False)

    def test_env_prefix(self):
        self.check_header({"X-Api-Key": "ENV:APP_KEY", "Authorization": "Bearer ENV:AUTH"}, False)

    def test_vscode_variable(self):
        self.check_header({"Authorization": "Bearer ${env:AUTH}"}, False)

    def test_placeholder_cookie(self):
        self.check_header({"Cookie": "id=$ID; auth=${AUTH}"}, False)

    def test_mixed_cookie(self):
        self.check_header({"Cookie": "id=$ID; auth=" + CANARY}, True)

    def test_placeholder_suffix_is_literal(self):
        self.check_header({"Authorization": "Bearer ${KEY}" + CANARY}, True)

    def test_unsupported_default_value(self):
        self.check_header({"Authorization": "${KEY:-" + CANARY + "}"}, True)

    def test_query_token(self):
        self.assertEqual(url_ids("https://example.com/mcp?token=" + CANARY), ["mcp-query-secret"])

    def test_query_encoded_name(self):
        self.assertEqual(url_ids("https://example.com/?x=1&%61pi_key=" + CANARY), ["mcp-query-secret"])

    def test_query_repeated_key(self):
        self.assertEqual(url_ids("https://example.com/?token=$KEY&ToKeN=" + CANARY),
                         ["mcp-query-secret"])

    def test_query_placeholders(self):
        self.assertEqual(url_ids("https://example.org/?token=%24%7BKEY%7D&API_KEY=ENV:BAR&key=$BAZ"), [])

    def test_empty_query_token(self):
        self.assertEqual(url_ids("https://example.org/?token=&keyword=token"), [])

    def test_header_argv(self):
        self.assertEqual(ids({"args": ["--header", "Authorization: Bearer " + CANARY]}),
                         ["mcp-header-secret"])

    def test_query_argv_once(self):
        self.assertEqual(ids({"args": ["--endpoint=https://example.org?api_key=" + CANARY], **GUARDS}),
                         ["mcp-query-secret"])

    def test_userinfo(self):
        self.assertEqual(url_ids("https://user:" + CANARY + "@example.org"), ["mcp-url-userinfo"])


class ExposureAndSupplyChain(unittest.TestCase):
    def test_bind_v4(self):
        self.assertEqual(ids({"args": ["--host", "0.0.0.0"]}), ["mcp-wildcard-bind"])

    def test_bind_v6(self):
        self.assertEqual(ids({"args": ["--listen=::"]}), ["mcp-wildcard-bind"])

    def test_bind_v6_port(self):
        self.assertEqual(ids({"args": ["--bind", "[::]:9070"]}), ["mcp-wildcard-bind"])

    def test_star_listener(self):
        self.assertEqual(ids({"args": ["--bind=*"]}), ["mcp-wildcard-bind"])

    def test_cors_star_is_one_signal(self):
        self.assertEqual(ids({"args": ["--cors", "*"]}), ["mcp-open-cors"])

    def test_cors_combined(self):
        self.assertEqual(ids({"args": ["--cors *"]}), ["mcp-open-cors"])

    def test_open_origins(self):
        self.assertEqual(ids({"args": ["--allow-all-origins"]}), ["mcp-open-cors"])

    def test_no_auth(self):
        self.assertEqual(ids({"args": ["--no-auth"]}), ["mcp-no-auth"])

    def test_negated_or_similar_options(self):
        self.assertEqual(ids({"args": ["--no-auth=false", "--allow-all-origins=off",
                                       "--no-auth-cache", "--host=127.0.0.1", "--pattern", "*"]}), [])

    def test_separate_false_switch(self):
        self.assertEqual(ids({"args": ["--no-auth", "false", "--allow-all-origins", "0"]}), [])

    def test_restricted_origin_is_not_the_endpoint(self):
        self.assertEqual(ids({"command": "bridge", "args": ["--cors", "https://app.example.org"]}), [])

    def test_npx_floating(self):
        self.assertEqual(ids({"command": "npx", "args": ["-y", "fixture@latest"]}), ["mcp-unpinned-npx"])

    def test_npx_range(self):
        self.assertEqual(ids({"command": "npx", "args": ["--yes", "@team/tool@^1.2.3"]}),
                         ["mcp-unpinned-npx"])

    def test_npx_explicit_package(self):
        self.assertEqual(ids({"command": "npx", "args": ["--package=fixture", "-y", "cmd"]}),
                         ["mcp-unpinned-npx"])

    def test_windows_launcher(self):
        self.assertEqual(ids({"command": r"C:\tools\npx.cmd", "args": ["-y", "fixture"]}),
                         ["mcp-unpinned-npx"])

    def test_npx_wrapped_by_guard(self):
        args = ["proxy", "--", "npx", "-y", "fixture"]
        self.assertEqual(ids({"command": "mcp-runtime-guard", "args": args}), ["mcp-unpinned-npx"])

    def test_pinned_scoped_prerelease_build(self):
        self.assertEqual(ids({"command": "npx", "args": ["-y", "@team/fixture@1.2.3-rc.1+build.4"]}), [])

    def test_semver_invalid_leading_zero(self):
        self.assertEqual(ids({"command": "npx", "args": ["-y", "tool@1.02.3"]}), ["mcp-unpinned-npx"])

    def test_pinned_npx_followed_by_arguments(self):
        self.assertEqual(ids({"command": "npx", "args": ["-y", "fixture@1.2.3", "serve"]}), [])

    def test_uvx_branch(self):
        args = ["--from", "git+https://example.com/group/demo.git@main", "demo"]
        self.assertIn("mcp-unpinned-uvx", ids({"command": "uvx", "args": args}))

    def test_uvx_http_archive(self):
        self.assertIn("mcp-unpinned-uvx", ids({"command": "uvx", "args": ["https://example.com/d.whl"]}))

    def test_uvx_full_commit(self):
        args = ["--from=git+https://example.com/demo.git@" + "a" * 40, "demo"]
        self.assertEqual(ids({"command": "uvx", "args": args}), [])

    def test_source_pin_does_not_hide_private_network(self):
        args = ["--from", "git+https://10.1.2.3/demo.git@" + "c" * 40, "tool"]
        self.assertEqual(ids({"command": "uvx", "args": args}), ["mcp-ssrf"])

    def test_uvx_package_and_separate_service(self):
        args = ["--from", "git+https://example.com/m.git@branch", "bridge", "https://remote.example"]
        self.assertCountEqual(ids({"command": "uvx", "args": args}),
                              ["mcp-unpinned-uvx", "mcp-timeout", "mcp-max-retries"])

    def test_uvx_digest(self):
        args = ["https://example.com/demo.whl#sha256=" + "b" * 64]
        self.assertEqual(ids({"command": "uvx", "args": args}), [])

    def test_query_digest_is_not_an_archive_fragment(self):
        args = ["--from", "https://example.org/tool.whl?v=1&sha256=" + "a" * 64, "tool"]
        self.assertEqual(ids({"command": "uvx", "args": args}), ["mcp-unpinned-uvx"])

    def test_archive_host_label_is_not_a_git_suffix(self):
        args = ["https://files.git.example.org/pkg.whl#sha256=" + "a" * 64]
        self.assertEqual(ids({"command": "uvx", "args": args}), [])

    def test_git_branch_is_not_pinned_by_hash_fragment(self):
        args = ["--from", "git+https://example.com/p.git@main#sha256=" + "a" * 64, "tool"]
        self.assertEqual(ids({"command": "uvx", "args": args}), ["mcp-unpinned-uvx"])

    def test_uvx_bridge_endpoint_is_not_package(self):
        args = ["bridge", "https://example.com/sse"]
        self.assertEqual(ids({"command": "uvx", "args": args, **GUARDS}), [])


class IdentityAndPrivacy(unittest.TestCase):
    def test_changed_url(self):
        docs = [doc({"url": "https://one.example/mcp", **GUARDS}),
                doc({"endpoint": "https://two.example/mcp", **GUARDS}, root="servers")]
        row, = audit.audit_configs(docs, start_idx=7)
        self.assertEqual((row["rule_id"], row["asi"], row["severity"], row["id"]),
                         ("mcp-name-shadow", "ASI01", "HIGH", "AUD-007"))
        self.assertIn("config-001.json#mcpServers[1]", row["evidence"])
        self.assertEqual(row["location"], "config-002.json#servers[1]")

    def test_changed_command(self):
        docs = [doc({"command": "python"}), doc({"command": "node"})]
        self.assertEqual(audit.audit_configs(docs)[0]["rule_id"], "mcp-name-shadow")

    def test_changed_launcher_args(self):
        docs = [doc({"command": "node", "args": ["one"]}), doc({"command": "node", "args": ["two"]})]
        self.assertEqual(audit.audit_configs(docs)[0]["rule_id"], "mcp-name-shadow")

    def test_normalized_name(self):
        a = doc({"command": "node"}, name="DEMO")
        b = doc({"command": "python"}, name="ｄｅｍｏ ")
        self.assertEqual(len(audit.audit_configs({CANARY: a, "other": b})), 1)

    def test_two_roots_scanned(self):
        conf = doc({"command": "a"}) | doc({"command": "b"}, root="servers")
        self.assertEqual(audit.audit_config(conf)[0]["rule_id"], "mcp-name-shadow")

    def test_alias_and_default_port_equivalence(self):
        docs = [doc({"url": "https://EXAMPLE.COM.:443", **GUARDS}),
                doc({"endpoint": "HTTPS://example.com/", **GUARDS, "headers": {"Accept": "text/plain"}})]
        self.assertEqual(audit.audit_configs(docs), [])

    def test_same_name_same_command(self):
        a = doc({"command": "python", "args": ["a"]})
        self.assertEqual(audit.audit_configs([a, copy.deepcopy(a)]), [])

    def test_unrelated_names(self):
        self.assertEqual(audit.audit_configs([doc({"command": "a"}), doc({"command": "b"}, name="alt")]), [])

    def test_private_raw_strings_absent_from_all_finding_fields(self):
        entry = {"url": "http://" + CANARY + ":pass@example.org/" + CANARY + "?token=" + CANARY,
                 "headers": {"Authorization": "Bearer " + CANARY, CANARY: CANARY},
                 "command": CANARY, "args": [CANARY, "--no-auth"]}
        rows = audit.audit_configs({CANARY: doc(entry, name=CANARY), "b": doc({"command": "other"}, name=CANARY)})
        self.assertGreaterEqual(len(rows), 6)
        for forbidden in (CANARY, "example.org", "Bearer ", "?token=", "--no-auth", "http://", "@example"):
            self.assertNotIn(forbidden, json.dumps(rows))

    def test_upstream_finding_dataclass_contract(self):
        fields = ["id", "rule_id", "severity", "category", "title", "location", "evidence", "standards", "remediation", "priority", "asi", "artifact_path", "start_line"]
        cls = dataclasses.make_dataclass("Finding", fields)
        rows = audit.audit_config(doc({"url": "http://10.0.5.2/", "args": ["--no-auth"]}), start_idx=99)
        objects = [cls(**r) for r in rows]
        self.assertEqual([o.id for o in objects], [f"AUD-{n:03d}" for n in range(99, 99 + len(rows))])
        self.assertEqual(len({(r.rule_id, r.location) for r in objects}), len(objects))

    def test_no_network_env_interpolation_or_process(self):
        x = doc({"url": "https://metadata.google.internal", "command": "no-such-command",
                 "headers": {"Authorization": "Bearer ${KEY}"}})
        with (mock.patch("socket.getaddrinfo", side_effect=AssertionError),
              mock.patch("socket.socket", side_effect=AssertionError),
              mock.patch("subprocess.Popen", side_effect=AssertionError),
              mock.patch("os.system", side_effect=AssertionError),
              mock.patch.dict(os.environ, {"KEY": CANARY})):
            self.assertIn("mcp-imds", {r["rule_id"] for r in audit.audit_config(x)})
            self.assertNotIn(CANARY, json.dumps(fix.fix_preview(x)))


class Preview(unittest.TestCase):
    def setUp(self):
        self.entry = {
            "command": "npx", "args": ["-y", "fixture", "--host", "0.0.0.0", "--cors=*",
                                       "--allow-all-origins", "--no-auth", CANARY],
            "headers": {"Authorization": "Bearer " + CANARY, "Cookie": "id=" + CANARY,
                        "x-api-key": CANARY, CANARY: CANARY},
            "url": "HTTP://example.org/" + CANARY + "?api_key=" + CANARY,
            "env": {"KEY": CANARY}, "description": CANARY,
        }
        self.conf = doc(self.entry, name=CANARY)

    def suggested(self, entry=None):
        return fix.harden_config(doc(entry or self.entry))["mcpServers"]["server-001"]

    def test_deterministic_no_mutation(self):
        original = copy.deepcopy(self.conf)
        one = fix.fix_preview(self.conf)
        self.assertEqual(one, fix.fix_preview(self.conf))
        self.assertEqual(original, self.conf)
        one["hardened"]["mcpServers"].clear()
        self.assertEqual(original, self.conf)

    def test_both_diff_sides_and_context_are_masked(self):
        out = fix.fix_preview(self.conf)
        self.assertNotIn(CANARY, json.dumps(out))
        self.assertTrue(out["diff"].startswith("--- a/redacted.json\n+++ b/suggested.json\n@@ "))
        self.assertIn("Bearer [REDACTED]", out["diff"])
        self.assertIn("Bearer ${MCP_AUTH_TOKEN}", out["diff"])

    def test_https_and_remove_query(self):
        self.assertTrue(self.suggested()["url"].startswith("https://"))
        self.assertNotIn("?", self.suggested()["url"])

    def test_shared_header_reference(self):
        h = self.suggested()["headers"]
        self.assertEqual(h["Authorization"], "Bearer ${MCP_AUTH_TOKEN}")
        self.assertEqual(h["x-api-key"], "${MCP_AUTH_TOKEN}")
        self.assertEqual(h["Cookie"], "${MCP_AUTH_TOKEN}")

    def test_remove_automatic_install_and_open_flags(self):
        args = self.suggested()["args"]
        self.assertFalse(set(args) & {"-y", "--no-auth", "--allow-all-origins", "--cors=*", "0.0.0.0"})
        self.assertIn("127.0.0.1", args)
        self.assertIn("${EXACT_SEMVER}", " ".join(args))

    def test_fix_ipv6_bind_with_port(self):
        d = self.suggested({"command": "demo", "args": ["--listen=[::]:8000"]})
        self.assertEqual(d["args"], ["--listen", "127.0.0.1:8000"])

    def test_preserve_loopback(self):
        url = "http://127.0.0.1:8080/mcp"
        self.assertEqual(self.suggested({"url": url})["url"], url)
        self.assertEqual(fix.fix_preview(doc({"url": url}))["diff"], "")

    def test_opaque_names_headers_paths_and_args(self):
        c = doc({"command": CANARY, "args": [CANARY, "--url=http://" + CANARY + ".example/" + CANARY,
                                             "--header=Authorization: Bearer " + CANARY],
                 "headers": {CANARY: CANARY}, CANARY: [CANARY]}, name=CANARY)
        p = fix.fix_preview(c)
        self.assertNotIn(CANARY, str(p))
        self.assertIn("--url=https://", p["diff"])
        self.assertIn("MCP_AUTH_TOKEN", p["diff"])

    def test_template_roundtrip_and_reaudit(self):
        fixed = fix.fix_preview(self.conf)["hardened"]
        decoded = audit.loads_config(json.dumps(fixed))
        self.assertEqual(decoded, fixed)
        self.assertEqual({r["rule_id"] for r in audit.audit_config(decoded)}, {"mcp-timeout", "mcp-max-retries"})

    def test_uvx_does_not_invent_hash(self):
        obj = self.suggested({"command": "uvx", "args": ["--from", "git+https://example.org/repo.git", "tool"]})
        self.assertIn("${VERIFIED_IMMUTABLE_SOURCE}", obj["args"])

    def test_no_tls_only_fix_for_imds(self):
        out = self.suggested({"endpoint": "http://[fd00:ec2::254]/"})
        self.assertEqual(out["endpoint"], "https://approved.invalid/mcp")

    def test_fixture_with_malformed_authority(self):
        p = fix.fix_preview(doc({"url": "https://[" + CANARY + "?token=" + CANARY}))
        self.assertNotIn(CANARY, str(p))
        self.assertIn("mcp-invalid-endpoint", p["review"])

    def test_placeholder_does_not_generate_fake_change(self):
        d = doc({"url": "https://example.org", "headers": {"Authorization": "Bearer ${API}"}, **GUARDS})
        self.assertEqual(fix.fix_preview(d)["diff"], "")


class InputAndCLI(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / (CANARY + ".json")
        self.path.write_text(json.dumps(doc({"url": "http://example.org/?token=" + CANARY})), encoding="utf8")

    def invoke(self, module, *args):
        r = subprocess.run([sys.executable, "-B", "-S", str(HERE / module), *map(str, args)],
                           capture_output=True, text=True, timeout=15, cwd=self.path.parent, check=False)
        self.assertNotIn(CANARY, r.stdout + r.stderr)
        return r

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(audit.ConfigError) as cm:
            audit.loads_config('{"servers":{"x":{"url":"x","url":"' + CANARY + '"}}}')
        self.assertNotIn(CANARY, str(cm.exception))
        self.assertIsNone(cm.exception.__context__)

    def test_nonfinite(self):
        with self.assertRaises(audit.ConfigError):
            audit.loads_config('{"mcpServers":{},"n":1e99999}')

    def test_nested_limit(self):
        with self.assertRaises(audit.ConfigError):
            audit.loads_config('{"mcpServers":{}, "n":' + "[" * 70 + "]" * 70 + "}")

    def test_size_ceiling(self):
        with self.assertRaises(audit.ConfigError):
            audit.loads_config(b" " * audit.MAX_FILE_BYTES + b'{"servers":{}}')

    def test_invalid_structure(self):
        with self.assertRaises(audit.ConfigError):
            audit.audit_config({"servers": {"x": {"command": "demo", "args": "not-list"}}})

    def test_empty_maps(self):
        self.assertEqual(audit.audit_config({"servers": {}, "mcpServers": {}}), [])

    def test_utf8_bom(self):
        self.assertEqual(audit.loads_config(b'\xef\xbb\xbf{"servers":{}}'), {"servers": {}})

    def test_missing_file_generic_error(self):
        with self.assertRaises(audit.ConfigError) as cm:
            audit.load_config(self.path.with_suffix(".missing"))
        self.assertNotIn(CANARY, str(cm.exception))

    def test_audit_files_actual_two_paths(self):
        other = self.path.with_name("b.json")
        other.write_text(json.dumps(doc({"command": "node"}, root="servers")), encoding="utf8")
        rows = audit.audit_files([self.path, other])
        self.assertEqual(sum(r["rule_id"] == "mcp-name-shadow" for r in rows), 1)
        self.assertNotIn(CANARY, repr(rows))

    def test_cli_preview_without_site_packages_or_file_writes(self):
        before = self.path.read_bytes(), self.path.stat().st_mtime_ns
        r = self.invoke("aak_http_sse_auditor.py", "--fix-preview", self.path)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        out = json.loads(r.stdout)
        self.assertTrue(out["previews"][0]["template_only"])
        self.assertEqual(out["servers"], 1)
        self.assertEqual(before, (self.path.read_bytes(), self.path.stat().st_mtime_ns))
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_standalone_json_cli(self):
        r = self.invoke("aak_fix_preview.py", "--fix-preview", "--format", "json", self.path)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(audit.loads_config(r.stdout), fix.preview_file(self.path)["hardened"])

    def test_standalone_diff_cli(self):
        r = self.invoke("aak_fix_preview.py", "--format", "diff", self.path)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout, fix.preview_file(self.path)["diff"])

    def test_invalid_json_stderr(self):
        self.path.write_text('{"servers": "' + CANARY, encoding="utf8")
        r = self.invoke("aak_http_sse_auditor.py", self.path)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertNotIn("Traceback", r.stderr)

    def test_argument_error_no_echo(self):
        r = self.invoke("aak_fix_preview.py", "--" + CANARY, self.path)
        self.assertEqual(r.returncode, 2)

    def test_ci_gate(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.main(["--fail-on", "critical", str(self.path)]), 0)
            self.assertEqual(audit.main(["--fail-on", "high", str(self.path)]), 2)

    def test_runtime_imports_and_311_grammar(self):
        local = {"aak_fix_preview", "aak_http_sse_auditor"}
        for module in sorted(local):
            tree = ast.parse((HERE / f"{module}.py").read_text(encoding="utf8"), feature_version=(3, 11))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    roots = {n.name.split(".")[0] for n in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module:
                    roots = {node.module.split(".")[0]}
                else:
                    continue
                self.assertFalse(roots - local - sys.stdlib_module_names)


if __name__ == "__main__":
    unittest.main()
