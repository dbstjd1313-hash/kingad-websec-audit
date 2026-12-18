#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit and integration tests for websec_audit.

Run with:  python3 -m unittest -v test_websec_audit.py
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Iterable, Mapping, Optional, Tuple
from urllib.parse import urlparse

import websec_audit as wa

UTC = timezone.utc
NOW = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)


def headers_of(*pairs: str) -> Dict[str, str]:
    """Build a header dict from 'Name: value' strings, lower-cased like a real response."""
    out: Dict[str, str] = {}
    for pair in pairs:
        name, _, value = pair.partition(":")
        out[name.strip().lower()] = value.strip()
    return out


GOOD_HEADERS = headers_of(
    "Strict-Transport-Security: max-age=31536000; includeSubDomains",
    "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; "
    "base-uri 'none'; frame-ancestors 'none'",
    "X-Frame-Options: DENY",
    "X-Content-Type-Options: nosniff",
    "Referrer-Policy: strict-origin-when-cross-origin",
    "Permissions-Policy: geolocation=(), camera=(), microphone=()",
    "Server: nginx",
)

SECURITY_TXT_BODY = """\
# KingAd vulnerability disclosure policy
Contact: mailto:security@iammarketer.com
Expires: 2027-12-17T00:00:00.000Z
Preferred-Languages: ko, en
Canonical: https://iammarketer.com/.well-known/security.txt
Policy: https://iammarketer.com/security
"""


def finding(report: "wa.AuditReport", check: str) -> "wa.Finding":
    for item in report.findings:
        if item.check == check:
            return item
    raise AssertionError("no finding %r in %r" % (check, [f.check for f in report.findings]))


class HeaderCheckTests(unittest.TestCase):
    def test_good_headers_all_pass(self):
        findings = {f.check: f for f in wa.evaluate_headers(GOOD_HEADERS)}
        for check in ("hsts", "csp", "frame_options", "nosniff", "referrer_policy",
                      "permissions_policy"):
            self.assertEqual(findings[check].status, wa.PASS, msg=check)

    def test_missing_hsts_is_high_failure(self):
        result = wa._check_hsts({})
        self.assertEqual((result.status, result.severity), (wa.FAIL, "high"))

    def test_short_hsts_max_age_warns(self):
        result = wa._check_hsts(headers_of("Strict-Transport-Security: max-age=3600"))
        self.assertEqual(result.status, wa.WARN)

    def test_hsts_without_includesubdomains_warns(self):
        result = wa._check_hsts(headers_of("Strict-Transport-Security: max-age=63072000"))
        self.assertEqual(result.status, wa.WARN)

    def test_zero_max_age_is_failure(self):
        result = wa._check_hsts(headers_of("Strict-Transport-Security: max-age=0"))
        self.assertEqual(result.status, wa.FAIL)

    def test_missing_csp_fails(self):
        self.assertEqual(wa._check_csp({}).status, wa.FAIL)

    def test_unsafe_inline_csp_warns(self):
        result = wa._check_csp(headers_of(
            "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'"))
        self.assertEqual(result.status, wa.WARN)
        self.assertIn("unsafe-inline", result.detail)

    def test_unsafe_eval_csp_warns(self):
        result = wa._check_csp(headers_of(
            "Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval'"))
        self.assertEqual(result.status, wa.WARN)

    def test_wildcard_csp_warns(self):
        result = wa._check_csp(headers_of("Content-Security-Policy: default-src *"))
        self.assertEqual(result.status, wa.WARN)

    def test_frame_options_sameorigin_passes(self):
        self.assertEqual(wa._check_frame_options(headers_of("X-Frame-Options: SAMEORIGIN")).status,
                         wa.PASS)

    def test_frame_ancestors_counts_as_protection(self):
        result = wa._check_frame_options(headers_of(
            "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'"))
        self.assertEqual(result.status, wa.PASS)

    def test_missing_frame_protection_warns(self):
        self.assertEqual(wa._check_frame_options({}).status, wa.WARN)

    def test_nosniff_missing_fails(self):
        self.assertEqual(wa._check_nosniff({}).status, wa.FAIL)

    def test_nosniff_unexpected_value_warns(self):
        self.assertEqual(wa._check_nosniff(headers_of("X-Content-Type-Options: sniff")).status,
                         wa.WARN)

    def test_missing_referrer_policy_warns(self):
        self.assertEqual(wa._check_referrer_policy({}).status, wa.WARN)

    def test_unsafe_url_referrer_policy_warns(self):
        result = wa._check_referrer_policy(headers_of("Referrer-Policy: unsafe-url"))
        self.assertEqual(result.status, wa.WARN)

    def test_missing_permissions_policy_warns(self):
        self.assertEqual(wa._check_permissions_policy({}).status, wa.WARN)

    def test_version_leak_detected(self):
        result = wa._check_version_leak(headers_of("Server: nginx/1.18.0", "X-Powered-By: Express"))
        self.assertEqual(result.status, wa.WARN)
        self.assertIn("nginx/1.18.0", result.evidence)

    def test_plain_server_header_is_clean(self):
        self.assertEqual(wa._check_version_leak(headers_of("Server: nginx")).status, wa.PASS)


class SecurityTxtTests(unittest.TestCase):
    def test_parse_fields(self):
        fields = wa.parse_security_txt(SECURITY_TXT_BODY)
        self.assertEqual(fields["contact"], ["mailto:security@iammarketer.com"])
        self.assertEqual(fields["preferred-languages"], ["ko, en"])
        self.assertIn("expires", fields)

    def test_parse_ignores_comments_and_junk(self):
        fields = wa.parse_security_txt("# comment\n\nnot-a-field\nContact: mailto:a@b.c\n")
        self.assertEqual(list(fields), ["contact"])

    def test_valid_file_passes(self):
        response = wa.Response("https://x/.well-known/security.txt", 200,
                               body=SECURITY_TXT_BODY.encode())
        results = wa.evaluate_security_txt(response, now=NOW)
        self.assertEqual(results[0].check, "security_txt")
        self.assertEqual(results[0].status, wa.PASS)
        self.assertEqual(results[1].status, wa.PASS)  # optional fields present

    def test_missing_file_fails(self):
        response = wa.Response("https://x/.well-known/security.txt", 404)
        results = wa.evaluate_security_txt(response, now=NOW)
        self.assertEqual(results[0].status, wa.FAIL)

    def test_missing_expires_fails(self):
        body = b"Contact: mailto:security@example.com\n"
        results = wa.evaluate_security_txt(wa.Response("u", 200, body=body), now=NOW)
        self.assertEqual(results[0].status, wa.FAIL)
        self.assertIn("Expires", results[0].detail)

    def test_expired_file_fails(self):
        body = b"Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00.000Z\n"
        results = wa.evaluate_security_txt(wa.Response("u", 200, body=body), now=NOW)
        self.assertEqual(results[0].status, wa.FAIL)
        self.assertIn("past", results[0].detail)

    def test_non_uri_contact_fails(self):
        body = b"Contact: security at example dot com\nExpires: 2027-01-01T00:00:00.000Z\n"
        results = wa.evaluate_security_txt(wa.Response("u", 200, body=body), now=NOW)
        self.assertEqual(results[0].status, wa.FAIL)

    def test_missing_optional_fields_warns(self):
        body = b"Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00.000Z\n"
        results = wa.evaluate_security_txt(wa.Response("u", 200, body=body), now=NOW)
        self.assertEqual(results[0].status, wa.PASS)
        self.assertEqual(results[1].status, wa.WARN)


class ExposureTests(unittest.TestCase):
    def test_http_200_is_high_failure(self):
        result = wa.evaluate_exposure("/.env", wa.Response("u", 200, body=b"SECRET=1"))
        self.assertEqual((result.status, result.severity), (wa.FAIL, "high"))

    def test_http_404_passes(self):
        self.assertEqual(wa.evaluate_exposure("/.env", wa.Response("u", 404)).status, wa.PASS)

    def test_http_403_warns(self):
        self.assertEqual(wa.evaluate_exposure("/.git/HEAD", wa.Response("u", 403)).status, wa.WARN)

    def test_redirect_warns(self):
        self.assertEqual(wa.evaluate_exposure("/.env", wa.Response("u", 301)).status, wa.WARN)

    def test_connection_error_skips(self):
        self.assertEqual(wa.evaluate_exposure("/.env", wa.Response("u", 0, error="boom")).status,
                         wa.SKIP)


class TlsTests(unittest.TestCase):
    def test_modern_protocol_and_far_expiry_pass(self):
        info = wa.TlsInfo("TLSv1.3", "TLS_AES_128_GCM_SHA256", NOW + timedelta(days=90))
        results = {f.check: f for f in wa.evaluate_tls(info, now=NOW)}
        self.assertEqual(results["tls"].status, wa.PASS)
        self.assertEqual(results["tls_cert"].status, wa.PASS)

    def test_old_protocol_fails(self):
        info = wa.TlsInfo("TLSv1.1", "AES128-SHA", NOW + timedelta(days=90))
        results = {f.check: f for f in wa.evaluate_tls(info, now=NOW)}
        self.assertEqual(results["tls"].status, wa.FAIL)

    def test_expired_certificate_fails(self):
        info = wa.TlsInfo("TLSv1.2", "AES256-GCM", NOW - timedelta(days=2))
        results = {f.check: f for f in wa.evaluate_tls(info, now=NOW)}
        self.assertEqual(results["tls_cert"].status, wa.FAIL)

    def test_certificate_expiring_soon_warns(self):
        info = wa.TlsInfo("TLSv1.3", "cipher", NOW + timedelta(days=10))
        results = {f.check: f for f in wa.evaluate_tls(info, now=NOW)}
        self.assertEqual(results["tls_cert"].status, wa.WARN)

    def test_handshake_error_fails(self):
        results = wa.evaluate_tls(wa.TlsInfo(error="certificate verify failed"), now=NOW)
        self.assertEqual(results[0].status, wa.FAIL)


class UrlTests(unittest.TestCase):
    def test_scheme_is_added(self):
        self.assertEqual(wa.normalize_url("example.com"), "https://example.com")

    def test_path_is_kept(self):
        self.assertEqual(wa.normalize_url("https://example.com/a"), "https://example.com/a")

    def test_empty_target_rejected(self):
        with self.assertRaises(ValueError):
            wa.normalize_url("   ")

    def test_ftp_scheme_rejected(self):
        with self.assertRaises(ValueError):
            wa.normalize_url("ftp://example.com")

    def test_plain_http_rejected_by_default(self):
        with self.assertRaises(ValueError):
            wa.audit("http://127.0.0.1:1/", fetcher=lambda url, timeout: wa.Response(url, 404),
                     skip_tls=True)


def fake_fetcher(responses: Mapping[str, Tuple[int, Mapping[str, str], bytes]]):
    """Return a fetcher that answers from a {path: (status, headers, body)} table."""

    def _fetch(url: str, timeout: float) -> wa.Response:
        path = urlparse(url).path or "/"
        status, headers, body = responses.get(path, (404, {}, b""))
        return wa.Response(url=url, status=status,
                           headers={k.lower(): v for k, v in headers.items()},
                           body=body, final_url=url)

    return _fetch


class AuditTests(unittest.TestCase):
    def test_full_audit_against_clean_site(self):
        responses = {
            "/": (200, {**GOOD_HEADERS, "Server": "nginx"}, b"<html>ok</html>"),
            "/.well-known/security.txt": (200, {}, SECURITY_TXT_BODY.encode()),
        }
        report = wa.audit(
            "https://example.com",
            fetcher=fake_fetcher(responses),
            tls_probe=lambda host, port, timeout: wa.TlsInfo(
                "TLSv1.3", "cipher", datetime.now(UTC) + timedelta(days=120)),
            now=NOW,
        )
        self.assertEqual(report.final_url, "https://example.com")
        self.assertEqual(finding(report, "hsts").status, wa.PASS)
        self.assertEqual(finding(report, "security_txt").status, wa.PASS)
        self.assertEqual(finding(report, "exposure:/.env").status, wa.PASS)
        self.assertGreaterEqual(report.score(), 90)
        self.assertEqual(report.grade(), "A")
        self.assertEqual(report.failing("high"), [])

    def test_full_audit_flags_broken_site(self):
        responses = {
            "/": (200, {"Server": "Apache/2.4.1"}, b"<html>vulnerable</html>"),
            "/.env": (200, {}, b"DB_PASSWORD=hunter2"),
            "/.git/HEAD": (200, {}, b"ref: refs/heads/main"),
        }
        report = wa.audit(
            "https://broken.example",
            fetcher=fake_fetcher(responses),
            tls_probe=lambda host, port, timeout: wa.TlsInfo(
                "TLSv1.0", "RC4", datetime.now(UTC) - timedelta(days=5)),
            now=NOW,
        )
        self.assertEqual(finding(report, "hsts").status, wa.FAIL)
        self.assertEqual(finding(report, "csp").status, wa.FAIL)
        self.assertEqual(finding(report, "exposure:/.env").status, wa.FAIL)
        self.assertEqual(finding(report, "exposure:/.env").evidence,
                         "HTTP 200, %d bytes" % len(b"DB_PASSWORD=hunter2"))
        self.assertEqual(finding(report, "exposure:/.git/HEAD").status, wa.FAIL)
        self.assertEqual(finding(report, "tls").status, wa.FAIL)
        self.assertLess(report.score(), 50)
        self.assertEqual(report.grade(), "F")
        self.assertTrue(report.failing("high"))

    def test_connection_failure_is_reported(self):
        report = wa.audit(
            "https://down.example",
            fetcher=lambda url, timeout: wa.Response(url, 0, error="name resolution failed"),
            skip_tls=True,
        )
        self.assertEqual(report.findings[0].check, "connection")
        self.assertEqual(report.findings[0].status, wa.FAIL)
        self.assertEqual(report.failing("high")[0].check, "connection")

    def test_path_checks_can_be_disabled(self):
        responses = {
            "/": (200, GOOD_HEADERS, b"ok"),
            "/.well-known/security.txt": (200, {}, SECURITY_TXT_BODY.encode()),
        }
        report = wa.audit("https://example.com", fetcher=fake_fetcher(responses),
                          check_paths=False, skip_tls=True)
        self.assertFalse([f for f in report.findings if f.check.startswith("exposure:")])

    def test_extra_paths_are_probed(self):
        responses = {
            "/": (200, GOOD_HEADERS, b"ok"),
            "/.well-known/security.txt": (200, {}, SECURITY_TXT_BODY.encode()),
            "/admin/backup.zip": (200, {}, b"PK\x03\x04"),
        }
        report = wa.audit("https://example.com", fetcher=fake_fetcher(responses),
                          extra_paths=["/admin/backup.zip"], skip_tls=True)
        self.assertEqual(finding(report, "exposure:/admin/backup.zip").status, wa.FAIL)

    def test_tls_can_be_skipped(self):
        responses = {"/": (200, GOOD_HEADERS, b"ok"),
                     "/.well-known/security.txt": (200, {}, SECURITY_TXT_BODY.encode())}
        report = wa.audit("https://example.com", fetcher=fake_fetcher(responses), skip_tls=True)
        self.assertEqual(finding(report, "tls").status, wa.SKIP)

    def test_report_is_json_serialisable(self):
        responses = {"/": (200, GOOD_HEADERS, b"ok")}
        report = wa.audit("https://example.com", fetcher=fake_fetcher(responses), skip_tls=True)
        payload = json.loads(wa.render_json([report]))
        self.assertEqual(payload["tool"], "kingad-websec-audit")
        self.assertEqual(payload["reports"][0]["summary"]["target"], "https://example.com")
        self.assertIn("findings", payload["reports"][0])

    def test_markdown_contains_target_and_checks(self):
        responses = {"/": (200, GOOD_HEADERS, b"ok")}
        report = wa.audit("https://example.com", fetcher=fake_fetcher(responses), skip_tls=True)
        markdown = wa.render_markdown(report)
        self.assertIn("https://example.com", markdown)
        self.assertIn("`hsts`", markdown)
        self.assertIn("Remediation", markdown)

    def test_text_render_shows_summary(self):
        responses = {"/": (200, GOOD_HEADERS, b"ok")}
        report = wa.audit("https://example.com", fetcher=fake_fetcher(responses), skip_tls=True)
        text = wa.render_text(report)
        self.assertIn("Score", text)
        self.assertIn("pass", text)


# --------------------------------------------------------------------------- #
# Integration test against a real local HTTP server
# --------------------------------------------------------------------------- #
class _Handler(BaseHTTPRequestHandler):
    routes: Dict[str, Tuple[int, Dict[str, str], bytes]] = {}

    def do_GET(self):  # noqa: N802 - http.server API
        status, headers, body = self.routes.get(self.path, (404, {"Content-Type": "text/plain"}, b"not found"))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep test output clean
        pass


class LocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _Handler.routes = {
            "/": (200, {**GOOD_HEADERS, "Content-Type": "text/html"}, b"<html>ok</html>"),
            "/.well-known/security.txt": (200, {"Content-Type": "text/plain"},
                                          SECURITY_TXT_BODY.encode()),
            "/.env": (404, {"Content-Type": "text/plain"}, b"not found"),
            "/.git/HEAD": (404, {"Content-Type": "text/plain"}, b"not found"),
            "/.git/config": (404, {"Content-Type": "text/plain"}, b"not found"),
            "/.DS_Store": (404, {"Content-Type": "text/plain"}, b"not found"),
            "/server-status": (403, {"Content-Type": "text/plain"}, b"forbidden"),
        }
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def test_audit_live_local_server(self):
        report = wa.audit(self.base, allow_http=True, skip_tls=True, timeout=5.0)
        self.assertEqual(finding(report, "http_status").status, wa.PASS)
        self.assertEqual(finding(report, "hsts").status, wa.PASS)
        self.assertEqual(finding(report, "security_txt").status, wa.PASS)
        self.assertEqual(finding(report, "exposure:/.env").status, wa.PASS)
        self.assertEqual(finding(report, "exposure:/server-status").status, wa.WARN)

    def test_cli_writes_reports_and_sets_exit_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, "report.json")
            md_path = os.path.join(tmp, "report.md")
            code = wa.main([
                self.base, "--allow-http", "--skip-tls", "--timeout", "5",
                "--json", json_path, "--markdown", md_path, "--fail-on", "high", "--quiet",
            ])
            self.assertEqual(code, 0)
            with open(json_path, encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertEqual(payload["reports"][0]["summary"]["grade"], "A")
            with open(md_path, encoding="utf-8") as handle:
                self.assertIn("# Web security posture report", handle.read())

    def test_cli_fails_on_high_severity(self):
        code = wa.main([self.base, "--allow-http", "--skip-tls", "--timeout", "5",
                        "--path", "/missing-but-fine", "--fail-on", "high", "--quiet"])
        self.assertEqual(code, 0)
        # A 200 on a probed path must flip the exit code.
        _Handler.routes["/leak.txt"] = (200, {}, b"secret")
        try:
            code = wa.main([self.base, "--allow-http", "--skip-tls", "--timeout", "5",
                            "--path", "/leak.txt", "--fail-on", "high", "--quiet"])
        finally:
            del _Handler.routes["/leak.txt"]
        self.assertEqual(code, 1)

    def test_cli_rejects_plain_http_without_flag(self):
        code = wa.main([self.base, "--skip-tls", "--quiet"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
