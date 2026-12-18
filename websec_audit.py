#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""kingad-websec-audit -- a small, dependency-free web security posture auditor.

The tool performs *read-only* checks against HTTP endpoints:

  * transport security   (TLS version, certificate expiry, redirect to HTTPS)
  * response headers     (HSTS, CSP, X-Frame-Options, nosniff, Referrer-Policy,
                          Permissions-Policy, version leakage)
  * vulnerability policy (`/.well-known/security.txt`, RFC 9116 fields)
  * accidental exposure  (a short list of paths that should never be public,
                          e.g. `/.env`, `/.git/HEAD`)

It prints a human-readable summary, a Markdown report and/or a JSON report.

Responsible use
---------------
Only run this tool against hosts you own or have explicit written permission to
test. It sends ordinary GET requests; it does not exploit, brute force, fuzz or
modify anything. Path checks can be turned off with ``--no-path-checks``.

Copyright 2026 KingAd. Licensed under the Apache License, Version 2.0.
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

TOOL_NAME = "kingad-websec-audit"
TOOL_VERSION = "1.0.0"
DEFAULT_TIMEOUT = 10.0
MAX_BODY_BYTES = 64 * 1024
USER_AGENT = "%s/%s (+https://iammarketer.com/security)" % (TOOL_NAME, TOOL_VERSION)

SECURITY_TXT_PATH = "/.well-known/security.txt"
DEFAULT_EXPOSURE_PATHS: Tuple[str, ...] = (
    "/.env",
    "/.git/HEAD",
    "/.git/config",
    "/.DS_Store",
    "/server-status",
)

PASS = "pass"
FAIL = "fail"
WARN = "warn"
SKIP = "skip"

SEVERITY_WEIGHTS = {"high": 25, "medium": 10, "low": 3, "info": 0}


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Response:
    """A minimal HTTP response."""

    url: str
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    final_url: str = ""
    error: Optional[str] = None

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 300


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    status: str
    detail: str
    remediation: str = ""
    evidence: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "check": self.check,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "detail": self.detail,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass
class TlsInfo:
    protocol: str = ""
    cipher: str = ""
    not_after: Optional[datetime] = None
    subject: str = ""
    issuer: str = ""
    error: Optional[str] = None


@dataclass
class AuditReport:
    target: str
    final_url: str
    checked_at: str
    findings: List[Finding]
    duration_ms: int
    tool: str = TOOL_NAME
    version: str = TOOL_VERSION

    # -- aggregation -------------------------------------------------------- #
    def counts(self) -> Dict[str, int]:
        out = {PASS: 0, FAIL: 0, WARN: 0, SKIP: 0}
        for f in self.findings:
            out[f.status] = out.get(f.status, 0) + 1
        return out

    def score(self) -> int:
        points = 0
        for f in self.findings:
            weight = SEVERITY_WEIGHTS.get(f.severity, 0)
            if f.status == FAIL:
                points += weight
            elif f.status == WARN:
                points += max(1, weight // 2)
        return max(0, 100 - points)

    def grade(self) -> str:
        s = self.score()
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 65:
            return "C"
        if s >= 50:
            return "D"
        return "F"

    def failing(self, minimum: str = "high") -> List[Finding]:
        order = ["high", "medium", "low", "info"]
        limit = order.index(minimum) if minimum in order else 0
        return [
            f
            for f in self.findings
            if f.status == FAIL and order.index(f.severity) <= limit
        ]

    def summary(self) -> Dict[str, object]:
        counts = self.counts()
        return {
            "target": self.target,
            "final_url": self.final_url,
            "checked_at": self.checked_at,
            "score": self.score(),
            "grade": self.grade(),
            "fail": counts.get(FAIL, 0),
            "warn": counts.get(WARN, 0),
            "pass": counts.get(PASS, 0),
            "skip": counts.get(SKIP, 0),
        }

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "checked_at": self.checked_at,
            "tool": self.tool,
            "version": self.version,
            "duration_ms": self.duration_ms,
            "summary": self.summary(),
            "findings": [f.to_dict() for f in self.findings],
        }


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def normalize_url(target: str) -> str:
    """Return an absolute URL, defaulting to https:// when no scheme is given."""
    target = (target or "").strip()
    if not target:
        raise ValueError("empty target")
    if "://" not in target:
        target = "https://" + target
    parsed = urlparse(target)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("unsupported scheme: %s" % parsed.scheme)
    if not parsed.netloc:
        raise ValueError("target has no host: %s" % target)
    return target


def http_get(url: str, timeout: float = DEFAULT_TIMEOUT) -> Response:
    """Fetch ``url`` with a plain GET request. Never raises for HTTP errors."""
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as raw:
            body = raw.read(MAX_BODY_BYTES)
            return Response(
                url=url,
                status=getattr(raw, "status", 200),
                headers={k.lower(): v for k, v in raw.headers.items()},
                body=body,
                final_url=raw.geturl(),
            )
    except urllib.error.HTTPError as exc:  # 4xx / 5xx are normal for probes
        try:
            body = exc.read(MAX_BODY_BYTES)
        except Exception:  # pragma: no cover - defensive
            body = b""
        headers = {k.lower(): v for k, v in (exc.headers or {}).items()}
        return Response(url=url, status=exc.code, headers=headers, body=body, final_url=url)
    except (urllib.error.URLError, ssl.SSLError, socket.timeout, OSError, ValueError) as exc:
        return Response(url=url, status=0, error=str(exc), final_url=url)


def probe_tls(host: str, port: int = 443, timeout: float = DEFAULT_TIMEOUT) -> TlsInfo:
    """Open a TLS connection and report protocol, cipher and certificate expiry."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                not_after = None
                if cert.get("notAfter"):
                    try:
                        epoch = ssl.cert_time_to_seconds(cert["notAfter"])
                        not_after = datetime.fromtimestamp(epoch, tz=timezone.utc)
                    except ValueError:  # pragma: no cover - defensive
                        not_after = None
                cipher = tls.cipher()
                return TlsInfo(
                    protocol=tls.version() or "",
                    cipher=cipher[0] if cipher else "",
                    not_after=not_after,
                    subject=_flatten_name(cert.get("subject", ())),
                    issuer=_flatten_name(cert.get("issuer", ())),
                )
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        return TlsInfo(error=str(exc))


def _flatten_name(parts: Iterable[Iterable[Tuple[str, str]]]) -> str:
    flat: List[str] = []
    for rdn in parts:
        for key, value in rdn:
            flat.append("%s=%s" % (key, value))
    return ", ".join(flat)


# --------------------------------------------------------------------------- #
# Header checks
# --------------------------------------------------------------------------- #
def _check_hsts(headers: Mapping[str, str]) -> Finding:
    value = headers.get("strict-transport-security", "")
    title = "Strict-Transport-Security (HSTS)"
    remediation = (
        "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
        "on every HTTPS response (add 'preload' once you are ready for the HSTS preload list)."
    )
    if not value:
        return Finding("hsts", title, "high", FAIL,
                       "HSTS header is missing, so browsers may still be downgraded to plain HTTP.",
                       remediation)
    max_age = 0
    for part in value.split(";"):
        part = part.strip()
        if part.lower().startswith("max-age="):
            try:
                max_age = int(part.split("=", 1)[1].strip())
            except ValueError:
                max_age = 0
    if max_age <= 0:
        return Finding("hsts", title, "high", FAIL,
                       "HSTS is present but max-age is 0 or unparsable ('%s')." % value,
                       remediation, value)
    if max_age < 15552000:
        return Finding("hsts", title, "medium", WARN,
                       "HSTS max-age is %d seconds (under the recommended 180 days)." % max_age,
                       remediation, value)
    if "includesubdomains" not in value.lower():
        return Finding("hsts", title, "low", WARN,
                       "HSTS is strong but does not cover subdomains (no includeSubDomains).",
                       remediation, value)
    return Finding("hsts", title, "high", PASS,
                   "HSTS is set with a long max-age.", remediation, value)


def _check_csp(headers: Mapping[str, str]) -> Finding:
    value = headers.get("content-security-policy", "")
    title = "Content-Security-Policy (CSP)"
    remediation = (
        "Publish a restrictive CSP, for example "
        "\"default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'\". Avoid 'unsafe-inline' and "
        "'unsafe-eval' in script-src; use nonces or hashes instead."
    )
    if not value:
        return Finding("csp", title, "high", FAIL,
                       "No Content-Security-Policy header, so injected scripts are not restrained.",
                       remediation)
    lowered = value.lower()
    weak: List[str] = []
    if "unsafe-inline" in lowered:
        weak.append("'unsafe-inline'")
    if "unsafe-eval" in lowered:
        weak.append("'unsafe-eval'")
    if "default-src *" in lowered or "script-src *" in lowered:
        weak.append("wildcard source")
    if weak:
        return Finding("csp", title, "medium", WARN,
                       "CSP is present but weakened by %s." % ", ".join(weak),
                       remediation, value[:300])
    return Finding("csp", title, "high", PASS,
                   "CSP is present without the common weak directives.", remediation, value[:300])


def _check_frame_options(headers: Mapping[str, str]) -> Finding:
    xfo = headers.get("x-frame-options", "")
    csp = headers.get("content-security-policy", "").lower()
    title = "Clickjacking protection (X-Frame-Options / frame-ancestors)"
    remediation = (
        "Send 'X-Frame-Options: DENY' (or SAMEORIGIN) and/or add "
        "frame-ancestors 'none' to the Content-Security-Policy."
    )
    if xfo:
        upper = xfo.strip().upper()
        if upper.startswith("ALLOW-FROM"):
            return Finding("frame_options", title, "medium", WARN,
                           "X-Frame-Options uses the obsolete ALLOW-FROM directive.",
                           remediation, xfo)
        return Finding("frame_options", title, "medium", PASS,
                       "X-Frame-Options is set to %s." % xfo, remediation, xfo)
    if "frame-ancestors" in csp:
        return Finding("frame_options", title, "medium", PASS,
                       "Clickjacking is mitigated by the CSP frame-ancestors directive.",
                       remediation, "frame-ancestors")
    return Finding("frame_options", title, "medium", WARN,
                   "Neither X-Frame-Options nor CSP frame-ancestors is set; pages can be framed.",
                   remediation)


def _check_nosniff(headers: Mapping[str, str]) -> Finding:
    value = headers.get("x-content-type-options", "")
    title = "X-Content-Type-Options"
    remediation = "Send 'X-Content-Type-Options: nosniff' on every response."
    if value.lower().strip() == "nosniff":
        return Finding("nosniff", title, "medium", PASS,
                       "MIME sniffing is disabled.", remediation, value)
    if not value:
        return Finding("nosniff", title, "medium", FAIL,
                       "X-Content-Type-Options is missing; browsers may MIME-sniff responses.",
                       remediation)
    return Finding("nosniff", title, "medium", WARN,
                   "X-Content-Type-Options has an unexpected value ('%s')." % value,
                   remediation, value)


REFERRER_VALUES = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
}


def _check_referrer_policy(headers: Mapping[str, str]) -> Finding:
    value = headers.get("referrer-policy", "")
    title = "Referrer-Policy"
    remediation = (
        "Send 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer') "
        "to keep URLs and query strings out of third-party logs."
    )
    if not value:
        return Finding("referrer_policy", title, "low", WARN,
                       "Referrer-Policy is missing; the browser default may leak full URLs.",
                       remediation)
    tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
    if "unsafe-url" in tokens:
        return Finding("referrer_policy", title, "medium", WARN,
                       "Referrer-Policy allows full URL leakage (unsafe-url).", remediation, value)
    if not any(t in REFERRER_VALUES for t in tokens):
        return Finding("referrer_policy", title, "low", WARN,
                       "Referrer-Policy has an unrecognised value ('%s')." % value,
                       remediation, value)
    return Finding("referrer_policy", title, "low", PASS,
                   "Referrer-Policy limits referrer leakage.", remediation, value)


def _check_permissions_policy(headers: Mapping[str, str]) -> Finding:
    value = headers.get("permissions-policy", "") or headers.get("feature-policy", "")
    title = "Permissions-Policy"
    remediation = (
        "Send a Permissions-Policy that disables features you do not use, for example "
        "\"geolocation=(), camera=(), microphone=(), payment=()\"."
    )
    if not value:
        return Finding("permissions_policy", title, "low", WARN,
                       "Permissions-Policy is missing; powerful browser features stay enabled by default.",
                       remediation)
    return Finding("permissions_policy", title, "low", PASS,
                   "Permissions-Policy restricts browser features.", remediation, value[:200])


def _check_version_leak(headers: Mapping[str, str]) -> Finding:
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    title = "Server / framework version disclosure"
    remediation = (
        "Remove or generalise the Server and X-Powered-By headers "
        "(for example 'Server: nginx' with no version, and drop X-Powered-By)."
    )
    leaked = []
    if any(ch.isdigit() for ch in server):
        leaked.append("Server: %s" % server)
    if powered:
        leaked.append("X-Powered-By: %s" % powered)
    if leaked:
        return Finding("version_leak", title, "low", WARN,
                       "Response headers reveal software versions: %s." % "; ".join(leaked),
                       remediation, "; ".join(leaked))
    return Finding("version_leak", title, "low", PASS,
                   "No obvious version disclosure in Server / X-Powered-By.", remediation)


def evaluate_headers(headers: Mapping[str, str]) -> List[Finding]:
    """Run every header check against a lower-cased header mapping."""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    return [
        _check_hsts(lowered),
        _check_csp(lowered),
        _check_frame_options(lowered),
        _check_nosniff(lowered),
        _check_referrer_policy(lowered),
        _check_permissions_policy(lowered),
        _check_version_leak(lowered),
    ]


# --------------------------------------------------------------------------- #
# security.txt (RFC 9116)
# --------------------------------------------------------------------------- #
def parse_security_txt(text: str) -> Dict[str, List[str]]:
    """Parse an RFC 9116 file into ``{field: [values]}`` (field names lower-cased)."""
    fields: Dict[str, List[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip().lower()
        value = value.strip()
        if not name or not value:
            continue
        fields.setdefault(name, []).append(value)
    return fields


def _parse_expires(value: str) -> Optional[datetime]:
    cleaned = value.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def evaluate_security_txt(response: Response, *, now: Optional[datetime] = None) -> List[Finding]:
    """Check that /.well-known/security.txt exists and carries the RFC 9116 fields."""
    now = now or datetime.now(timezone.utc)
    title = "Vulnerability disclosure file (security.txt)"
    remediation = (
        "Publish /.well-known/security.txt with at least 'Contact:' (mailto: or https:) "
        "and a future 'Expires:' timestamp, plus Canonical, Policy and Preferred-Languages. "
        "Keep the file refreshed before it expires."
    )
    findings: List[Finding] = []
    if response.error:
        head = Finding("security_txt", title, "medium", FAIL,
                       "Could not fetch %s (%s)." % (SECURITY_TXT_PATH, response.error),
                       remediation)
        findings.append(head)
        return findings
    if response.status == 404 or response.status == 410:
        findings.append(Finding("security_txt", title, "medium", FAIL,
                                "No security.txt found (HTTP %d)." % response.status,
                                remediation))
        return findings
    if response.status != 200:
        findings.append(Finding("security_txt", title, "medium", WARN,
                                "Unexpected HTTP status %d for %s." % (response.status, SECURITY_TXT_PATH),
                                remediation))
        return findings

    fields = parse_security_txt(response.text)
    contacts = fields.get("contact", [])
    problems: List[str] = []
    if not contacts:
        problems.append("missing Contact")
    else:
        bad = [c for c in contacts if not (c.lower().startswith("mailto:") or c.lower().startswith("https://"))]
        if bad:
            problems.append("Contact must be a mailto: or https: URI")
    expires_raw = (fields.get("expires") or [""])[0]
    expires = _parse_expires(expires_raw) if expires_raw else None
    if not expires_raw:
        problems.append("missing Expires")
    elif expires is None:
        problems.append("Expires is not an ISO 8601 timestamp")
    elif expires <= now:
        problems.append("Expires is in the past (%s)" % expires_raw)

    if problems:
        findings.append(Finding("security_txt", title, "medium", FAIL,
                                "security.txt is not RFC 9116 compliant: %s." % "; ".join(problems),
                                remediation, expires_raw))
        return findings

    detail = "security.txt is present and valid (Contact, Expires %s)." % expires_raw
    extras = [key for key in ("canonical", "policy", "preferred-languages") if key in fields]
    missing_extras = [
        key for key in ("canonical", "policy", "preferred-languages") if key not in fields
    ]
    if missing_extras:
        findings.append(Finding("security_txt_optional", "security.txt optional fields",
                                "info", WARN,
                                "Optional RFC 9116 fields missing: %s." % ", ".join(missing_extras),
                                "Add Canonical, Policy and Preferred-Languages for a stronger, "
                                "more machine-readable disclosure policy.",
                                detail))
    else:
        findings.append(Finding("security_txt_optional", "security.txt optional fields",
                                "info", PASS,
                                "Optional fields present: %s." % ", ".join(extras)))
    findings.insert(0, Finding("security_txt", title, "medium", PASS,
                               detail + " Linked policy: %s" % (fields.get("policy", ["-"])[0] or "-"),
                               remediation, expires_raw))
    return findings


# --------------------------------------------------------------------------- #
# Path exposure checks
# --------------------------------------------------------------------------- #
def evaluate_exposure(path: str, response: Response) -> Finding:
    """Classify one probe result. A 200 on a sensitive path is a finding."""
    check = "exposure:%s" % path
    title = "Accidental exposure: %s" % path
    remediation = (
        "Return 404 for this path at the edge/proxy, move the file outside the web root, "
        "and add a regression test or monitoring so it cannot come back."
    )
    if response.error:
        return Finding(check, title, "info", SKIP,
                       "Could not probe (%s)." % response.error)
    if response.status == 200:
        return Finding(check, title, "high", FAIL,
                       "%s returned HTTP 200; the path appears to be publicly readable." % path,
                       remediation, "HTTP 200, %d bytes" % len(response.body))
    if response.status in (401, 403):
        return Finding(check, title, "low", WARN,
                       "%s exists but is access-controlled (HTTP %d)." % (path, response.status),
                       "Confirm the file is not served at all; blocked is better than exposed, "
                       "but a 404 is the expected state.", "HTTP %d" % response.status)
    if 300 <= response.status < 400:
        return Finding(check, title, "low", WARN,
                       "%s redirects (HTTP %d); verify the redirect target is not the file itself."
                       % (path, response.status), remediation, "HTTP %d" % response.status)
    if response.status >= 500:
        return Finding(check, title, "low", WARN,
                       "%s returned HTTP %d." % (path, response.status), remediation)
    return Finding(check, title, "high", PASS,
                   "%s is not served (HTTP %d)." % (path, response.status), remediation,
                   "HTTP %d" % response.status)


# --------------------------------------------------------------------------- #
# TLS check
# --------------------------------------------------------------------------- #
def evaluate_tls(info: TlsInfo, *, now: Optional[datetime] = None) -> List[Finding]:
    now = now or datetime.now(timezone.utc)
    findings: List[Finding] = []
    remediation = (
        "Serve TLS 1.2 or 1.3 only (disable 1.0/1.1), keep the certificate valid for at least "
        "30 more days, and automate renewal."
    )
    if info.error:
        findings.append(Finding("tls", "TLS handshake", "high", FAIL,
                                "TLS handshake failed: %s" % info.error, remediation))
        return findings
    protocol = (info.protocol or "").upper()
    if protocol in ("TLSV1.3", "TLSV1.2"):
        findings.append(Finding("tls", "TLS protocol", "high", PASS,
                                "Negotiated %s with cipher %s." % (info.protocol, info.cipher or "-"),
                                remediation, info.protocol))
    elif protocol:
        findings.append(Finding("tls", "TLS protocol", "high", FAIL,
                                "Obsolete protocol negotiated (%s)." % info.protocol,
                                remediation, info.protocol))
    else:  # pragma: no cover - only when the stack returns nothing
        findings.append(Finding("tls", "TLS protocol", "high", WARN,
                                "TLS protocol could not be determined.", remediation))

    if info.not_after is None:
        findings.append(Finding("tls_cert", "TLS certificate expiry", "high", WARN,
                                "Certificate expiry could not be read.", remediation))
        return findings
    days = (info.not_after - now).days
    if days < 0:
        findings.append(Finding("tls_cert", "TLS certificate expiry", "high", FAIL,
                                "Certificate expired %d days ago (%s)."
                                % (abs(days), info.not_after.date().isoformat()),
                                remediation, info.not_after.isoformat()))
    elif days < 30:
        findings.append(Finding("tls_cert", "TLS certificate expiry", "medium", WARN,
                                "Certificate expires in %d days (%s)."
                                % (days, info.not_after.date().isoformat()),
                                remediation, info.not_after.isoformat()))
    else:
        findings.append(Finding("tls_cert", "TLS certificate expiry", "high", PASS,
                                "Certificate is valid for %d more days (%s)."
                                % (days, info.not_after.date().isoformat()),
                                remediation, info.not_after.isoformat()))
    return findings


# --------------------------------------------------------------------------- #
# Audit driver
# --------------------------------------------------------------------------- #
def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def audit(
    target: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    fetcher: Optional[Callable[[str, float], Response]] = None,
    tls_probe: Optional[Callable[..., TlsInfo]] = None,
    check_paths: bool = True,
    extra_paths: Sequence[str] = (),
    allow_http: bool = False,
    skip_tls: bool = False,
    now: Optional[datetime] = None,
) -> AuditReport:
    """Audit one target and return an :class:`AuditReport`."""
    fetch = fetcher or http_get
    started = time.time()
    url = normalize_url(target)
    if urlparse(url).scheme == "http" and not allow_http:
        raise ValueError(
            "refusing to audit a plain http:// target; pass allow_http=True "
            "(CLI: --allow-http) only for local test servers"
        )

    findings: List[Finding] = []
    root = fetch(url, timeout)
    final_url = root.final_url or url

    if root.error:
        findings.append(Finding(
            "connection", "HTTPS reachability", "high", FAIL,
            "Could not reach %s (%s)." % (url, root.error),
            "Check DNS, the firewall, and that the site serves HTTPS.",
        ))
        return AuditReport(
            target=target.strip(),
            final_url=final_url,
            checked_at=_now_iso(),
            findings=findings,
            duration_ms=int((time.time() - started) * 1000),
        )

    if root.status >= 500:
        findings.append(Finding("http_status", "Root response", "medium", WARN,
                                "%s returned HTTP %d." % (url, root.status),
                                "Investigate the server error before auditing further."))
    else:
        findings.append(Finding("http_status", "Root response", "info", PASS,
                                "%s returned HTTP %d." % (url, root.status)))

    final_scheme = urlparse(final_url).scheme
    if urlparse(url).scheme == "http" and final_scheme == "https":
        findings.append(Finding("https_redirect", "HTTP to HTTPS redirect", "high", PASS,
                                "Plain HTTP redirects to %s." % final_url))
    elif urlparse(url).scheme == "http":
        # ``allow_http`` targets are local test servers by definition; see the CLI help.
        findings.append(Finding("https_redirect", "HTTP to HTTPS redirect", "info", SKIP,
                                "Plain-HTTP test target: redirect check not applicable."))

    findings.extend(evaluate_headers(root.headers))

    sec_url = urljoin(final_url, SECURITY_TXT_PATH)
    findings.extend(evaluate_security_txt(fetch(sec_url, timeout), now=now))

    if check_paths:
        base = "%s://%s" % (urlparse(final_url).scheme, urlparse(final_url).netloc)
        for path in tuple(DEFAULT_EXPOSURE_PATHS) + tuple(extra_paths):
            response = fetch(urljoin(base + "/", path.lstrip("/")), timeout)
            findings.append(evaluate_exposure(path, response))

    if skip_tls or final_scheme != "https":
        findings.append(Finding("tls", "TLS protocol", "info", SKIP,
                                "TLS checks skipped."))
    else:
        probe = tls_probe or probe_tls
        parsed = urlparse(final_url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        findings.extend(evaluate_tls(probe(host, port, timeout), now=now))

    return AuditReport(
        target=target.strip(),
        final_url=final_url,
        checked_at=_now_iso(),
        findings=findings,
        duration_ms=int((time.time() - started) * 1000),
    )


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #
STATUS_ICON = {PASS: "PASS", FAIL: "FAIL", WARN: "WARN", SKIP: "SKIP"}


def render_text(report: AuditReport) -> str:
    lines = [
        "%s %s" % (TOOL_NAME, TOOL_VERSION),
        "Target : %s" % report.target,
        "Final  : %s" % report.final_url,
        "Checked: %s" % report.checked_at,
        "Score  : %d/100 (grade %s)" % (report.score(), report.grade()),
        "-" * 72,
    ]
    for finding in report.findings:
        lines.append(
            "%-4s  %-8s  %s" % (STATUS_ICON.get(finding.status, finding.status.upper()),
                                finding.severity, finding.title)
        )
        if finding.status in (FAIL, WARN):
            lines.append("        %s" % finding.detail)
            if finding.remediation:
                lines.append("        fix: %s" % finding.remediation)
    counts = report.counts()
    lines.append("-" * 72)
    lines.append(
        "%d pass, %d warn, %d fail, %d skipped"
        % (counts.get(PASS, 0), counts.get(WARN, 0), counts.get(FAIL, 0), counts.get(SKIP, 0))
    )
    return "\n".join(lines)


def render_markdown(report: AuditReport, *, title: Optional[str] = None) -> str:
    heading = title or "Web security posture report"
    lines = [
        "# %s" % heading,
        "",
        "| | |",
        "|---|---|",
        "| Target | `%s` |" % report.target,
        "| Final URL | `%s` |" % report.final_url,
        "| Checked (UTC) | %s |" % report.checked_at,
        "| Tool | %s %s |" % (report.tool, report.version),
        "| Score | **%d/100** (grade %s) |" % (report.score(), report.grade()),
        "",
        "## Summary",
        "",
        "| Status | Count |",
        "|---|---|",
    ]
    counts = report.counts()
    for status in (FAIL, WARN, PASS, SKIP):
        lines.append("| %s | %d |" % (STATUS_ICON[status], counts.get(status, 0)))
    lines += ["", "## Findings", "", "| Check | Severity | Status | Detail |", "|---|---|---|---|"]
    for finding in report.findings:
        detail = finding.detail.replace("|", "\\|")
        lines.append(
            "| `%s` | %s | %s | %s |"
            % (finding.check, finding.severity, STATUS_ICON.get(finding.status, finding.status), detail)
        )
    remediations = [f for f in report.findings if f.status in (FAIL, WARN) and f.remediation]
    if remediations:
        lines += ["", "## Remediation", ""]
        for finding in remediations:
            lines.append("- **%s** (%s): %s" % (finding.title, finding.severity, finding.remediation))
    lines += [
        "",
        "---",
        "",
        "_Generated by %s %s. Read-only checks; only run against systems you own "
        "or are authorised to test._" % (report.tool, report.version),
    ]
    return "\n".join(lines)


def render_json(reports: Sequence[AuditReport], *, indent: int = 2) -> str:
    payload = {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "generated_at": _now_iso(),
        "reports": [report.to_dict() for report in reports],
    }
    return json.dumps(payload, ensure_ascii=False, indent=indent)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Read-only web security posture auditor (headers, TLS, security.txt, exposures).",
    )
    parser.add_argument("targets", nargs="+", metavar="TARGET",
                        help="host or URL, for example https://example.com")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="per-request timeout in seconds (default: %(default)s)")
    parser.add_argument("--no-path-checks", action="store_true",
                        help="skip the accidental-exposure path probes")
    parser.add_argument("--path", action="append", default=[], dest="paths",
                        help="extra path to probe for exposure (repeatable)")
    parser.add_argument("--skip-tls", action="store_true",
                        help="skip the TLS handshake / certificate check")
    parser.add_argument("--allow-http", action="store_true",
                        help="allow plain http:// targets (local test servers only)")
    parser.add_argument("--json", dest="json_out", metavar="FILE",
                        help="write a JSON report to FILE")
    parser.add_argument("--markdown", dest="md_out", metavar="FILE",
                        help="write a Markdown report to FILE")
    parser.add_argument("--quiet", action="store_true", help="suppress the console summary")
    parser.add_argument("--fail-on", choices=["high", "medium", "low", "info", "none"],
                        default="high",
                        help="exit 1 when a failure at or above this severity is found "
                             "(default: %(default)s)")
    parser.add_argument("--version", action="version",
                        version="%s %s" % (TOOL_NAME, TOOL_VERSION))
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    reports: List[AuditReport] = []
    for target in args.targets:
        try:
            report = audit(
                target,
                timeout=args.timeout,
                check_paths=not args.no_path_checks,
                extra_paths=args.paths,
                allow_http=args.allow_http,
                skip_tls=args.skip_tls,
            )
        except ValueError as exc:
            print("%s: %s" % (TOOL_NAME, exc), file=sys.stderr)
            return 2
        reports.append(report)
        if not args.quiet:
            print(render_text(report))
            if len(args.targets) > 1:
                print()

    if args.md_out:
        with open(args.md_out, "w", encoding="utf-8") as handle:
            handle.write("\n\n".join(render_markdown(r) for r in reports) + "\n")
        if not args.quiet:
            print("Markdown report written to %s" % args.md_out)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as handle:
            handle.write(render_json(reports) + "\n")
        if not args.quiet:
            print("JSON report written to %s" % args.json_out)

    if args.fail_on == "none":
        return 0
    worst = [r for r in reports if r.failing(args.fail_on)]
    return 1 if worst else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
