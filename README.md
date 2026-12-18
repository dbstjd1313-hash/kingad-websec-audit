# kingad-websec-audit

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)
[![Tests: 55 passing](https://img.shields.io/badge/tests-55%20passing-brightgreen.svg)](test_websec_audit.py)

A small, dependency-free **web security posture auditor** for teams that run their own
web services. It answers the question *"is the outside of our site configured the way we
think it is?"* in one command, and produces a machine-readable report you can diff,
archive, or fail a build on.

```
kingad-websec-audit 1.0.0
Target : iammarketer.com
Final  : https://iammarketer.com
Checked: 2026-12-17T18:16:13+00:00
Score  : 55/100 (grade D)
------------------------------------------------------------------------
FAIL  high      Strict-Transport-Security (HSTS)
        HSTS header is missing, so browsers may still be downgraded to plain HTTP.
        fix: Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' ...
PASS  high      TLS protocol
PASS  high      Accidental exposure: /.env
------------------------------------------------------------------------
8 pass, 6 warn, 2 fail, 0 skipped
```

## Why

Small product teams ship fast and rarely look at the *transport* and *policy* layer of
their own sites: HSTS is missing, a CSP was never written, `/.env` is one bad deploy away
from being public, and `/.well-known/security.txt` — the file a security researcher looks
for first — does not exist. Generic scanners are heavy, opinionated about infrastructure,
and often want to run exploits. This tool does the opposite: **a small set of read-only,
well-understood checks, with a plain explanation and a fix for every failure.**

It is used in production by [KingAd](https://iammarketer.com) to audit its own domains
(`iammarketer.com`, `sajuconnect.com`) and by the maintainer when onboarding a new service.

## What it checks

| Area | Check | What a failure means |
|---|---|---|
| Transport | **TLS protocol** | TLS 1.0/1.1 negotiated, or the handshake fails |
| Transport | **Certificate expiry** | Expired, or expiring within 30 days |
| Transport | **HTTP → HTTPS redirect** | Plain HTTP is served instead of redirecting |
| Headers | **HSTS** | `Strict-Transport-Security` missing, `max-age` too short, or no `includeSubDomains` |
| Headers | **CSP** | No `Content-Security-Policy`, or it contains `'unsafe-inline'`, `'unsafe-eval'` or a wildcard |
| Headers | **Clickjacking** | Neither `X-Frame-Options` nor CSP `frame-ancestors` |
| Headers | **nosniff** | `X-Content-Type-Options` missing or wrong |
| Headers | **Referrer-Policy** | Missing, or `unsafe-url` |
| Headers | **Permissions-Policy** | No policy for camera, microphone, geolocation, … |
| Headers | **Version disclosure** | `Server: nginx/1.18.0`, `X-Powered-By: Express` |
| Policy | **security.txt** | Missing, malformed, or expired (RFC 9116: `Contact`, `Expires`, …) |
| Exposure | **Accidental exposure** | `/.env`, `/.git/HEAD`, `/.git/config`, `/.DS_Store`, `/server-status` return `200` |

Every finding carries `severity` (`high` / `medium` / `low` / `info`), `status`
(`pass` / `warn` / `fail` / `skip`), a human explanation, and a concrete remediation.

## Install

No dependencies — the Python standard library only.

```bash
git clone https://github.com/dbstjd1313-hash/kingad-websec-audit.git
cd kingad-websec-audit
python3 websec_audit.py --help
```

Requires Python 3.9 or newer (uses `datetime.fromisoformat` with `Z` handling and
dataclasses). Tested on CPython 3.12.

## Usage

```bash
# Audit one site
python3 websec_audit.py https://example.com

# Human summary + Markdown and JSON reports
python3 websec_audit.py example.com \
    --markdown report.md --json report.json

# Several sites in one run, with extra exposure probes
python3 websec_audit.py iammarketer.com sajuconnect.com \
    --path /backup.zip --json posture.json

# Headers/policy only (no path probing, no TLS handshake)
python3 websec_audit.py example.com --no-path-checks --skip-tls

# Use it as a gate in CI: non-zero exit if a high-severity check fails
python3 websec_audit.py https://example.com --quiet --json report.json --fail-on high
```

### Options

| Option | Meaning |
|---|---|
| `--timeout SECONDS` | Per-request timeout (default `10`) |
| `--json FILE` | Write a JSON report |
| `--markdown FILE` | Write a Markdown report |
| `--no-path-checks` | Skip the accidental-exposure probes |
| `--path PATH` | Add one extra path to probe (repeatable) |
| `--skip-tls` | Skip the TLS handshake / certificate check |
| `--allow-http` | Allow a plain `http://` target (local test servers only) |
| `--quiet` | No console summary |
| `--fail-on LEVEL` | Exit `1` on a `fail` at or above `high`/`medium`/`low`/`info` (default `high`), or `none` |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Audit ran; no failure at or above `--fail-on` |
| `1` | At least one failure at or above `--fail-on` |
| `2` | Invalid target / usage error |

## Reports

**JSON** — stable enough to diff between deploys and archive as evidence:

```json
{
  "tool": "kingad-websec-audit",
  "version": "1.0.0",
  "generated_at": "2026-12-17T18:16:22+00:00",
  "reports": [
    {
      "target": "sajuconnect.com",
      "final_url": "https://sajuconnect.com",
      "checked_at": "2026-12-17T18:16:22+00:00",
      "summary": {"score": 23, "grade": "F", "fail": 4, "warn": 3, "pass": 9, "skip": 0},
      "findings": [
        {
          "check": "hsts",
          "title": "Strict-Transport-Security (HSTS)",
          "severity": "high",
          "status": "fail",
          "detail": "HSTS header is missing, ...",
          "remediation": "Send 'Strict-Transport-Security: max-age=31536000; ...'",
          "evidence": ""
        }
      ]
    }
  ]
}
```

**Markdown** — a report you can attach to a ticket, paste into a wiki, or hand to a
non-specialist: summary table, findings table, and a remediation list.

### Score

`100` minus `25` per high, `10` per medium and `3` per low finding; warnings count half.
Grades: `A` ≥ 90, `B` ≥ 80, `C` ≥ 65, `D` ≥ 50, otherwise `F`. The number is a
conversation starter, not a certification — always read the findings.

## Architecture

```
websec_audit.py
├── Response / Finding / TlsInfo / AuditReport   # plain dataclasses, JSON-ready
├── http_get()          # urllib GET, returns a Response even for 4xx/5xx/timeouts
├── probe_tls()         # ssl handshake: protocol, cipher, certificate expiry
├── evaluate_headers()  # pure functions over a lower-cased header mapping
├── evaluate_security_txt()  # RFC 9116 parsing + validation
├── evaluate_exposure()      # status-code classification per probed path
├── evaluate_tls()           # protocol + expiry policy
├── audit()             # orchestrates the checks; fetch/tls are injectable
└── render_text / render_markdown / render_json, main()
```

Design choices that keep it small and testable:

- **No third-party packages.** `urllib`, `ssl`, `socket`, `json` are enough, so the tool
  runs anywhere Python does — including a locked-down CI container.
- **Pure check functions.** `evaluate_headers({"strict-transport-security": "max-age=0"})`
  is a unit test; no network needed to test the policy rules.
- **Injectable I/O.** `audit(..., fetcher=..., tls_probe=...)` lets tests cover the whole
  pipeline with canned responses, including failure and error paths.
- **One request per check.** Nothing is fuzzed, enumerated or brute-forced; a full audit of
  one host is about ten GET requests.

## Tests

```bash
python3 -m unittest -v test_websec_audit.py
```

55 tests: header policy rules (pass/warn/fail for each), RFC 9116 parsing and validation,
exposure classification, TLS evaluation, URL normalisation, full-pipeline audits against
canned responses, JSON/Markdown rendering, and integration tests that start a real
`ThreadingHTTPServer` on localhost and drive the CLI end to end (including exit codes).

## Responsible use

This tool only performs ordinary `GET` requests against a host you name. It does not
exploit, fuzz, brute-force or modify anything. **Run it only against systems you own or
have explicit written permission to test.** Probing paths on a system you do not control
can be unlawful (in Korea, see 정보통신망법 제48조). Use `--no-path-checks` if you only want the
header/policy review.

Reports are point-in-time observations of the response headers and certificate that the
server returned; a `pass` is not a guarantee that the application is secure.

## 한국어 사용법

의존성 없는 **자사 웹서비스 보안 설정 점검 도구**입니다. HSTS·CSP·X-Frame-Options·nosniff·
Referrer-Policy·Permissions-Policy, TLS 버전·인증서 만료, `/.well-known/security.txt`(RFC 9116),
`/.env`·`/.git/HEAD` 같은 실수로 노출된 경로를 한 번에 확인합니다.

```bash
# 기본 점검 (사람이 읽는 요약 출력)
python3 websec_audit.py iammarketer.com

# JSON·Markdown 리포트 저장
python3 websec_audit.py iammarketer.com sajuconnect.com \
    --json posture.json --markdown posture.md

# 헤더·정책만 점검 (경로 탐색·TLS 생략)
python3 websec_audit.py example.com --no-path-checks --skip-tls
```

- 결과는 `pass` / `warn` / `fail` / `skip`과 심각도(`high`·`medium`·`low`·`info`)로 나오고,
  실패마다 고치는 방법(`fix:`)이 함께 출력됩니다.
- `--fail-on high`로 두면 `high` 실패가 있을 때 종료 코드가 `1`이 되어 CI 게이트로 쓸 수 있습니다.
- **반드시 본인이 소유하거나 서면으로 점검 허가를 받은 사이트에만 사용하세요.** 경로 탐색은
  `--no-path-checks`로 끌 수 있습니다.
- 테스트: `python3 -m unittest -v test_websec_audit.py` (55개).

## Roadmap

- `--config` file so a team can keep its own probe list and expected headers
- DNS-level checks (CAA, DMARC/SPF/DKIM alignment for the domain)
- `--baseline report.json` to report only regressions since the previous run

## License

Apache License 2.0 — see [LICENSE](LICENSE). Copyright 2026 KingAd.
Security reports: see [SECURITY.md](SECURITY.md).
