# Security Policy

## Supported versions

`kingad-websec-audit` is a command-line tool distributed from this repository. Security
fixes are made on the `main` branch and released as a new version; only the latest
release is supported.

| Version | Supported |
|---|---|
| 1.0.x | :white_check_mark: |

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

- Email: **dbstjd1313@iammarketer.com** (if the `security@` alias exists, use
  **security@iammarketer.com** instead)
- Or use the contact listed in <https://iammarketer.com/.well-known/security.txt>

Include, as far as you can:

- the affected version (`python3 websec_audit.py --version` or the commit hash),
- a description of the issue and its impact,
- steps to reproduce, ideally a minimal script or command line,
- any suggested fix.

If you want to encrypt your report, ask for our PGP key in a first plain-text email.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement of your report | within 3 business days |
| Initial assessment (severity, affected versions) | within 7 business days |
| Fix or mitigation plan | within 30 days for high severity |
| Public credit | offered in the release notes, if you want it |

We will tell you if we disagree that something is a vulnerability, and why.

## Scope

In scope:

- the audit logic in `websec_audit.py` (for example: a check that reports `pass` when the
  configuration is in fact insecure, or a crash on a valid response),
- unsafe behaviour of the tool itself, such as following a target into a third-party host
  or writing a file outside the requested path,
- anything that would let a **malicious server** harm the person running the audit.

Out of scope:

- the security posture of third-party sites that someone chose to audit with this tool,
- results that are "wrong" only because a site deliberately serves different headers to
  different clients,
- missing checks / feature requests — those are ordinary issues.

## Safe harbour

We will not pursue or support legal action against researchers who:

- test only against systems they own, or that this project's maintainers operate,
- avoid privacy violations, data destruction and service interruption,
- give us reasonable time to fix an issue before publishing details.

Testing the tool against sites you do not own is your responsibility, not ours: the tool
sends real requests, and unauthorised probing may be unlawful where you live.
