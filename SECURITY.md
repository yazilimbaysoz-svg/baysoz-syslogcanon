# Security Policy — baysoz-syslogcanon

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |
| < 0.1 | No |

## Reporting a vulnerability

Email **baysozlabs@proton.me** with:

- affected version and command line,
- a minimal reproducer (bytes or file),
- observed and expected behaviour,
- impact assessment if known.

Do not open a public issue for an exploitable defect before coordination.
Acknowledgement target: 3 business days. Remediation target: 30 days for high
or critical issues.

## Threat model

The oracle processes untrusted, potentially hostile log bytes. It assumes:

- Input may be arbitrarily malformed, truncated or adversarial.
- Input may contain control characters, invalid UTF-8, NUL and ANSI escapes.
- File paths are provided by the local operator.

It does not assume network access, elevated privileges, or a trusted input
source.

## Security properties

- Parsing is total: hostile input never raises and never hangs.
- Parsing and scanning are linear in input size; no catastrophic backtracking.
- Input is bounded per frame by `--max-message-bytes` (default 65536).
- Evidence is escaped and truncated before rendering.
- No network, no subprocess, no `eval`, no dynamic import.
- No secrets are read, logged or transmitted.
- Profiles may mute only low-severity portability notes; security rules cannot
  be suppressed by a profile.

## Supply chain

- Zero runtime dependencies; Python 3.13 standard library only.
- Build backend: Hatchling.
- CI runs tests, Ruff (`E,F,W,S,B`), Semgrep `p/default`, and the built-in
  adversarial corpus.
- GitHub Actions use least-privilege `contents: read` permissions.

## Out of scope

- The correctness of third-party syslog senders or receivers.
- Cryptographic transport security (RFC 5425 TLS) in v0.1.0.
- Denial of service caused by feeding unbounded data without setting
  `--max-message-bytes`.

## Disclosure

Please give Baysöz Labs a reasonable window to fix the issue before public
disclosure. Credit is offered on request.

Baysöz Labs is a project identity; this document intentionally uses no legal
entity suffix.
