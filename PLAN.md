# PLAN — baysoz-syslogcanon

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg

## Mission

Give observability and security teams a deterministic, offline gate for syslog
wire conformance and log-injection safety, with SARIF output that CI can enforce.

## Scope (v0.1.0)

In scope:

- RFC 6587 octet-counted and non-transparent framing, plus single-record mode.
- RFC 5424 header, STRUCTURED-DATA state machine, BOM/UTF-8 semantics.
- RFC 3164 legacy header, TAG/PID parsing and injection detection.
- CWE-117 / CWE-150 content rules (CR/LF, control bytes, NUL, ANSI escapes).
- Deterministic text, JSON and SARIF 2.1.0 output with severity gates.
- Compatibility profiles with cited upstream-risk annotations.
- Built-in adversarial corpus executed by `syslogcanon selftest`.
- Zero runtime dependencies; Python 3.13+.

Out of scope for v0.1.0:

- Live network collection (UDP/TCP/TLS listeners).
- RFC 5425 TLS and RFC 5426 UDP datagram modelling.
- Vendor-specific structured-data dictionaries.
- Emulation of third-party parsers.

## Workstreams

1. **Protocol core** — framing, PRI, RFC 5424, RFC 3164, SD grammar.
2. **Security analysis** — byte-level injection and encoding rules.
3. **Policy** — profiles, strictness, upstream annotations, differential view.
4. **Reporting** — deterministic text/JSON/SARIF and fingerprint stability.
5. **Assurance** — adversarial corpus, unit/integration/CLI tests, self-test.
6. **Documentation** — market research, architecture, security, changelog.

## Milestones

| Milestone | Exit criteria |
| --- | --- |
| M1 Protocol core | Canonical RFC 5424/3164 examples parse with zero findings |
| M2 Security rules | CR/LF, NUL, ESC, encoding and SD-smuggling cases detected |
| M3 Policy | Profiles and `differential` behave deterministically |
| M4 Reporting | JSON and SARIF 2.1.0 validate and carry stable fingerprints |
| M5 Assurance | `pytest`, `ruff`, `semgrep` and `selftest` all pass |
| M6 Release | GitHub repository published with topics and metadata |

## Acceptance criteria

- `uv venv && uv pip install -e . && uv pip install pytest`
- `uv run pytest -q` — all tests pass.
- `ruff check --select E,F,W,S,B .` — zero findings.
- `semgrep --config p/default --error .` — zero findings.
- `syslogcanon selftest` — 26/26 PASS.
- `syslogcanon --version` and `--help` attribute Baysöz Labs.
- No stubs, no fabricated output, no network dependency.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Over-claiming parser parity | Profiles documented as policy, not emulation |
| False positives on valid logs | Canonical examples must produce zero findings |
| Non-deterministic SARIF | No timestamps; stable ordering and fingerprints |
| Security regressions | Corpus cases are exact and run in CI |
| Scope creep | Explicit non-goals and milestone gates |

## Roadmap after v0.1.0

- RFC 5425 TLS record framing and certificate-bound sender checks.
- RFC 5426 UDP datagram boundary validation.
- RFC 6012 DTLS transport profile.
- Baselining: accept a SARIF baseline and report only new findings.
- Optional YAML policy files with signed profiles.
