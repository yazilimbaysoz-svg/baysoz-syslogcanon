# baysoz-syslogcanon

**Offline RFC 5424 / RFC 3164 syslog conformance and log-injection oracle.**
Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-syslogcanon/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-syslogcanon/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-informational.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Zero runtime deps](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](pyproject.toml)
[![Baysöz Labs](https://img.shields.io/badge/Baysöz-Labs-1f6feb.svg)](mailto:baysozlabs@proton.me)

`syslogcanon` answers a question parsers do not: **is this captured syslog stream
provably safe and portable, and can CI reject it with a stable fingerprint?**
It splits RFC 6587 frames, parses RFC 5424 and RFC 3164 without ever raising,
applies 26 byte-provable rules, and emits text, JSON or SARIF 2.1.0.

## Why this exists

Syslog is the lowest-common-denominator log transport, and implementations keep
disagreeing about framing, header recovery and encoding:

- Fluent Bit TCP can re-emit stale records on an empty line and discards data
  after a zero octet count ([#12476](https://github.com/fluent/fluent-bit/issues/12476)).
- Vector may drop valid RFC 5424 records whose HOSTNAME is an IPv6 address
  ending in `::` ([#26103](https://github.com/vectordotdev/vector/issues/26103)).
- OTel stanza can adopt a later `<N>` token when PRI is missing
  ([#54140](https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/54140)).
- Fluentd can rescan and match a header later in the message
  ([#5630](https://github.com/fluent/fluentd/issues/5630)).
- CR/LF injection is the canonical CWE-117 log-forging vector
  ([CWE-117](https://cwe.mitre.org/data/definitions/117.html)).

These are not cosmetic. They are silent record loss, field smuggling and forged
audit trails. See [`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the
live ecosystem research and non-duplication analysis.

## Features

- **RFC 6587 framing**: octet-counted, non-transparent and single-record modes,
  with deterministic diagnostics for zero counts, truncation, leading zeroes,
  empty lines and embedded CR.
- **RFC 5424 parsing**: PRI, RFC 3339 timestamps, bounded identity fields, and a
  STRUCTURED-DATA state machine with `\"`, `\\`, `\]` escaping.
- **RFC 3164 parsing**: legacy timestamp, HOSTNAME, `TAG[pid]:` and legacy
  injection detection.
- **Security rules**: CR/LF log injection, NUL, control bytes, ANSI escapes,
  nested headers, SD smuggling, BOM/UTF-8 semantics.
- **Compatibility profiles**: `auto`, `rfc5424-strict`, `rfc3164-legacy`,
  `vector`, `fluent-bit`, `fluentd`, `otel-stanza`, plus a `differential` view.
- **Deterministic reporting**: text, JSON (`schemaVersion: 1`) and SARIF 2.1.0
  with stable `partialFingerprints`.
- **Zero runtime dependencies**: Python 3.13 standard library only.
- **Self-verifying**: a shipped 26-case adversarial corpus runs in CI.

## Install

From source (recommended until the first tagged distribution):

```bash
git clone https://github.com/yazilimbaysoz-svg/baysoz-syslogcanon
cd baysoz-syslogcanon
uv venv --python 3.13
uv pip install -e .
uv run syslogcanon --version
```

As an isolated tool:

```bash
uv tool install git+https://github.com/yazilimbaysoz-svg/baysoz-syslogcanon
syslogcanon --version
```

`--version` always prints the Baysöz Labs attribution:

```text
baysoz-syslogcanon 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
```

## Quickstart

Inspect the shipped adversarial example:

```bash
uv run syslogcanon scan examples/adversarial.log
```

Real output from v0.1.0:

```text
baysoz-syslogcanon 0.1.0 — Baysöz Labs <baysozlabs@proton.me>

== examples/adversarial.log == profile=auto framing=nontransparent frames=5 bytes=361
HIGH     SYS002  examples/adversarial.log:2:1  PRI outside the RFC range
         PRI 999 exceeds the RFC maximum of 191
         evidence: <999>
HIGH     SYS003  examples/adversarial.log:3:44  Nested syslog header or PRI feedback loop
         message body embeds another syslog header (feedback loop)
         evidence: <13>1 2024-01-01T
HIGH     SYS015  examples/adversarial.log:4:43  ANSI or terminal escape sequence
         ANSI escape sequence can manipulate terminals and log viewers
         evidence: \x1b[2Jterminal inje
MEDIUM   FRA004  examples/adversarial.log:5:1  Empty non-transparent frame
         empty line in non-transparent stream
         evidence: \n
-- 4 finding(s): 0 critical, 3 high, 1 medium, 0 low — gate FAIL

TOTAL 4 finding(s): 0 critical, 3 high, 1 medium, 0 low — fail-on high — FAIL
```

The process exits `1` because findings meet the default `--fail-on high`
threshold. Use `--fail-on medium|low|critical|none` to tune the gate.

Machine-readable output:

```bash
syslogcanon scan examples/adversarial.log --format json
syslogcanon scan examples/adversarial.log --format sarif --output syslog.sarif
syslogcanon parse examples/adversarial.log
syslogcanon explain SYS012
syslogcanon rules --format json
syslogcanon profiles
syslogcanon differential examples/adversarial.log
```

Run the built-in adversarial corpus:

```bash
uv run syslogcanon selftest
```

```text
selftest: 26/26 passed — PASS
```

## Rules

| Family | IDs | Examples |
| --- | --- | --- |
| Framing | `FRA001`–`FRA006` | octet limits, zero counts, empty lines, oversized frames |
| Header & grammar | `SYS001`–`SYS021` | PRI range, version, timestamps, identity fields, SD grammar |
| Security | `SYS003`, `SYS010`–`SYS018` | nested headers, SD smuggling, CR/LF, NUL, ANSI, UTF-8 |
| Portability | `PORT001` | cited upstream-risk annotations per profile |

`syslogcanon rules` prints every rule with severity, description, remediation,
tags and references. `syslogcanon explain <ID>` prints one rule in detail.

## Profiles

A profile is a **policy bundle**, not an emulator. It changes strictness and
adds annotations for publicly reported upstream issues; it never claims to
reproduce a third-party parser's private implementation.

| Profile | Purpose |
| --- | --- |
| `auto` | Standards-first policy accepting RFC 5424 and RFC 3164 |
| `rfc5424-strict` | Reject RFC 3164 records |
| `rfc3164-legacy` | Accept legacy records; mute the low UTF-8 portability note |
| `vector` | Annotate the public IPv6 HOSTNAME issue |
| `fluent-bit` | Annotate empty-message / empty-frame issues |
| `fluentd` | Annotate the header-rescan issue |
| `otel-stanza` | Annotate `allow_skip_pri_header` ambiguity |

## CI integration

```yaml
- name: Syslog conformance gate
  run: |
    syslogcanon scan captured.log --format sarif \
      --output syslog.sarif --fail-on high

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@bd1677e6543e453c6fa94c1e3b3227af5a7d69d6 # v3
  with:
    sarif_file: syslog.sarif
```

The JSON schema is stable (`schemaVersion: 1`). SARIF results include
`partialFingerprints["syslogcanon/v1"]`, so baselining and deduplication are
deterministic across runs.

## Library API

```python
from baysoz_syslogcanon import Severity, scan_bytes

result = scan_bytes(
    b"<999>1 2024-01-01T00:00:00Z host app - - - injected\r\nforged",
    path="captured.log",
    mode="single",
    profile="auto",
)

for finding in result.findings:
    print(finding.rule_id, finding.severity.label, finding.location.line)

assert result.exceeds(Severity.HIGH)
```

Public API: `scan_bytes`, `parse_frame`, `split_frames`, `analyze_frame`,
`RULES`, `all_rules`, `get_rule`, `Severity`, `Finding`, `ScanResult`.

## Architecture

```text
bytes
  │
  ▼
framing.split_frames()      RFC 6587 octet-counted / non-transparent / single
  │
  ▼
parser.parse_frame()        PRI · RFC 5424 · RFC 3164 · STRUCTURED-DATA
  │
  ▼
analysis.analyze_frame()    CR/LF · NUL · ESC · control · encoding · smuggling
  │
  ▼
profile.check_profile()     strictness + cited upstream annotations
  │
  ▼
scanner.scan_bytes()        mute low-risk notes · fingerprint · sort · dedupe
  │
  ▼
report.render_*()           deterministic text · JSON · SARIF 2.1.0
```

Every finding maps to a cited RFC clause or public issue. Parsing is total and
linear; evidence is escaped and bounded; profiles cannot hide security rules.
Read [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full design and
[`docs/MARKET_RESEARCH.md`](docs/MARKET_RESEARCH.md) for the ecosystem analysis.

## Quality gates

```bash
uv venv --python 3.13
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
uv run syslogcanon selftest
```

The repository CI runs the same gates and requires zero findings.

## Security

- Offline by design: no network, no subprocess, no `eval`, no dynamic import.
- Input is bounded per frame (`--max-message-bytes`, default 65536).
- Evidence is escaped and truncated before rendering.
- Profiles may mute only low-severity portability notes.

Report vulnerabilities to **baysozlabs@proton.me**. See [`SECURITY.md`](SECURITY.md).

## License

MIT © 2026 **Baysöz Labs** <baysozlabs@proton.me> — see [`LICENSE`](LICENSE).
