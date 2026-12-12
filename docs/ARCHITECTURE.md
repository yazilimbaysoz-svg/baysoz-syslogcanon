# Architecture — baysoz-syslogcanon

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg

## 1. Design goals

- **Deterministic**: same bytes and flags ⇒ same findings, ordering and
  fingerprints. No clock, randomness, network or environment dependence.
- **Total**: hostile input never raises. Parsing degrades to best-effort and
  still emits security findings.
- **Provable**: every finding is derived from bytes on the wire and maps to a
  cited RFC clause or public issue.
- **Dependency-free**: Python 3.13 standard library only at runtime.
- **Composable**: CLI and importable library share one pipeline.

## 2. Pipeline

```
bytes
  │
  ▼
framing.split_frames()        RFC 6587 octet-counted / non-transparent / single
  │  frames + stream issues
  ▼
parser.parse_frame()          PRI, RFC 5424 header, RFC 3164 header, SD machine
  │  ParsedMessage + structural issues
  ▼
analysis.analyze_frame()      CR/LF, NUL, ESC, control bytes, encoding, smuggling
  │  security issues
  ▼
profile.check_profile()       policy strictness + cited upstream annotations
  │  profile issues
  ▼
scanner.scan_bytes()          mute low-risk rules, fingerprint, sort, dedupe
  │  ScanResult
  ▼
report.render_{text,json,sarif}()
```

Each stage is independently testable. Framing never parses messages; parsing
never decides policy; policy never invents bytes.

## 3. Module map

| Module | Responsibility |
| --- | --- |
| `about.py` | Version, vendor, contact, homepage constants |
| `model.py` | Immutable `Rule`, `Location`, `Finding`, `ScanResult`; severity |
| `rules.py` | 26 rules with severity, tags, remediation and references |
| `framing.py` | RFC 6587 splitter with bounded framing diagnostics |
| `parser.py` | Never-throwing RFC 5424/3164 parser and SD state machine |
| `analysis.py` | Byte-level security checks over the message body |
| `profile.py` | Policy bundles and cited upstream-risk annotations |
| `scanner.py` | Orchestration, muting, fingerprints, deterministic ordering |
| `report.py` | Text, JSON and SARIF 2.1.0 renderers |
| `corpus.py` | Built-in adversarial corpus and exact self-test runner |
| `cli.py` | `scan`, `parse`, `rules`, `explain`, `profiles`, `selftest`, `differential` |

## 4. Parsing model

### 4.1 PRI

`<PRIVAL>` with 1–3 decimal digits, value 0–191. Missing or malformed PRI is
reported but parsing continues, because the rest of the record is still useful
for injection analysis.

### 4.2 RFC 5424

Tokens are read without regex backtracking. After `VERSION`:

`TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA [MSG]`

- Timestamp: RFC 3339 with mandatory offset, up to six fractional digits,
  calendar-validated, leap second 60 accepted.
- Identity fields: NILVALUE `-` or bounded printable US-ASCII without spaces.
- IPv6 literals such as `2001:db8::` are valid HOSTNAME values.
- STRUCTURED-DATA is parsed by an explicit state machine, not a greedy regex.
  It understands `\"`, `\\`, `\]`, rejects other escapes, and reports
  unescaped `]` without losing the rest of the record.

### 4.3 RFC 3164

`Mmm dd hh:mm:ss HOSTNAME TAG[pid]: CONTENT`

- Timestamp is validated for day/time ranges; the year is inherently absent.
- TAG is validated for length and injection characters.
- Extra colons or bracket fragments raise `SYS016`.

## 5. Determinism contract

- Finding order: `(byte_offset, rule_id, message, evidence)`.
- Fingerprint: `sha256(rule_id NUL path NUL offset NUL bounded_evidence)[:32]`.
- No timestamps in JSON or SARIF; SARIF `invocations` omit `startTimeUtc`.
- Evidence is escaped (`\r`, `\n`, `\t`, `\xNN`) and truncated to 160 chars.
- Rule iteration is sorted by id.

This makes SARIF results stable across CI runs and suitable for baselining.

## 6. Security model

- No network access, no subprocess, no `eval`, no dynamic import.
- Input size is bounded per frame by `--max-message-bytes` (default 65536).
- Parsing is linear in input length; no catastrophic regex backtracking.
- Evidence is bounded and escaped before reaching a terminal or JSON encoder.
- Profiles may mute only **low** severity rules; security rules cannot be
  hidden by a profile.
- The tool reads local files or stdin and writes local files or stdout.

## 7. Profiles vs emulation

Profiles are policy bundles. They change strictness and add annotations for
publicly reported upstream issues (Vector #26103, Fluent Bit #12476/#12583,
Fluentd #5630, OTel #54140). The oracle does **not** claim byte-perfect
reproduction of any third-party parser. This boundary is deliberate: a conformance
oracle must be honest about what it can prove.

## 8. Output contracts

- **Text**: human-readable, stable, no ANSI by default.
- **JSON**: `schemaVersion: 1`, tool identity, aggregate summary, per-file results.
- **SARIF**: 2.1.0, `tool.driver.organization = "Baysöz Labs"`, rule metadata,
  `partialFingerprints["syslogcanon/v1"]`, severity mapping
  `critical/high → error`, `medium → warning`, `low → note`.

## 9. Failure behaviour

| Condition | Exit code |
| --- | --- |
| Gate passed / self-test passed | 0 |
| Gate failed / self-test failed | 1 |
| Usage, I/O, output-write or unknown-rule error | 2 |

## 10. Extension points

- Add a rule in `rules.py` and a check in `analysis.py` or `profile.py`.
- Add a corpus case in `corpus.py`; `selftest` enforces exact expectations.
- Add a profile in `profile.py`; `differential` picks it up automatically.
- Add a renderer in `report.py` without touching parsing or policy.

## 11. Testing strategy

- Unit tests for framing, parsing, rules, analysis and rendering.
- Integration tests for scanner determinism and profile behaviour.
- CLI tests for every subcommand, exit code and attribution line.
- Corpus tests assert exact rule sets, so a stub cannot pass.
- Attribution tests enforce Baysöz Labs identity across public files.

## 12. Known limitations

- UDP datagram boundaries (RFC 5426) and TLS framing (RFC 5425) are not modelled
  yet; they are roadmap items.
- RFC 3164 has no year; ordering across year boundaries is out of scope.
- Vendor-specific SD dictionaries are treated as opaque identifiers.
- Profiles annotate known public issues but do not run third-party binaries.
