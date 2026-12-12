# Changelog

All notable changes to **baysoz-syslogcanon** are documented here.
Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg

The format follows Keep a Changelog and Semantic Versioning.

## [0.1.0] — 2026-12-12

### Added

- RFC 6587 framing splitter for octet-counted, non-transparent and single-record
  streams, with deterministic framing diagnostics (FRA001–FRA006).
- Never-throwing RFC 5424 parser: PRI, RFC 3339 timestamps, bounded identity
  fields, and a STRUCTURED-DATA state machine with escape validation.
- RFC 3164 parser: legacy timestamp, HOSTNAME, TAG/PID and injection detection.
- Security rules for CR/LF log injection, control bytes, NUL, ANSI escapes,
  nested headers, SD smuggling, BOM/UTF-8 semantics and legacy tag injection.
- Compatibility profiles: `auto`, `rfc5424-strict`, `rfc3164-legacy`, `vector`,
  `fluent-bit`, `fluentd`, `otel-stanza`.
- Deterministic text, JSON (`schemaVersion: 1`) and SARIF 2.1.0 output with
  stable `partialFingerprints`.
- CLI: `scan`, `parse`, `rules`, `explain`, `profiles`, `selftest`,
  `differential`, `--version`, `--help`.
- Built-in adversarial corpus of 26 cases with exact expected rule sets.
- Documentation: market research, architecture, plan, security policy.
- CI workflow running tests, Ruff, Semgrep and the self-test.

### Security

- Offline, zero-runtime-dependency design; bounded evidence; no network or
  subprocess execution.
