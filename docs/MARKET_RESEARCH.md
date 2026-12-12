# Market Research — Syslog Wire Conformance & Log-Injection Oracle

Baysöz Labs <baysozlabs@proton.me> · https://github.com/yazilimbaysoz-svg

Research window: live GitHub search on 2026-12-12 via `gh search repos` and
`gh search issues`. The existing Baysöz portfolio (100 repositories) was
inspected first to guarantee non-duplication.

## 1. Executive decision

Build **baysoz-syslogcanon**: an offline, deterministic conformance and
adversarial oracle for RFC 5424, RFC 3164 and RFC 6587 syslog streams. It
combines a framing splitter, a never-throwing parser, 26 provable rules,
compatibility profiles, and text/JSON/SARIF 2.1.0 output with a severity gate.

Why this problem, why now:

1. Syslog is the lowest-common-denominator transport for Linux, network
   appliances, Kubernetes nodes and edge devices, yet implementations disagree
   on framing, header recovery and message encoding.
2. The disagreements are not cosmetic. They produce **silent record loss**,
   **field smuggling** and **CWE-117 log forging**, which directly corrupt
   observability and incident response.
3. The ecosystem has parsers, but no neutral **conformance gate** that can be
   run in CI against captured wire bytes and produce a machine-readable
   verdict.

## 2. Live ecosystem evidence

### 2.1 Framing and transport

- `fluent/fluent-bit#12476` — `in_syslog` TCP: an empty line re-emits truncated
  copies of earlier messages; a zero octet count discards all later data on the
  connection. <https://github.com/fluent/fluent-bit/issues/12476>
- `vectordotdev/vector#26103` — the `syslog` source silently drops RFC 5424
  messages whose HOSTNAME is an IPv6 address ending in `::`.
  <https://github.com/vectordotdev/vector/issues/26103>
- `vectordotdev/vector#23613` — preserving invalid UTF-8 in syslog is an open
  compatibility problem. <https://github.com/vectordotdev/vector/issues/23613>

### 2.2 Header recovery and parser ambiguity

- `open-telemetry/opentelemetry-collector-contrib#54140` — the stanza
  `syslog_parser` with `allow_skip_pri_header` fails on messages without a PRI
  that contain `<N>` later in the text.
  <https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/54140>
- `fluent/fluentd#5630` — `parser_syslog` can match an RFC 5424 header later in
  the message and corrupt the record.
  <https://github.com/fluent/fluentd/issues/5630>
- `vectordotdev/vector#19258` — best-effort detection produces inconsistent
  parses. <https://github.com/vectordotdev/vector/issues/19258>
- `rsyslog/rsyslog#4960` — legacy priority parsing is ambiguous.
  <https://github.com/rsyslog/rsyslog/issues/4960>
- `TechnitiumSoftware/DnsServer#2173` — a syslog exporter double-wraps messages
  in RFC 5424, producing two nested headers.
  <https://github.com/TechnitiumSoftware/DnsServer/issues/2173>

### 2.3 Structured data and encoding

- `vectordotdev/vector#13503` — extracting RFC 5424 structured data from other
  fields is hard. <https://github.com/vectordotdev/vector/issues/13503>
- `fluent/fluent-bit#12583` — the RFC 5424 parser does not match events with an
  empty message. <https://github.com/fluent/fluent-bit/issues/12583>
- `rsyslog/rsyslog#284` — BOM handling is explicitly called out as needing to be
  more intelligent. <https://github.com/rsyslog/rsyslog/issues/284>

### 2.4 Security and injection

- `axonops/srslog#6` — security request to validate tag and hostname to prevent
  syslog injection. <https://github.com/axonops/srslog/issues/6>
- CWE-117 (improper output neutralization for logs) remains a recurring finding
  across public repositories; CR/LF injection is the canonical exploit.
  <https://cwe.mitre.org/data/definitions/117.html>
- OWASP documents log injection as a first-class attack class.
  <https://owasp.org/www-community/attacks/Log_Injection>

### 2.5 Parser supply

The most visible syslog parsers are libraries, not gates:

| Project | Stars (live search) | Scope |
| --- | ---: | --- |
| `mcuadros/go-syslog` | 543 | Go server library |
| `influxdata/go-syslog` | 471 | Go RFC 5424/3164 parser |
| `jeromer/syslogparser` | 126 | Go parser |
| `Roguelazer/rust-syslog-rfc5424` | 50 | Rust RFC 5424 parser |
| `EasyPost/syslog-rfc5424-parser` | 37 | Python parser |

Every one of them answers “how do I parse?”. None answers “is this stream
provably safe and portable, and can CI reject it with a stable fingerprint?”
That is the gap.

## 3. Non-duplication with the Baysöz portfolio

The portfolio already contains adjacent observability work. None overlaps the
syslog wire format:

| Existing repo | Covers | Difference from syslogcanon |
| --- | --- | --- |
| `baysoz-fblattice` | Fluent Bit configuration | Config semantics, not wire bytes |
| `vectorlattice` | Vector topology | Pipeline graph, not syslog framing |
| `baysoz-logcanon` | OTLP JSON log records | OTLP payloads, not RFC 5424/3164 |
| `baysoz-cricanon` | CRI log streams | Container runtime framing |
| `baysoz-groklattice` | Grok parser portability | Pattern language, not syslog |
| `baysoz-telemleak` | Secret/PII leak detection | Content classification |
| `baysoz-nathist`, `baysoz-metriccanon` | Metric formats | Metrics, not logs |

Syslog framing, header recovery, STRUCTURED-DATA escaping and CWE-117 are not
covered anywhere in the portfolio.

## 4. Target users

- **Platform/SRE teams** operating rsyslog, syslog-ng, Fluent Bit, Vector or
  OTel Collector fleets.
- **Security engineering** validating that untrusted application logs cannot
  forge records or terminal output.
- **Network/appliance vendors** proving their RFC 5424 encoder is portable.
- **Observability vendors** regression-testing ingestion adapters against a
  captured adversarial corpus.
- **CI owners** who need a deterministic, offline gate with SARIF annotations.

## 5. Value proposition

1. **Deterministic**: identical bytes and flags produce identical JSON and
   fingerprints; no clock, randomness or network.
2. **Offline**: zero runtime dependencies, no services, no local models.
3. **Provable**: every rule maps to an RFC clause or a public issue; evidence is
   bounded and escaped.
4. **Actionable**: text for humans, JSON for automation, SARIF 2.1.0 for code
   scanning and pull-request annotations.
5. **Honest about profiles**: compatibility profiles are documented policy
   bundles with cited upstream risks, never claims of byte-perfect emulation.

## 6. Adoption path

- Drop-in CI step: `syslogcanon scan captured.log --format sarif --output syslog.sarif`.
- Library use for ingestion adapters: `scan_bytes`, `parse_frame`, `split_frames`.
- Corpus reuse: the shipped adversarial corpus doubles as a regression suite.
- Natural expansion: RFC 5425 TLS framing, RFC 5426 UDP datagram boundaries,
  RFC 6012 DTLS, and vendor-specific structured-data dictionaries.

## 7. Success metrics

- Zero false positives on canonical RFC 5424/3164 examples.
- 100% pass rate of the built-in corpus in CI.
- Stable fingerprints across runs and machines.
- SARIF accepted by GitHub code scanning without schema warnings.
- Adoption in at least one ingestion adapter test suite within two quarters.
