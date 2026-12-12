"""Deterministic rule registry with citations.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

Every rule maps to a standards clause or a publicly reported ecosystem defect.
Rules are intentionally conservative: the oracle reports what is provable from
the bytes on the wire, never a guessed parser implementation.
"""

from __future__ import annotations

from .model import Rule, Severity

RFC5424 = "https://www.rfc-editor.org/rfc/rfc5424"
RFC3164 = "https://www.rfc-editor.org/rfc/rfc3164"
RFC6587 = "https://www.rfc-editor.org/rfc/rfc6587"
CWE117 = "https://cwe.mitre.org/data/definitions/117.html"
CWE150 = "https://cwe.mitre.org/data/definitions/150.html"
CWE93 = "https://cwe.mitre.org/data/definitions/93.html"
OWASP_LOG = "https://owasp.org/www-community/attacks/Log_Injection"

VECTOR_IPV6 = "https://github.com/vectordotdev/vector/issues/26103"
VECTOR_SD = "https://github.com/vectordotdev/vector/issues/13503"
FLUENTBIT_FRAMING = "https://github.com/fluent/fluent-bit/issues/12476"
FLUENTBIT_EMPTY = "https://github.com/fluent/fluent-bit/issues/12583"
FLUENTD_HEADER = "https://github.com/fluent/fluentd/issues/5630"
OTEL_PRI = "https://github.com/open-telemetry/opentelemetry-collector-contrib/issues/54140"
RSYSLOG_PRI = "https://github.com/rsyslog/rsyslog/issues/4960"

_RULES: tuple[Rule, ...] = (
    Rule(
        id="FRA001",
        title="Invalid octet-counted frame",
        severity=Severity.HIGH,
        description=(
            "The stream declares RFC 6587 octet-counted framing but the frame does not start "
            "with a positive decimal length followed by a single space, or the length is zero."
        ),
        remediation="Emit 'MSG-LEN SP MSG' with MSG-LEN in 1..n and MSG-LEN > 0.",
        tags=("framing", "rfc6587"),
        references=(RFC6587, FLUENTBIT_FRAMING),
    ),
    Rule(
        id="FRA002",
        title="Octet count exceeds available bytes",
        severity=Severity.HIGH,
        description=(
            "The declared octet count is larger than the remaining stream. Downstream parsers "
            "either truncate the record or consume bytes from the next record."
        ),
        remediation="Recompute MSG-LEN over the exact UTF-8 message octets and retry the write.",
        tags=("framing", "rfc6587", "truncation"),
        references=(RFC6587,),
    ),
    Rule(
        id="FRA003",
        title="Non-canonical octet count",
        severity=Severity.LOW,
        description=(
            "The octet count has leading zeroes. Some receivers accept this while others treat "
            "the frame as malformed, which breaks portability across collectors."
        ),
        remediation="Serialize the length as the minimal decimal representation.",
        tags=("framing", "rfc6587", "portability"),
        references=(RFC6587,),
    ),
    Rule(
        id="FRA004",
        title="Empty non-transparent frame",
        severity=Severity.MEDIUM,
        description=(
            "A non-transparent stream contains an empty line. At least one widely deployed "
            "collector has re-emitted stale records when an empty TCP line is received."
        ),
        remediation="Never emit bare LF delimiters; drop empty writes at the sender.",
        tags=("framing", "rfc6587", "availability"),
        references=(RFC6587, FLUENTBIT_FRAMING),
    ),
    Rule(
        id="FRA005",
        title="Frame exceeds configured size limit",
        severity=Severity.MEDIUM,
        description=(
            "The frame is larger than the configured maximum. Oversized records are commonly "
            "silently dropped, split, or used to exhaust collector memory."
        ),
        remediation="Reduce message size or raise the limit explicitly after a capacity review.",
        tags=("framing", "capacity", "availability"),
        references=(RFC5424,),
    ),
    Rule(
        id="FRA006",
        title="Carriage return inside non-transparent frame",
        severity=Severity.LOW,
        description=(
            "A CR precedes the LF delimiter. RFC 6587 treats LF as the delimiter; embedded CR "
            "is preserved by some parsers and stripped by others."
        ),
        remediation="Use LF-only delimiters or switch to octet-counted framing.",
        tags=("framing", "rfc6587", "portability"),
        references=(RFC6587,),
    ),
    Rule(
        id="SYS001",
        title="Missing or malformed PRI",
        severity=Severity.HIGH,
        description=(
            "A syslog record must begin with '<', a 1-3 digit PRIVAL and '>'. Missing PRI makes "
            "facility, severity, routing and rate-limiting non-deterministic."
        ),
        remediation="Prefix every record with a valid PRI between 0 and 191.",
        tags=("header", "rfc5424", "rfc3164"),
        references=(RFC5424, RFC3164, RSYSLOG_PRI),
    ),
    Rule(
        id="SYS002",
        title="PRI outside the RFC range",
        severity=Severity.HIGH,
        description=(
            "PRIVAL must be in 0..191 (facility 0..23, severity 0..7). Out-of-range values are "
            "wrapped, clamped or rejected depending on the receiver."
        ),
        remediation="Clamp facility and severity to their protocol ranges before encoding PRI.",
        tags=("header", "rfc5424", "rfc3164"),
        references=(RFC5424, RFC3164),
    ),
    Rule(
        id="SYS003",
        title="Nested syslog header or PRI feedback loop",
        severity=Severity.HIGH,
        description=(
            "The message body contains another '<PRI>' header or a full syslog record. Relaying "
            "such a record can create recursive prefixes, double-wrapped events, and parser "
            "confusion about which header is authoritative."
        ),
        remediation="Strip transport headers at the relay boundary and forward the original MSG.",
        tags=("injection", "header", "relay"),
        references=(CWE117, OWASP_LOG),
    ),
    Rule(
        id="SYS004",
        title="Unsupported syslog version",
        severity=Severity.HIGH,
        description=(
            "RFC 5424 defines VERSION '1'. A different version changes header semantics and is "
            "rejected by strict receivers such as RFC 5424-only pipelines."
        ),
        remediation="Encode VERSION as '1' or route legacy records through an explicit adapter.",
        tags=("header", "rfc5424"),
        references=(RFC5424,),
    ),
    Rule(
        id="SYS005",
        title="Invalid or ambiguous timestamp",
        severity=Severity.MEDIUM,
        description=(
            "RFC 5424 requires an RFC 3339 timestamp with an explicit offset. RFC 3164 carries "
            "no year and uses an abbreviated month. Invalid values break ordering and retention."
        ),
        remediation="Emit RFC 3339 with a numeric offset and validate calendar ranges.",
        tags=("header", "timestamp", "rfc5424", "rfc3164"),
        references=(RFC5424, RFC3164),
    ),
    Rule(
        id="SYS007",
        title="Invalid HOSTNAME field",
        severity=Severity.MEDIUM,
        description=(
            "HOSTNAME must be NILVALUE '-' or 1..255 printable US-ASCII characters without a "
            "space. IPv6 literals such as '2001:db8::' are valid and must not be rejected."
        ),
        remediation="Use the FQDN, a stable host identifier, an IPv4/IPv6 literal or NILVALUE.",
        tags=("header", "rfc5424", "identity"),
        references=(RFC5424, VECTOR_IPV6),
    ),
    Rule(
        id="SYS008",
        title="Invalid APP-NAME, PROCID or MSGID field",
        severity=Severity.MEDIUM,
        description=(
            "RFC 5424 identity fields are length-bounded printable US-ASCII without spaces. "
            "Violations destabilise indexing and routing keys."
        ),
        remediation="Normalize application, process and message identifiers before logging.",
        tags=("header", "rfc5424", "identity"),
        references=(RFC5424,),
    ),
    Rule(
        id="SYS009",
        title="Malformed STRUCTURED-DATA",
        severity=Severity.HIGH,
        description=(
            "STRUCTURED-DATA must be NILVALUE '-' or one or more '[SD-ID ...]' elements with "
            "well-formed PARAM-NAME=\"PARAM-VALUE\" pairs. Malformed data causes record loss or "
            "field corruption in receivers."
        ),
        remediation="Validate SD elements against the RFC 5424 ABNF before transmission.",
        tags=("structured-data", "rfc5424"),
        references=(RFC5424, VECTOR_SD),
    ),
    Rule(
        id="SYS010",
        title="STRUCTURED-DATA escaping violation",
        severity=Severity.HIGH,
        description=(
            "Inside PARAM-VALUE only '\\\"', '\\\\' and '\\]' are valid escapes. Unescaped ']' or "
            "'\\\"' terminates the element early and enables field smuggling."
        ),
        remediation="Escape quotation mark, backslash and closing bracket, and reject bare ']'.",
        tags=("structured-data", "injection", "rfc5424"),
        references=(RFC5424, CWE117, VECTOR_SD),
    ),
    Rule(
        id="SYS011",
        title="Structured-data smuggling in MSG",
        severity=Severity.MEDIUM,
        description=(
            "The free-form MSG contains text shaped like an SD element. A parser that searches "
            "for structured data after the header can promote attacker-controlled text into "
            "trusted fields."
        ),
        remediation="Keep structured data in the SD field and escape or prefix the MSG.",
        tags=("structured-data", "injection"),
        references=(CWE117, OWASP_LOG),
    ),
    Rule(
        id="SYS012",
        title="CR/LF log injection",
        severity=Severity.CRITICAL,
        description=(
            "A carriage return or line feed is embedded in a syslog record. This is the classic "
            "CWE-117 log-forging vector: an attacker can fabricate additional records or corrupt "
            "line-oriented pipelines."
        ),
        remediation="Escape CR and LF, or use octet-counted framing with escaped message text.",
        tags=("injection", "cwe-117", "log-forging"),
        references=(CWE117, CWE93, OWASP_LOG),
    ),
    Rule(
        id="SYS013",
        title="Control character in message",
        severity=Severity.HIGH,
        description=(
            "The message contains C0 or DEL control characters other than tab, CR/LF and ESC. "
            "Control bytes corrupt terminals, JSON encoders and log processors."
        ),
        remediation="Encode control characters with a reversible escape (for example JSON).",
        tags=("injection", "cwe-117"),
        references=(CWE117, OWASP_LOG),
    ),
    Rule(
        id="SYS014",
        title="NUL byte in message",
        severity=Severity.HIGH,
        description=(
            "A NUL byte truncates C-string based log handlers and can hide payload from one "
            "parser while another still consumes it."
        ),
        remediation="Strip or escape U+0000 before transmitting the record.",
        tags=("injection", "parser-differential"),
        references=(CWE117, OWASP_LOG),
    ),
    Rule(
        id="SYS015",
        title="ANSI or terminal escape sequence",
        severity=Severity.HIGH,
        description=(
            "ESC introduces ANSI control sequences that can rewrite terminal output, forge "
            "status lines, or manipulate log viewers (terminal escape injection)."
        ),
        remediation="Escape ESC as '\\u001b' or render logs through a safe viewer.",
        tags=("injection", "terminal", "cwe-150"),
        references=(CWE150, OWASP_LOG),
    ),
    Rule(
        id="SYS016",
        title="Legacy TAG or hostname injection",
        severity=Severity.HIGH,
        description=(
            "RFC 3164 fields are delimiter-driven. Extra colons, spaces or bracket fragments in "
            "TAG/HOSTNAME allow an attacker to forge the application identity or content prefix."
        ),
        remediation="Sanitize TAG and HOSTNAME to the RFC 3164 character set before sending.",
        tags=("header", "injection", "rfc3164"),
        references=(RFC3164, CWE117),
    ),
    Rule(
        id="SYS017",
        title="BOM-marked message is not valid UTF-8",
        severity=Severity.HIGH,
        description=(
            "A UTF-8 BOM declares the encoding of the MSG. If the declared body is invalid "
            "UTF-8, receivers disagree about replacement, truncation and re-encoding."
        ),
        remediation="Emit valid UTF-8 after the BOM, or omit the BOM and document the charset.",
        tags=("encoding", "rfc5424"),
        references=(RFC5424,),
    ),
    Rule(
        id="SYS018",
        title="Message is not valid UTF-8",
        severity=Severity.LOW,
        description=(
            "RFC 5424 permits arbitrary octets when no BOM is present but recommends UTF-8. "
            "Non-UTF-8 bytes reduce portability across JSON, Loki and OTLP exports."
        ),
        remediation="Encode MSG as UTF-8 for portable observability pipelines.",
        tags=("encoding", "portability"),
        references=(RFC5424,),
    ),
    Rule(
        id="SYS020",
        title="Empty header field",
        severity=Severity.MEDIUM,
        description=(
            "An RFC 5424 header field is zero-length. Each field must be NILVALUE '-' or a "
            "non-empty token; empty tokens cause column shifts in split-based parsers."
        ),
        remediation="Replace missing values with NILVALUE '-' and keep single-space delimiters.",
        tags=("header", "rfc5424"),
        references=(RFC5424,),
    ),
    Rule(
        id="SYS021",
        title="Unrecognized syslog header",
        severity=Severity.HIGH,
        description=(
            "After PRI the record is neither a recognizable RFC 5424 nor an RFC 3164 header. "
            "Receivers fall back to divergent best-effort parsers, so routing is not portable."
        ),
        remediation="Fix the header layout or send the record through an explicit parser adapter.",
        tags=("header", "portability"),
        references=(RFC5424, RFC3164),
    ),
    Rule(
        id="PORT001",
        title="Known parser-profile portability risk",
        severity=Severity.MEDIUM,
        description=(
            "The record is valid for the selected compatibility profile but matches a publicly "
            "reported divergence in that ecosystem. This is an annotation, not an emulation: "
            "the oracle never claims to reproduce a parser's private implementation."
        ),
        remediation="Review the cited upstream issue and test against the real receiver version.",
        tags=("portability", "differential", "upstream"),
        references=(
            VECTOR_IPV6,
            VECTOR_SD,
            FLUENTBIT_FRAMING,
            FLUENTBIT_EMPTY,
            FLUENTD_HEADER,
            OTEL_PRI,
            RSYSLOG_PRI,
        ),
    ),
)

RULES: dict[str, Rule] = {rule.id: rule for rule in _RULES}


def all_rules() -> tuple[Rule, ...]:
    """Return rules sorted by id for deterministic iteration."""

    return tuple(RULES[key] for key in sorted(RULES))


def get_rule(rule_id: str) -> Rule:
    """Return a rule or raise KeyError with a clear message."""

    try:
        return RULES[rule_id.upper()]
    except KeyError as exc:
        raise KeyError(f"unknown rule id: {rule_id!r}") from exc
