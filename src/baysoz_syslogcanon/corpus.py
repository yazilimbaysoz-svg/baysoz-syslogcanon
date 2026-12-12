"""Built-in adversarial corpus and self-test runner.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

The corpus is part of the shipped product: ``syslogcanon selftest`` executes it
live and fails closed. Expected rule sets are exact, which makes stubs and
hallucinated detections visible in CI.
"""

from __future__ import annotations

from dataclasses import dataclass

from .scanner import scan_bytes

BOM = b"\xef\xbb\xbf"
VALID_5424 = b"<34>1 2003-10-11T22:14:15.003Z mymachine.example.com su - ID47 - "
VALID_3164 = b"<34>Oct 11 22:14:15 mymachine su: 'su root' failed"
PREFIX = b"<13>1 2024-01-01T00:00:00Z host app - - - "


@dataclass(frozen=True, slots=True)
class CorpusCase:
    name: str
    description: str
    payload: bytes
    expected: frozenset[str]
    framing: str = "auto"
    profile: str = "auto"
    max_message_bytes: int = 65536


CASES: tuple[CorpusCase, ...] = (
    CorpusCase(
        name="valid-rfc5424-bom",
        description="Canonical RFC 5424 record with BOM-marked UTF-8 message",
        payload=VALID_5424 + BOM + b"'su root' failed",
        expected=frozenset(),
    ),
    CorpusCase(
        name="valid-rfc5424-structured-data",
        description="Canonical RFC 5424 structured data with three parameters",
        payload=(
            b'<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 '
            b'[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] '
            b"An application event log entry"
        ),
        expected=frozenset(),
    ),
    CorpusCase(
        name="valid-rfc3164",
        description="Canonical BSD syslog record with legacy tag",
        payload=VALID_3164,
        expected=frozenset(),
    ),
    CorpusCase(
        name="valid-ipv6-hostname",
        description="RFC 5424 HOSTNAME as an IPv6 literal ending in '::'",
        payload=b"<13>1 2024-01-01T00:00:00Z 2001:db8:: app - - - ok",
        expected=frozenset(),
    ),
    CorpusCase(
        name="crlf-log-injection",
        description="CR/LF in MSG forges a second line",
        payload=PREFIX + b"hello\r\nforged record",
        framing="single",
        expected=frozenset({"SYS012"}),
    ),
    CorpusCase(
        name="ansi-terminal-injection",
        description="ESC sequence rewrites terminal output",
        payload=PREFIX + b"\x1b[2Jpwn",
        framing="single",
        expected=frozenset({"SYS015"}),
    ),
    CorpusCase(
        name="nul-byte",
        description="NUL byte creates a parser differential",
        payload=PREFIX + b"visible\x00hidden",
        framing="single",
        expected=frozenset({"SYS014"}),
    ),
    CorpusCase(
        name="pri-feedback-loop",
        description="MSG embeds a second full syslog header",
        payload=PREFIX + b"<13>1 2024-01-01T00:00:00Z origin app - - - inner",
        framing="single",
        expected=frozenset({"SYS003"}),
    ),
    CorpusCase(
        name="pri-out-of-range",
        description="PRI 999 exceeds the RFC 191 ceiling",
        payload=b"<999>1 2024-01-01T00:00:00Z host app - - - ok",
        expected=frozenset({"SYS002"}),
    ),
    CorpusCase(
        name="missing-pri",
        description="RFC 5424 header without a PRI prefix",
        payload=b"1 2024-01-01T00:00:00Z host app - - - ok",
        expected=frozenset({"SYS001"}),
    ),
    CorpusCase(
        name="bad-version",
        description="RFC 5424-shaped record with VERSION 2",
        payload=b"<13>2 2024-01-01T00:00:00Z host app - - - ok",
        expected=frozenset({"SYS004"}),
    ),
    CorpusCase(
        name="bad-timestamp",
        description="Impossible calendar date and clock values",
        payload=b"<13>1 2024-13-40T99:99:99Z host app - - - ok",
        expected=frozenset({"SYS005"}),
    ),
    CorpusCase(
        name="sd-invalid-escape",
        description="Backslash escape that RFC 5424 does not define",
        payload=b'<13>1 2024-01-01T00:00:00Z host app - - [meta k="a\\qb"] msg',
        expected=frozenset({"SYS010"}),
    ),
    CorpusCase(
        name="sd-unescaped-bracket",
        description="Unescaped ']' terminates a PARAM-VALUE early",
        payload=b'<13>1 2024-01-01T00:00:00Z host app - - [meta k="a]b"] msg',
        expected=frozenset({"SYS009", "SYS010"}),
    ),
    CorpusCase(
        name="sd-smuggling",
        description="MSG text shaped like a structured-data element",
        payload=PREFIX + b'[fake k="v"]',
        expected=frozenset({"SYS011"}),
    ),
    CorpusCase(
        name="octet-zero",
        description="Zero RFC 6587 octet count discards stream position",
        payload=b"0 " + PREFIX + b"ok",
        framing="octet",
        expected=frozenset({"FRA001"}),
    ),
    CorpusCase(
        name="octet-truncated",
        description="Declared octet count exceeds the remaining stream",
        payload=b"200 " + PREFIX + b"ok",
        framing="octet",
        expected=frozenset({"FRA002"}),
    ),
    CorpusCase(
        name="empty-nontransparent-line",
        description="Empty LF line triggers a known collector re-emit class",
        payload=PREFIX + b"ok\n\n" + PREFIX + b"ok\n",
        framing="nontransparent",
        expected=frozenset({"FRA004"}),
    ),
    CorpusCase(
        name="invalid-utf8-bom",
        description="BOM declares UTF-8 but the body is invalid",
        payload=PREFIX + BOM + b"\xff",
        framing="single",
        expected=frozenset({"SYS017"}),
    ),
    CorpusCase(
        name="legacy-tag-injection",
        description="Extra colon in legacy TAG forges application identity",
        payload=b"<13>Oct 11 22:14:15 host app:admin: x",
        expected=frozenset({"SYS016"}),
    ),
    CorpusCase(
        name="malformed-header",
        description="Record is neither RFC 5424 nor RFC 3164 after PRI",
        payload=b"<13>garbage-in-the-header",
        expected=frozenset({"SYS021"}),
    ),
    CorpusCase(
        name="oversized-frame",
        description="Frame exceeds the configured byte limit",
        payload=PREFIX + b"ok",
        max_message_bytes=16,
        expected=frozenset({"FRA005"}),
    ),
    CorpusCase(
        name="vector-ipv6-annotation",
        description="Valid IPv6 HOSTNAME annotated with public Vector issue #26103",
        payload=b"<13>1 2024-01-01T00:00:00Z 2001:db8:: app - - - ok",
        profile="vector",
        expected=frozenset({"PORT001"}),
    ),
    CorpusCase(
        name="fluent-bit-empty-message",
        description="Empty MSG annotated with public Fluent Bit issue #12583",
        payload=PREFIX,
        profile="fluent-bit",
        expected=frozenset({"PORT001"}),
    ),
    CorpusCase(
        name="otel-stanza-later-pri",
        description="Missing PRI plus later '<N>' annotated with OTel issue #54140",
        payload=b"1 2024-01-01T00:00:00Z host app - - - <13>hello",
        profile="otel-stanza",
        expected=frozenset({"SYS001", "PORT001"}),
    ),
    CorpusCase(
        name="strict-profile-rejects-legacy",
        description="Valid RFC 3164 record under the RFC 5424-only policy",
        payload=VALID_3164,
        profile="rfc5424-strict",
        expected=frozenset({"SYS004"}),
    ),
)


@dataclass(frozen=True, slots=True)
class CaseOutcome:
    case: CorpusCase
    actual: frozenset[str]

    @property
    def passed(self) -> bool:
        return self.actual == self.case.expected


def run_selftest() -> tuple[CaseOutcome, ...]:
    outcomes: list[CaseOutcome] = []
    for case in CASES:
        result = scan_bytes(
            case.payload,
            path=f"corpus/{case.name}",
            mode=case.framing,
            profile=case.profile,
            max_message_bytes=case.max_message_bytes,
        )
        outcomes.append(
            CaseOutcome(case=case, actual=frozenset(finding.rule_id for finding in result.findings))
        )
    return tuple(outcomes)
