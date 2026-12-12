"""Scanner integration tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from baysoz_syslogcanon.model import Severity
from baysoz_syslogcanon.report import render_json
from baysoz_syslogcanon.scanner import scan_bytes

VALID_5424 = b"<34>1 2003-10-11T22:14:15.003Z host.example.com su - ID47 - ok"


def test_clean_scan() -> None:
    result = scan_bytes(VALID_5424)
    assert result.findings == ()
    assert result.frame_count == 1
    assert result.severity_counts()["total"] == 0
    assert result.max_severity() is None


def test_second_line_location() -> None:
    payload = VALID_5424 + b"\n" + b"<999>1 2024-01-01T00:00:00Z host app - - - ok"
    result = scan_bytes(payload, mode="nontransparent")
    finding = next(item for item in result.findings if item.rule_id == "SYS002")
    assert finding.location.line == 2
    assert finding.location.column == 1
    assert finding.location.byte_offset == len(VALID_5424) + 1


def test_deterministic_output_and_fingerprints() -> None:
    payload = b"<13>1 2024-01-01T00:00:00Z host app - - - a\r\nb"
    first = scan_bytes(payload, mode="single")
    second = scan_bytes(payload, mode="single")
    assert render_json([first]) == render_json([second])
    assert [f.fingerprint for f in first.findings] == [f.fingerprint for f in second.findings]


def test_fingerprint_changes_with_offset() -> None:
    first = scan_bytes(b"<999>1 2024-01-01T00:00:00Z h a - - - x", mode="nontransparent")
    payload = VALID_5424 + b"\n" + b"<999>1 2024-01-01T00:00:00Z h a - - - x"
    second = scan_bytes(payload, mode="nontransparent")
    first_finding = next(item for item in first.findings if item.rule_id == "SYS002")
    second_finding = next(item for item in second.findings if item.rule_id == "SYS002")
    assert first_finding.fingerprint != second_finding.fingerprint


def test_profile_annotation_vector_ipv6() -> None:
    payload = b"<13>1 2024-01-01T00:00:00Z 2001:db8:: app - - - ok"
    assert scan_bytes(payload).findings == ()
    annotated = scan_bytes(payload, profile="vector")
    assert {finding.rule_id for finding in annotated.findings} == {"PORT001"}


def test_strict_profile_rejects_rfc3164() -> None:
    payload = b"<34>Oct 11 22:14:15 mymachine su: hello"
    assert scan_bytes(payload).findings == ()
    strict = scan_bytes(payload, profile="rfc5424-strict")
    assert {finding.rule_id for finding in strict.findings} == {"SYS004"}


def test_legacy_profile_mutes_low_utf8_note() -> None:
    payload = b"<13>1 2024-01-01T00:00:00Z host app - - - \xff"
    assert scan_bytes(payload).findings[0].rule_id == "SYS018"
    assert scan_bytes(payload, profile="rfc3164-legacy").findings == ()


def test_max_message_bytes_override() -> None:
    result = scan_bytes(VALID_5424, max_message_bytes=8)
    assert {finding.rule_id for finding in result.findings} == {"FRA005"}


def test_gate_thresholds() -> None:
    payload = b"<999>1 2024-01-01T00:00:00Z host app - - - ok"
    result = scan_bytes(payload)
    assert result.exceeds(Severity.HIGH) is True
    assert result.exceeds(Severity.CRITICAL) is False
    assert result.exceeds(None) is False


def test_empty_input_is_clean() -> None:
    result = scan_bytes(b"")
    assert result.findings == ()
    assert result.frame_count == 0
