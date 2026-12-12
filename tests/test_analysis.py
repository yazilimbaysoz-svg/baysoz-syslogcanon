"""Security analysis tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from baysoz_syslogcanon.model import bounded_evidence
from baysoz_syslogcanon.scanner import scan_bytes

PREFIX = b"<13>1 2024-01-01T00:00:00Z host app - - - "


def rule_ids(payload: bytes, **kwargs) -> set[str]:
    return {finding.rule_id for finding in scan_bytes(payload, **kwargs).findings}


def test_clean_message_has_no_findings() -> None:
    assert rule_ids(PREFIX + b"all good") == set()


def test_crlf_injection() -> None:
    assert "SYS012" in rule_ids(PREFIX + b"a\r\nb", mode="single")


def test_control_character() -> None:
    assert "SYS013" in rule_ids(PREFIX + b"bell\x07", mode="single")


def test_nul_byte_does_not_double_report_control() -> None:
    ids = rule_ids(PREFIX + b"a\x00b", mode="single")
    assert "SYS014" in ids
    assert "SYS013" not in ids


def test_ansi_escape() -> None:
    assert "SYS015" in rule_ids(PREFIX + b"\x1b[31mred", mode="single")


def test_invalid_utf8_without_bom_is_low_portability() -> None:
    payload = PREFIX + b"\xff"
    result = scan_bytes(payload, mode="single")
    ids = {finding.rule_id for finding in result.findings}
    assert ids == {"SYS018"}
    assert result.findings[0].severity.label == "low"


def test_invalid_utf8_with_bom_is_high() -> None:
    payload = PREFIX + b"\xef\xbb\xbf\xff"
    result = scan_bytes(payload, mode="single")
    ids = {finding.rule_id for finding in result.findings}
    assert ids == {"SYS017"}
    assert result.findings[0].severity.label == "high"


def test_structured_data_smuggling() -> None:
    assert "SYS011" in rule_ids(PREFIX + b'[fake k="v"]', mode="single")


def test_nested_header_feedback() -> None:
    assert "SYS003" in rule_ids(PREFIX + b"<13>1 2024-01-01T00:00:00Z x - - - y")


def test_evidence_is_escaped_and_bounded() -> None:
    evidence = bounded_evidence("a\r\nb\x00c" + "x" * 500)
    assert "\\r" in evidence
    assert "\\n" in evidence
    assert "\\x00" in evidence
    assert len(evidence) <= 161
