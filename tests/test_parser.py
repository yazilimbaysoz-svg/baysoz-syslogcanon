"""Parser tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from baysoz_syslogcanon.framing import split_frames
from baysoz_syslogcanon.parser import parse_frame


def parse(payload: bytes):
    frame = split_frames(payload, mode="single").frames[0]
    return parse_frame(frame.data, frame)


def ids(issues) -> set[str]:
    return {issue.rule_id for issue in issues}


def test_rfc5424_fields() -> None:
    payload = b"<34>1 2003-10-11T22:14:15.003Z host.example.com su 123 ID47 - hello"
    parsed, issues = parse(payload)
    assert ids(issues) == set()
    assert parsed.rfc == "5424"
    assert parsed.pri == 34
    assert parsed.version == "1"
    assert parsed.timestamp == "2003-10-11T22:14:15.003Z"
    assert parsed.hostname == "host.example.com"
    assert parsed.app_name == "su"
    assert parsed.procid == "123"
    assert parsed.msgid == "ID47"
    assert parsed.msg == b"hello"


def test_rfc5424_structured_data_and_escapes() -> None:
    payload = (
        b'<165>1 2003-10-11T22:14:15.003Z host app - ID47 '
        b'[exampleSDID@32473 iut="3" esc="a\\"b\\\\c\\]d"] body'
    )
    parsed, issues = parse(payload)
    assert ids(issues) == set()
    assert parsed.structured_data[0].sd_id == "exampleSDID@32473"
    params = dict(parsed.structured_data[0].params)
    assert params["iut"] == "3"
    assert params["esc"] == 'a"b\\c]d'
    assert parsed.msg == b"body"


def test_rfc5424_nil_values() -> None:
    payload = b"<0>1 - - - - - -"
    parsed, issues = parse(payload)
    assert ids(issues) == set()
    assert parsed.timestamp == "-"
    assert parsed.hostname == "-"
    assert parsed.msg == b""


def test_rfc3164_fields() -> None:
    payload = b"<34>Oct 11 22:14:15 mymachine su[42]: 'su root' failed"
    parsed, issues = parse(payload)
    assert ids(issues) == set()
    assert parsed.rfc == "3164"
    assert parsed.hostname == "mymachine"
    assert parsed.app_name == "su"
    assert parsed.procid == "42"
    assert parsed.msg == b"'su root' failed"


def test_rfc3164_without_space_after_colon() -> None:
    payload = b"<13>Oct 11 22:14:15 host app:hello"
    parsed, issues = parse(payload)
    assert ids(issues) == set()
    assert parsed.msg == b"hello"


def test_rfc3164_out_of_range_timestamp_flags_sys005() -> None:
    payload = b"<13>Oct 99 99:99:99 host app: hi"
    parsed, issues = parse(payload)
    assert "SYS005" in ids(issues)
    assert parsed.rfc == "3164"


def test_rfc3164_unrecognized_timestamp_flags_sys021() -> None:
    payload = b"<13>not-a-timestamp host app: hi"
    parsed, issues = parse(payload)
    assert "SYS021" in ids(issues)
    assert parsed.rfc == "unknown"


def test_bad_version_flags_sys004() -> None:
    payload = b"<13>2 2024-01-01T00:00:00Z host app - - - ok"
    parsed, issues = parse(payload)
    assert parsed.version == "2"
    assert "SYS004" in ids(issues)


def test_bad_timestamp_flags_sys005() -> None:
    payload = b"<13>1 2024-13-40T99:99:99Z host app - - - ok"
    parsed, issues = parse(payload)
    assert "SYS005" in ids(issues)


def test_missing_pri_flags_sys001() -> None:
    payload = b"1 2024-01-01T00:00:00Z host app - - - ok"
    parsed, issues = parse(payload)
    assert parsed.pri is None
    assert "SYS001" in ids(issues)


def test_out_of_range_pri_flags_sys002() -> None:
    payload = b"<999>1 2024-01-01T00:00:00Z host app - - - ok"
    parsed, issues = parse(payload)
    assert parsed.pri == 999
    assert "SYS002" in ids(issues)


def test_empty_header_field_flags_sys020() -> None:
    payload = b"<13>1 2024-01-01T00:00:00Z  app - - - ok"
    parsed, issues = parse(payload)
    assert parsed.hostname == ""
    assert "SYS020" in ids(issues)


def test_ipv6_hostname_is_accepted() -> None:
    payload = b"<13>1 2024-01-01T00:00:00Z 2001:db8:: app - - - ok"
    parsed, issues = parse(payload)
    assert parsed.hostname == "2001:db8::"
    assert "SYS007" not in ids(issues)


def test_unknown_header_flags_sys021() -> None:
    payload = b"<13>garbage"
    parsed, issues = parse(payload)
    assert parsed.rfc == "unknown"
    assert "SYS021" in ids(issues)


def test_malformed_sd_flags_sys009() -> None:
    payload = b'<13>1 2024-01-01T00:00:00Z host app - - [broken'
    parsed, issues = parse(payload)
    assert "SYS009" in ids(issues)
