"""Framing tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import pytest

from baysoz_syslogcanon.framing import split_frames


def rule_ids(split) -> set[str]:
    return {issue.rule_id for issue in split.issues}


def test_auto_selects_octet_only_when_pri_follows_count() -> None:
    split = split_frames(b"5 <13>a")
    assert split.mode == "octet"
    assert len(split.frames) == 1
    assert split.frames[0].data == b"<13>a"


def test_auto_keeps_digit_prefix_as_line_when_no_pri() -> None:
    payload = b"1 2024-01-01T00:00:00Z host app - - - ok"
    split = split_frames(payload)
    assert split.mode == "nontransparent"
    assert split.frames[0].data == payload


def test_octet_two_frames_offsets() -> None:
    split = split_frames(b"3 abc3 def", mode="octet")
    assert [frame.data for frame in split.frames] == [b"abc", b"def"]
    assert [frame.offset for frame in split.frames] == [2, 7]


def test_octet_zero_reports_fra001() -> None:
    split = split_frames(b"0 <13>hi", mode="octet")
    assert "FRA001" in rule_ids(split)


def test_octet_truncated_reports_fra002() -> None:
    split = split_frames(b"99 <13>hi", mode="octet")
    assert "FRA002" in rule_ids(split)
    assert split.frames[0].data == b"<13>hi"


def test_octet_leading_zero_reports_fra003() -> None:
    split = split_frames(b"003 abc", mode="octet")
    assert "FRA003" in rule_ids(split)


def test_octet_bad_header_reports_fra001() -> None:
    split = split_frames(b"abc", mode="octet")
    assert "FRA001" in rule_ids(split)
    assert split.frames[0].data == b"abc"


def test_nontransparent_empty_line_reports_fra004() -> None:
    split = split_frames(b"one\n\ntwo\n", mode="nontransparent")
    assert "FRA004" in rule_ids(split)
    assert [frame.data for frame in split.frames] == [b"one", b"two"]


def test_nontransparent_cr_reports_fra006_and_strips_cr() -> None:
    split = split_frames(b"one\r\ntwo\n", mode="nontransparent")
    assert "FRA006" in rule_ids(split)
    assert split.frames[0].data == b"one"


def test_oversized_frame_reports_fra005() -> None:
    split = split_frames(b"0123456789\n", mode="nontransparent", max_message_bytes=4)
    assert "FRA005" in rule_ids(split)


def test_single_mode_keeps_embedded_newlines() -> None:
    split = split_frames(b"a\nb", mode="single")
    assert len(split.frames) == 1
    assert split.frames[0].data == b"a\nb"


def test_empty_stream_has_no_frames() -> None:
    split = split_frames(b"")
    assert split.frames == ()
    assert split.issues == ()


def test_invalid_mode_and_limit_raise() -> None:
    with pytest.raises(ValueError):
        split_frames(b"x", mode="bogus")
    with pytest.raises(ValueError):
        split_frames(b"x", max_message_bytes=0)
