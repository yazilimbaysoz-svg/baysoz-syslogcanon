"""Deterministic security analysis over a parsed syslog message.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

Only byte-provable facts are reported: control bytes, encoding validity,
nested headers and SD-shaped text in the free-form MSG.
"""

from __future__ import annotations

import re

from .framing import Frame
from .model import Issue, ParsedMessage

BOM = b"\xef\xbb\xbf"
_CRLF = frozenset((10, 13))
_NESTED_RE = re.compile(
    rb"<[0-9]{1,3}>(?:1 |Jan |Feb |Mar |Apr |May |Jun |Jul |Aug |Sep |Oct |Nov |Dec )"
)
_SD_SMUGGLE_RE = re.compile(
    r"\[[A-Za-z][A-Za-z0-9_.@-]*(?:[ \t][A-Za-z0-9_.@-]+=\")",
    re.ASCII,
)
_PRI_RE = re.compile(rb"<[0-9]{1,3}>")


def has_nested_header(payload: bytes) -> bool:
    """Return True when the body contains a header-shaped syslog prefix."""

    return _NESTED_RE.search(payload) is not None


def contains_pri(payload: bytes) -> bool:
    """Return True when the body contains any ``<N>`` priority token."""

    return _PRI_RE.search(payload) is not None


def _snippet(data: bytes, index: int, radius: int = 16) -> str:
    start = max(0, index - radius)
    end = min(len(data), index + radius + 1)
    return data[start:end].decode("latin-1")


def _add(
    issues: list[Issue],
    rule_id: str,
    message: str,
    absolute_offset: int,
    frame: Frame,
    evidence: str,
) -> None:
    issues.append(
        Issue(
            rule_id=rule_id,
            message=message,
            offset=absolute_offset,
            evidence=evidence,
            frame_index=frame.index,
            framing=frame.framing,
        )
    )


def _first(payload: bytes, targets: frozenset[int]) -> int | None:
    for index, byte in enumerate(payload):
        if byte in targets:
            return index
    return None


def _first_other_control(payload: bytes) -> int | None:
    allowed = {0, 9, 10, 13, 27}
    for index, byte in enumerate(payload):
        if byte == 127 or (byte < 32 and byte not in allowed):
            return index
    return None


def analyze_frame(parsed: ParsedMessage, frame: Frame) -> list[Issue]:
    """Run content-level security rules over the parsed message body."""

    issues: list[Issue] = []
    message = parsed.msg
    message_base = parsed.msg_offset

    crlf = _first(message, _CRLF)
    if crlf is not None:
        _add(
            issues,
            "SYS012",
            "CR or LF inside a syslog record enables log forging",
            message_base + crlf,
            frame,
            _snippet(message, crlf),
        )

    nul = message.find(b"\x00")
    if nul != -1:
        _add(
            issues,
            "SYS014",
            "NUL byte can truncate one parser while remaining visible to another",
            message_base + nul,
            frame,
            _snippet(message, nul),
        )

    escape = message.find(b"\x1b")
    if escape != -1:
        _add(
            issues,
            "SYS015",
            "ANSI escape sequence can manipulate terminals and log viewers",
            message_base + escape,
            frame,
            _snippet(message, escape),
        )

    control = _first_other_control(message)
    if control is not None:
        _add(
            issues,
            "SYS013",
            f"control byte 0x{message[control]:02x} in message body",
            message_base + control,
            frame,
            _snippet(message, control),
        )

    body = message
    has_bom = message.startswith(BOM)
    parsed.has_bom = has_bom
    if has_bom:
        body = message[len(BOM) :]

    try:
        body.decode("utf-8")
    except UnicodeDecodeError as exc:
        parsed.utf8_valid = False
        rule = "SYS017" if has_bom else "SYS018"
        relative = (len(BOM) if has_bom else 0) + exc.start
        if has_bom:
            text = "BOM declares UTF-8 but the body is not valid UTF-8"
        else:
            text = "message bytes are not valid UTF-8"
        _add(issues, rule, text, message_base + relative, frame, _snippet(message, relative))
    else:
        parsed.utf8_valid = True

    if message and parsed.rfc in {"5424", "3164"}:
        text = message.decode("latin-1")
        match = _SD_SMUGGLE_RE.search(text)
        if match is not None:
            _add(
                issues,
                "SYS011",
                "MSG contains SD-shaped text that a lenient parser could promote",
                message_base + match.start(),
                frame,
                text[match.start() : match.start() + 48],
            )

    if message:
        nested = _NESTED_RE.search(message)
        if nested is not None:
            _add(
                issues,
                "SYS003",
                "message body embeds another syslog header (feedback loop)",
                message_base + nested.start(),
                frame,
                _snippet(message, nested.start()),
            )

    return issues
