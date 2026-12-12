"""Best-effort RFC 5424 / RFC 3164 message parser.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

The parser never raises on hostile input. It returns a ``ParsedMessage`` with
whatever structure could be established plus a list of deterministic
``Issue`` objects. Security analysis runs separately over the parsed message.
"""

from __future__ import annotations

import re
from datetime import date

from .framing import Frame
from .model import Issue, ParsedMessage, StructuredData

_PRINTABLE = frozenset(range(33, 127))
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,6}))?(Z|[+-]\d{2}:\d{2})$",
    re.ASCII,
)
_C3164_RE = re.compile(r"^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ 0-9][0-9]) ")
_C3164_TIME_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})$", re.ASCII)
_5424_SHAPE_RE = re.compile(r"^\d{1,3} (?:-|\d{4}-\d{2}-\d{2}T)", re.ASCII)
_PID_RE = re.compile(r"^([^\[\]]+)\[(\d{1,10})\]$", re.ASCII)


def _is_printable(value: str) -> bool:
    return bool(value) and all(ord(char) in _PRINTABLE for char in value)


def _add(
    issues: list[Issue],
    rule_id: str,
    message: str,
    offset: int,
    frame: Frame,
    evidence: str = "",
) -> None:
    issues.append(
        Issue(
            rule_id=rule_id,
            message=message,
            offset=offset,
            evidence=evidence,
            frame_index=frame.index,
            framing=frame.framing,
        )
    )


def _parse_pri(
    data: bytes, base: int, frame: Frame, issues: list[Issue]
) -> tuple[int, int | None, str]:
    if not data.startswith(b"<"):
        _add(
            issues,
            "SYS001",
            "record does not begin with '<'",
            base,
            frame,
            data[:8].decode("latin-1"),
        )
        return 0, None, ""

    closing = data.find(b">", 1, 6)
    if closing == -1:
        _add(
            issues,
            "SYS001",
            "PRI is missing its closing '>' within the first five octets",
            base,
            frame,
            data[:8].decode("latin-1"),
        )
        return 0, None, ""

    digits = data[1:closing]
    token = digits.decode("latin-1")
    if not digits or len(digits) > 3 or not digits.isdigit():
        _add(issues, "SYS001", "PRI is not a 1-3 digit decimal value", base, frame, f"<{token}>")
        return closing + 1, None, token

    value = int(digits)
    if value > 191:
        _add(
            issues,
            "SYS002",
            f"PRI {value} exceeds the RFC maximum of 191",
            base,
            frame,
            f"<{token}>",
        )
    return closing + 1, value, token


def _take_token(text: str, index: int) -> tuple[str | None, int, int]:
    """Return (token, token_offset, next_index). ``None`` means exhausted."""

    if index >= len(text):
        return None, -1, len(text)
    space = text.find(" ", index)
    if space == -1:
        return text[index:], index, len(text)
    return text[index:space], index, space + 1


def _validate_identity(
    field_value: str,
    name: str,
    max_length: int,
    rule_id: str,
    offset: int,
    frame: Frame,
    issues: list[Issue],
) -> None:
    if field_value == "":
        _add(issues, "SYS020", f"{name} is empty", offset, frame, field_value)
        return
    if field_value == "-":
        return
    if len(field_value) > max_length:
        _add(
            issues,
            rule_id,
            f"{name} is {len(field_value)} characters, above the {max_length} limit",
            offset,
            frame,
            field_value[:48],
        )
    if not _is_printable(field_value):
        _add(
            issues,
            rule_id,
            f"{name} contains a space or non-printable character",
            offset,
            frame,
            field_value[:48],
        )


def _valid_timestamp_5424(value: str) -> bool:
    match = _TS_RE.match(value)
    if match is None:
        return False
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    try:
        date(year, month, day)
    except ValueError:
        return False
    if hour > 23 or minute > 59 or second > 60:
        return False
    zone = match.group(8)
    if zone != "Z":
        zone_hour = int(zone[1:3])
        zone_minute = int(zone[4:6])
        if zone_hour > 23 or zone_minute > 59:
            return False
    return True


def _valid_timestamp_3164(day_text: str, time_text: str) -> bool:
    day = int(day_text.strip())
    time_match = _C3164_TIME_RE.match(time_text)
    if time_match is None:
        return False
    hour, minute, second = (int(time_match.group(i)) for i in range(1, 4))
    return 1 <= day <= 31 and hour <= 23 and minute <= 59 and second <= 59


def _parse_sd(
    text: str,
    absolute_base: int,
    frame: Frame,
    issues: list[Issue],
) -> tuple[list[StructuredData], int]:
    """Parse RFC 5424 STRUCTURED-DATA, returning elements and end index."""

    length = len(text)
    if length == 0:
        _add(issues, "SYS009", "STRUCTURED-DATA field is missing", absolute_base, frame, "")
        return [], 0

    if text[0] == "-":
        if length > 1 and text[1] != " ":
            _add(
                issues,
                "SYS009",
                "NILVALUE '-' must be followed by a space or end of message",
                absolute_base + 1,
                frame,
                text[:16],
            )
        return [], 1

    if text[0] != "[":
        _add(
            issues,
            "SYS009",
            "STRUCTURED-DATA must be NILVALUE '-' or start with '['",
            absolute_base,
            frame,
            text[:16],
        )
        return [], 0

    elements: list[StructuredData] = []
    index = 0

    while index < length and text[index] == "[":
        element_start = index
        index += 1
        id_start = index
        while index < length and text[index] not in " ]":
            if text[index] in '="':
                _add(
                    issues,
                    "SYS009",
                    f"invalid character {text[index]!r} in SD-ID",
                    absolute_base + index,
                    frame,
                    text[element_start : index + 8],
                )
            index += 1
        sd_id = text[id_start:index]
        if not sd_id:
            _add(
                issues,
                "SYS009",
                "empty SD-ID",
                absolute_base + id_start,
                frame,
                text[element_start : element_start + 8],
            )
        elif len(sd_id) > 32:
            _add(
                issues,
                "SYS009",
                "SD-ID exceeds 32 characters",
                absolute_base + id_start,
                frame,
                sd_id[:48],
            )

        params: list[tuple[str, str]] = []
        closed = False
        while index < length:
            char = text[index]
            if char == "]":
                index += 1
                closed = True
                break
            if char != " ":
                _add(
                    issues,
                    "SYS009",
                    f"unexpected character {char!r} in STRUCTURED-DATA",
                    absolute_base + index,
                    frame,
                    text[element_start : index + 8],
                )
                index += 1
                continue

            index += 1
            name_start = index
            while index < length and text[index] not in '= ]"':
                index += 1
            name = text[name_start:index]
            if not name:
                _add(
                    issues,
                    "SYS009",
                    "empty SD-PARAM name",
                    absolute_base + name_start,
                    frame,
                    text[element_start : index + 8],
                )
            if index >= length or text[index] != "=":
                _add(
                    issues,
                    "SYS009",
                    "SD-PARAM is missing '='",
                    absolute_base + (index if index < length else name_start),
                    frame,
                    text[element_start : index + 8],
                )
                break
            index += 1
            if index >= length or text[index] != '"':
                _add(
                    issues,
                    "SYS009",
                    "SD-PARAM value must start with a double quote",
                    absolute_base + (index if index < length else name_start),
                    frame,
                    text[element_start : index + 8],
                )
                break
            index += 1

            value_start = index
            value_chars: list[str] = []
            value_closed = False
            while index < length:
                char = text[index]
                if char == "\\":
                    if index + 1 < length and text[index + 1] in '"\\]':
                        value_chars.append(text[index + 1])
                        index += 2
                        continue
                    _add(
                        issues,
                        "SYS010",
                        "invalid backslash escape in SD-PARAM value",
                        absolute_base + index,
                        frame,
                        text[max(0, index - 8) : index + 8],
                    )
                    value_chars.append(char)
                    index += 1
                    continue
                if char == '"':
                    index += 1
                    value_closed = True
                    break
                if char == "]":
                    _add(
                        issues,
                        "SYS010",
                        "unescaped ']' inside SD-PARAM value",
                        absolute_base + index,
                        frame,
                        text[max(0, index - 8) : index + 8],
                    )
                    value_closed = True
                    break
                value_chars.append(char)
                index += 1

            if not value_closed:
                _add(
                    issues,
                    "SYS009",
                    "unterminated SD-PARAM value",
                    absolute_base + value_start,
                    frame,
                    text[element_start : min(length, index + 8)],
                )
                while index < length and text[index] != "]":
                    index += 1
                if index < length:
                    index += 1
                    closed = True
                break

            params.append((name, "".join(value_chars)))

        if not closed:
            _add(
                issues,
                "SYS009",
                "unterminated SD-ELEMENT (missing ']')",
                absolute_base + element_start,
                frame,
                text[element_start : min(length, index + 8)],
            )
            break

        elements.append(StructuredData(sd_id=sd_id, params=tuple(params)))

    if index < length and text[index] not in " [":
        _add(
            issues,
            "SYS009",
            "unexpected character after STRUCTURED-DATA",
            absolute_base + index,
            frame,
            text[max(0, index - 8) : index + 8],
        )

    return elements, index


def _parse_5424(
    parsed: ParsedMessage, rest: bytes, base: int, frame: Frame, issues: list[Issue]
) -> None:
    parsed.rfc = "5424"
    text = rest.decode("latin-1")

    version, version_offset, index = _take_token(text, 0)
    parsed.version = version
    if version is None:
        _add(issues, "SYS008", "RFC 5424 header is empty", base, frame, "")
        parsed.msg = b""
        parsed.msg_offset = len(rest) + base
        return
    if version != "1":
        _add(
            issues,
            "SYS004",
            f"unsupported VERSION {version!r}; RFC 5424 defines '1'",
            base + version_offset,
            frame,
            version,
        )

    field_specs = (
        ("timestamp", "TIMESTAMP", 0),
        ("hostname", "HOSTNAME", 255),
        ("app_name", "APP-NAME", 48),
        ("procid", "PROCID", 128),
        ("msgid", "MSGID", 32),
    )
    values: dict[str, tuple[str, int]] = {}
    for attribute, label, _limit in field_specs:
        token, token_offset, index = _take_token(text, index)
        if token is None:
            _add(
                issues,
                "SYS008",
                f"RFC 5424 header is truncated before {label}",
                base + index,
                frame,
                "",
            )
            parsed.msg = b""
            parsed.msg_offset = len(rest) + base
            _assign_fields(parsed, values)
            return
        values[attribute] = (token, token_offset)

    _assign_fields(parsed, values)

    timestamp, timestamp_offset = values["timestamp"]
    if timestamp != "-" and not _valid_timestamp_5424(timestamp):
        _add(
            issues,
            "SYS005",
            "TIMESTAMP is not a valid RFC 3339 value with an offset",
            base + timestamp_offset,
            frame,
            timestamp,
        )

    _validate_identity(
        values["hostname"][0],
        "HOSTNAME",
        255,
        "SYS007",
        base + values["hostname"][1],
        frame,
        issues,
    )
    for attribute, label, limit in (
        ("app_name", "APP-NAME", 48),
        ("procid", "PROCID", 128),
        ("msgid", "MSGID", 32),
    ):
        token, token_offset = values[attribute]
        _validate_identity(token, label, limit, "SYS008", base + token_offset, frame, issues)

    sd_text = text[index:]
    elements, end = _parse_sd(sd_text, base + index, frame, issues)
    parsed.structured_data = elements
    parsed.structured_data_raw = sd_text[:end]

    if end < len(sd_text) and sd_text[end] == " ":
        message_start = index + end + 1
    elif end == len(sd_text):
        message_start = len(text)
    else:
        message_start = index + end

    parsed.msg = rest[message_start:]
    parsed.msg_offset = base + message_start


def _assign_fields(parsed: ParsedMessage, values: dict[str, tuple[str, int]]) -> None:
    for attribute in ("timestamp", "hostname", "app_name", "procid", "msgid"):
        if attribute in values:
            setattr(parsed, attribute, values[attribute][0])
            parsed.fields[attribute] = values[attribute][0]


def _split_pid(
    token: str, base_offset: int, frame: Frame, issues: list[Issue]
) -> tuple[str, str | None]:
    match = _PID_RE.match(token)
    if match is not None:
        return match.group(1), match.group(2)
    if "[" in token or "]" in token:
        _add(
            issues,
            "SYS016",
            "malformed process identifier in legacy TAG",
            base_offset,
            frame,
            token[:48],
        )
    return token, None


def _parse_3164(
    parsed: ParsedMessage, rest: bytes, base: int, frame: Frame, issues: list[Issue]
) -> None:
    parsed.rfc = "3164"
    text = rest.decode("latin-1")
    match = _C3164_RE.match(text)
    if match is None:
        _add(
            issues,
            "SYS005",
            "RFC 3164 timestamp is missing or malformed",
            base,
            frame,
            text[:32],
        )
        parsed.msg = rest
        parsed.msg_offset = base
        return

    timestamp = text[:15]
    parsed.timestamp = timestamp
    time_text = text[7:15]
    if not _valid_timestamp_3164(match.group(2), time_text):
        _add(
            issues,
            "SYS005",
            "RFC 3164 timestamp has an out-of-range day or time",
            base,
            frame,
            timestamp,
        )

    index = 16
    hostname_end = text.find(" ", index)
    if hostname_end == -1:
        hostname = text[index:]
        index = len(text)
    else:
        hostname = text[index:hostname_end]
        index = hostname_end + 1
    parsed.hostname = hostname
    _validate_identity(hostname, "HOSTNAME", 255, "SYS007", base + 16, frame, issues)

    if index >= len(text):
        parsed.msg = b""
        parsed.msg_offset = base + len(rest)
        return

    tag_end = text.find(" ", index)
    if tag_end == -1:
        token = text[index:]
        following_space = len(text)
    else:
        token = text[index:tag_end]
        following_space = tag_end + 1

    if ":" in token:
        colon = token.index(":")
        tag_part = token[:colon]
        remainder = token[colon + 1 :]
        if token.count(":") > 1:
            _add(
                issues,
                "SYS016",
                "legacy TAG contains multiple ':' delimiters",
                base + index,
                frame,
                token[:48],
            )
        if remainder:
            content_start = index + colon + 1
        else:
            content_start = following_space
    else:
        tag_part = token
        remainder = ""
        content_start = following_space
        if not tag_part:
            _add(
                issues,
                "SYS016",
                "legacy TAG is empty",
                base + index,
                frame,
                token[:48],
            )

    tag, pid = _split_pid(tag_part, base + index, frame, issues)
    parsed.app_name = tag
    parsed.procid = pid
    if tag and (len(tag) > 32 or not _is_printable(tag)):
        _add(
            issues,
            "SYS016",
            "legacy TAG is not 1-32 printable non-space characters",
            base + index,
            frame,
            tag[:48],
        )

    parsed.msg = rest[content_start:]
    parsed.msg_offset = base + content_start


def parse_frame(data: bytes, frame: Frame) -> tuple[ParsedMessage, list[Issue]]:
    """Parse one frame without ever raising on malformed input."""

    parsed = ParsedMessage(raw=data)
    issues: list[Issue] = []
    consumed, pri, pri_raw = _parse_pri(data, frame.offset, frame, issues)
    parsed.pri = pri
    parsed.pri_raw = pri_raw

    rest = data[consumed:]
    text = rest.decode("latin-1")

    if _5424_SHAPE_RE.match(text):
        _parse_5424(parsed, rest, frame.offset + consumed, frame, issues)
    elif _C3164_RE.match(text):
        _parse_3164(parsed, rest, frame.offset + consumed, frame, issues)
    else:
        _add(
            issues,
            "SYS021",
            "record is neither a recognizable RFC 5424 nor RFC 3164 header",
            frame.offset + consumed,
            frame,
            text[:32],
        )
        parsed.rfc = "unknown"
        parsed.msg = rest
        parsed.msg_offset = frame.offset + consumed

    return parsed, issues
