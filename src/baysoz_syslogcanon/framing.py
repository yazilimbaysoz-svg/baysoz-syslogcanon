"""RFC 6587 transport framing splitter.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

Supports octet-counted and non-transparent framing, with deterministic
detection and bounded diagnostics. Framing is deliberately separated from
message parsing so every byte is attributed to exactly one frame.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import Issue

_COUNT_RE = re.compile(rb"([0-9]{1,20}) ")
FRAMING_MODES = ("auto", "octet", "nontransparent", "line", "single")


@dataclass(frozen=True, slots=True)
class Frame:
    """One transport frame with its absolute offset in the input stream."""

    index: int
    data: bytes
    offset: int
    framing: str


@dataclass(frozen=True, slots=True)
class SplitResult:
    """Frames plus stream-level framing diagnostics."""

    frames: tuple[Frame, ...]
    issues: tuple[Issue, ...]
    mode: str


def _oversize_issue(frame_index: int, offset: int, size: int, limit: int, framing: str) -> Issue:
    return Issue(
        rule_id="FRA005",
        message=f"frame is {size} bytes, above the {limit}-byte limit",
        offset=offset,
        evidence=f"{size} bytes",
        frame_index=frame_index,
        framing=framing,
    )


def _split_nontransparent(
    raw: bytes, max_message_bytes: int, framing: str
) -> tuple[list[Frame], list[Issue]]:
    frames: list[Frame] = []
    issues: list[Issue] = []
    start = 0
    index = 0
    total = len(raw)

    while start <= total:
        newline = raw.find(b"\n", start)
        if newline == -1:
            segment = raw[start:]
            start_next = total
            has_delimiter = False
        else:
            segment = raw[start:newline]
            start_next = newline + 1
            has_delimiter = True

        if not segment:
            if has_delimiter:
                issues.append(
                    Issue(
                        rule_id="FRA004",
                        message="empty line in non-transparent stream",
                        offset=start,
                        evidence="\n",
                        framing=framing,
                    )
                )
        else:
            if segment.endswith(b"\r"):
                issues.append(
                    Issue(
                        rule_id="FRA006",
                        message="carriage return precedes the LF delimiter",
                        offset=start + len(segment) - 1,
                        evidence="\r",
                        framing=framing,
                    )
                )
                segment = segment[:-1]
            if segment:
                frames.append(Frame(index=index, data=segment, offset=start, framing=framing))
                if len(segment) > max_message_bytes:
                    issues.append(
                        _oversize_issue(
                            index, start, len(segment), max_message_bytes, framing
                        )
                    )
                index += 1

        if not has_delimiter:
            break
        start = start_next

    return frames, issues


def _split_octet(raw: bytes, max_message_bytes: int) -> tuple[list[Frame], list[Issue]]:
    frames: list[Frame] = []
    issues: list[Issue] = []
    position = 0
    index = 0
    total = len(raw)

    while position < total:
        match = _COUNT_RE.match(raw, position)
        if match is None:
            issues.append(
                Issue(
                    rule_id="FRA001",
                    message="expected 'octet-count SP' at the start of the frame",
                    offset=position,
                    evidence=raw[position : position + 16].decode("latin-1"),
                    frame_index=index,
                    framing="octet",
                )
            )
            frames.append(
                Frame(index=index, data=raw[position:], offset=position, framing="nontransparent")
            )
            if total - position > max_message_bytes:
                issues.append(
                    _oversize_issue(
                        index, position, total - position, max_message_bytes, "nontransparent"
                    )
                )
            break

        digits = match.group(1)
        count = int(digits)
        data_start = match.end()

        if len(digits) > 1 and digits.startswith(b"0"):
            issues.append(
                Issue(
                    rule_id="FRA003",
                    message=f"octet count {digits.decode('ascii')!r} has leading zeroes",
                    offset=position,
                    evidence=digits.decode("ascii"),
                    frame_index=index,
                    framing="octet",
                )
            )

        if count == 0:
            issues.append(
                Issue(
                    rule_id="FRA001",
                    message="octet count must be greater than zero",
                    offset=position,
                    evidence=match.group(0).decode("latin-1"),
                    frame_index=index,
                    framing="octet",
                )
            )
            position = data_start
            continue

        data = raw[data_start : data_start + count]
        if len(data) < count:
            issues.append(
                Issue(
                    rule_id="FRA002",
                    message=f"octet count {count} exceeds the {len(data)} remaining bytes",
                    offset=position,
                    evidence=match.group(0).decode("latin-1"),
                    frame_index=index,
                    framing="octet",
                )
            )
            frames.append(Frame(index=index, data=data, offset=data_start, framing="octet"))
            if len(data) > max_message_bytes:
                issues.append(
                    _oversize_issue(index, data_start, len(data), max_message_bytes, "octet")
                )
            break

        frames.append(Frame(index=index, data=data, offset=data_start, framing="octet"))
        if len(data) > max_message_bytes:
            issues.append(_oversize_issue(index, data_start, len(data), max_message_bytes, "octet"))
        index += 1
        position = data_start + count

    return frames, issues


def split_frames(
    raw: bytes,
    mode: str = "auto",
    max_message_bytes: int = 65536,
) -> SplitResult:
    """Split a byte stream into frames using the requested framing mode.

    ``auto`` selects octet-counted framing only when the first token is a
    positive decimal length followed by a space; otherwise it selects
    non-transparent (LF-delimited) framing. The selected mode is reported so
    callers can detect ambiguous input.
    """

    if mode not in FRAMING_MODES:
        raise ValueError(f"unsupported framing mode: {mode!r}")
    if max_message_bytes < 1:
        raise ValueError("max_message_bytes must be positive")

    effective = mode
    if mode == "auto":
        match = _COUNT_RE.match(raw)
        if match is None or int(match.group(1)) == 0:
            effective = "nontransparent"
        else:
            following = raw[match.end() : match.end() + 1]
            effective = "octet" if following == b"<" else "nontransparent"

    if effective == "single":
        frames = (
            [Frame(index=0, data=raw, offset=0, framing="single")] if raw else []
        )
        issues: list[Issue] = []
        if raw and len(raw) > max_message_bytes:
            issues.append(_oversize_issue(0, 0, len(raw), max_message_bytes, "single"))
        return SplitResult(frames=tuple(frames), issues=tuple(issues), mode="single")

    if effective == "octet":
        frames, issues = _split_octet(raw, max_message_bytes)
        return SplitResult(frames=tuple(frames), issues=tuple(issues), mode="octet")

    framing = "line" if effective == "line" else "nontransparent"
    frames, issues = _split_nontransparent(raw, max_message_bytes, framing)
    return SplitResult(frames=tuple(frames), issues=tuple(issues), mode=framing)
