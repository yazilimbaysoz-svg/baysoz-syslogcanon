"""Deterministic end-to-end scanner.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable

from .analysis import analyze_frame
from .framing import split_frames
from .model import (
    Finding,
    Issue,
    Location,
    ScanResult,
    Severity,
    bounded_evidence,
    fingerprint,
)
from .parser import parse_frame
from .profile import check_profile, get_profile
from .rules import RULES


def _location_factory(path: str, data: bytes) -> Callable[[int, int, str], Location]:
    newlines = [index for index, byte in enumerate(data) if byte == 10]

    def locate(offset: int, frame_index: int, framing: str) -> Location:
        position = bisect_left(newlines, offset)
        line = position + 1
        previous = newlines[position - 1] if position > 0 else -1
        column = offset - previous
        return Location(
            path=path,
            line=line,
            column=column,
            byte_offset=offset,
            frame_index=frame_index,
            framing=framing,
        )

    return locate


def _to_findings(
    issues: list[Issue], path: str, locate: Callable[[int, int, str], Location]
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for issue in issues:
        rule = RULES[issue.rule_id]
        evidence = bounded_evidence(issue.evidence)
        digest = fingerprint(rule.id, path, issue.offset, evidence)
        if digest in seen:
            continue
        seen.add(digest)
        findings.append(
            Finding(
                rule_id=rule.id,
                severity=rule.severity,
                message=issue.message,
                evidence=evidence,
                location=locate(issue.offset, issue.frame_index, issue.framing),
                fingerprint=digest,
            )
        )
    findings.sort(
        key=lambda finding: (
            finding.location.byte_offset,
            finding.rule_id,
            finding.message,
            finding.evidence,
        )
    )
    return findings


def scan_bytes(
    data: bytes,
    path: str = "<stdin>",
    mode: str = "auto",
    profile: str = "auto",
    max_message_bytes: int | None = None,
) -> ScanResult:
    """Scan a byte stream and return deterministic findings.

    ``profile`` selects a policy bundle and optional upstream annotations.
    ``max_message_bytes`` overrides the profile default when provided.
    """

    selected = get_profile(profile)
    limit = selected.max_message_bytes if max_message_bytes is None else max_message_bytes
    if limit < 1:
        raise ValueError("max_message_bytes must be positive")

    split = split_frames(data, mode=mode, max_message_bytes=limit)
    issues: list[Issue] = list(split.issues)

    for frame in split.frames:
        parsed, parse_issues = parse_frame(frame.data, frame)
        issues.extend(parse_issues)
        issues.extend(analyze_frame(parsed, frame))
        issues.extend(check_profile(parsed, frame, selected))

    if selected.muted_rules:
        issues = [
            issue
            for issue in issues
            if not (
                issue.rule_id in selected.muted_rules
                and RULES[issue.rule_id].severity == Severity.LOW
            )
        ]

    locate = _location_factory(path, data)
    findings = _to_findings(issues, path, locate)
    return ScanResult(
        path=path,
        profile=selected.name,
        framing=split.mode,
        bytes_scanned=len(data),
        frame_count=len(split.frames),
        findings=tuple(findings),
    )
