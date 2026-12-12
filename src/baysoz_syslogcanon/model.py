"""Core immutable data model for the syslog oracle.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    """Ordered severities: comparisons are meaningful and stable."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def sarif_level(self) -> str:
        if self >= Severity.HIGH:
            return "error"
        if self == Severity.MEDIUM:
            return "warning"
        return "note"

    @classmethod
    def from_name(cls, name: str) -> Severity:
        try:
            return cls[name.upper()]
        except KeyError as exc:  # pragma: no cover - guarded by argparse choices
            raise ValueError(f"unknown severity: {name!r}") from exc


@dataclass(frozen=True, slots=True)
class Rule:
    """A deterministic oracle rule with documentation-grade metadata."""

    id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.label,
            "description": self.description,
            "remediation": self.remediation,
            "tags": list(self.tags),
            "references": list(self.references),
        }


@dataclass(frozen=True, slots=True)
class Location:
    """A 1-based source location plus absolute byte offset."""

    path: str
    line: int
    column: int
    byte_offset: int
    frame_index: int = -1
    framing: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "byteOffset": self.byte_offset,
            "frameIndex": self.frame_index,
            "framing": self.framing,
        }


@dataclass(frozen=True, slots=True)
class Finding:
    """A single rule violation."""

    rule_id: str
    severity: Severity
    message: str
    evidence: str
    location: Location
    fingerprint: str

    @property
    def title(self) -> str:
        from .rules import RULES

        return RULES[self.rule_id].title

    def to_dict(self) -> dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "title": self.title,
            "severity": self.severity.label,
            "message": self.message,
            "evidence": self.evidence,
            "location": self.location.to_dict(),
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True, slots=True)
class Issue:
    """Internal parser/framing issue carried until it becomes a Finding."""

    rule_id: str
    message: str
    offset: int
    evidence: str = ""
    frame_index: int = -1
    framing: str = ""


@dataclass(frozen=True, slots=True)
class StructuredData:
    """A parsed RFC 5424 STRUCTURED-DATA element, order preserving."""

    sd_id: str
    params: tuple[tuple[str, str], ...] = ()


@dataclass(slots=True)
class ParsedMessage:
    """Best-effort parse result; malformed input never raises."""

    raw: bytes
    rfc: str = "unknown"
    pri: int | None = None
    pri_raw: str = ""
    version: str | None = None
    timestamp: str | None = None
    hostname: str | None = None
    app_name: str | None = None
    procid: str | None = None
    msgid: str | None = None
    structured_data_raw: str | None = None
    structured_data: list[StructuredData] = field(default_factory=list)
    msg: bytes = b""
    msg_offset: int = 0
    has_bom: bool = False
    utf8_valid: bool = True
    fields: dict[str, str] = field(default_factory=dict)

    @property
    def msg_text(self) -> str:
        return self.msg.decode("utf-8", errors="replace")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rfc": self.rfc,
            "pri": self.pri,
            "priRaw": self.pri_raw,
            "version": self.version,
            "timestamp": self.timestamp,
            "hostname": self.hostname,
            "appName": self.app_name,
            "procid": self.procid,
            "msgid": self.msgid,
            "structuredDataRaw": self.structured_data_raw,
            "structuredData": [
                {"id": element.sd_id, "params": dict(element.params)}
                for element in self.structured_data
            ],
            "message": self.msg_text,
            "messageBytes": len(self.msg),
            "hasBom": self.has_bom,
            "utf8Valid": self.utf8_valid,
            "messageOffset": self.msg_offset,
        }


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Deterministic result of scanning one artifact."""

    path: str
    profile: str
    framing: str
    bytes_scanned: int
    frame_count: int
    findings: tuple[Finding, ...]

    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        counts["total"] = len(self.findings)
        return counts

    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(finding.severity for finding in self.findings)

    def exceeds(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return any(finding.severity >= threshold for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "profile": self.profile,
            "framing": self.framing,
            "bytesScanned": self.bytes_scanned,
            "frameCount": self.frame_count,
            "counts": self.severity_counts(),
            "findings": [finding.to_dict() for finding in self.findings],
        }


def bounded_evidence(value: str, limit: int = 160) -> str:
    """Escape control characters and bound evidence for deterministic output."""

    pieces: list[str] = []
    used = 0
    for char in value:
        code = ord(char)
        if char == "\\":
            piece = "\\\\"
        elif char == "\r":
            piece = "\\r"
        elif char == "\n":
            piece = "\\n"
        elif char == "\t":
            piece = "\\t"
        elif code < 0x20 or code == 0x7F:
            piece = f"\\x{code:02x}"
        elif 0x80 <= code <= 0x9F:
            piece = f"\\x{code:02x}"
        else:
            piece = char
        if used + len(piece) > limit:
            pieces.append("…")
            break
        pieces.append(piece)
        used += len(piece)
    return "".join(pieces)


def fingerprint(rule_id: str, path: str, offset: int, evidence: str) -> str:
    """Stable fingerprint independent of wall-clock time and formatting."""

    payload = f"{rule_id}\x00{path}\x00{offset}\x00{evidence}".encode("utf-8", "backslashreplace")
    return hashlib.sha256(payload).hexdigest()[:32]
