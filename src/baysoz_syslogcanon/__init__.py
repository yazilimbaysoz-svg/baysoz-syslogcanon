"""baysoz-syslogcanon — offline syslog conformance and log-injection oracle.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

The package exposes a small, dependency-free Python API around a deterministic
syslog scanner: RFC 6587 framing, RFC 5424 / RFC 3164 parsing, security and
log-injection rules, and text/JSON/SARIF 2.1.0 reporting.
"""

from __future__ import annotations

from .about import CONTACT, HOMEPAGE, VENDOR, VERSION_LINE, __version__
from .analysis import analyze_frame
from .framing import Frame, SplitResult, split_frames
from .model import (
    Finding,
    Location,
    ParsedMessage,
    Rule,
    ScanResult,
    Severity,
    StructuredData,
)
from .parser import parse_frame
from .rules import RULES, all_rules, get_rule
from .scanner import scan_bytes

__all__ = [
    "CONTACT",
    "HOMEPAGE",
    "RULES",
    "VENDOR",
    "VERSION_LINE",
    "Finding",
    "Frame",
    "Location",
    "ParsedMessage",
    "Rule",
    "ScanResult",
    "Severity",
    "SplitResult",
    "StructuredData",
    "__version__",
    "all_rules",
    "analyze_frame",
    "get_rule",
    "parse_frame",
    "scan_bytes",
    "split_frames",
]
