"""Compatibility profiles and known upstream-risk annotations.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

A profile is a *policy bundle*, not an emulator. It changes strictness and adds
publicly cited portability annotations. The oracle never claims to reproduce a
third-party parser's private implementation.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .analysis import contains_pri, has_nested_header
from .framing import Frame
from .model import Issue, ParsedMessage


@dataclass(frozen=True, slots=True)
class Profile:
    name: str
    description: str
    strict_rfc5424: bool = False
    max_message_bytes: int = 65536
    compat: str = ""
    muted_rules: frozenset[str] = field(default_factory=frozenset)

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "description": self.description,
            "strictRfc5424": self.strict_rfc5424,
            "maxMessageBytes": self.max_message_bytes,
            "compatibility": self.compat or None,
            "mutedRules": sorted(self.muted_rules),
        }


PROFILES: dict[str, Profile] = {
    "auto": Profile(
        name="auto",
        description="Standards-first policy accepting RFC 5424 and RFC 3164.",
    ),
    "rfc5424-strict": Profile(
        name="rfc5424-strict",
        description="Reject RFC 3164 records; suitable for RFC 5424-only fleets.",
        strict_rfc5424=True,
    ),
    "rfc3164-legacy": Profile(
        name="rfc3164-legacy",
        description="Accept legacy records and mute low-severity UTF-8 portability notes.",
        muted_rules=frozenset({"SYS018"}),
    ),
    "vector": Profile(
        name="vector",
        description="Annotate the public Vector IPv6-HOSTNAME edge case (#26103).",
        compat="vector",
    ),
    "fluent-bit": Profile(
        name="fluent-bit",
        description="Annotate public Fluent Bit empty-message / empty-frame issues.",
        compat="fluent-bit",
    ),
    "fluentd": Profile(
        name="fluentd",
        description="Annotate the public Fluentd header-rescan issue (#5630).",
        compat="fluentd",
    ),
    "otel-stanza": Profile(
        name="otel-stanza",
        description="Annotate OTel stanza allow_skip_pri_header ambiguity (#54140).",
        compat="otel-stanza",
    ),
}


def get_profile(name: str) -> Profile:
    try:
        return PROFILES[name]
    except KeyError as exc:
        raise ValueError(f"unknown profile: {name!r}") from exc


def _portability(
    message: str,
    offset: int,
    frame: Frame,
    evidence: str,
) -> Issue:
    return Issue(
        rule_id="PORT001",
        message=message,
        offset=offset,
        evidence=evidence,
        frame_index=frame.index,
        framing=frame.framing,
    )


def check_profile(parsed: ParsedMessage, frame: Frame, profile: Profile) -> list[Issue]:
    """Return profile-specific annotations for one parsed frame."""

    issues: list[Issue] = []

    if profile.strict_rfc5424 and parsed.rfc == "3164":
        issues.append(
            Issue(
                rule_id="SYS004",
                message="RFC 3164 record is rejected by the rfc5424-strict profile",
                offset=frame.offset,
                evidence=parsed.timestamp or "",
                frame_index=frame.index,
                framing=frame.framing,
            )
        )

    if profile.compat == "vector":
        if parsed.hostname is not None and parsed.hostname.endswith("::"):
            issues.append(
                _portability(
                    "Vector issue #26103: RFC 5424 HOSTNAME ending in '::' (IPv6) may be dropped",
                    frame.offset,
                    frame,
                    parsed.hostname,
                )
            )

    if profile.compat == "fluent-bit":
        if parsed.rfc == "5424" and parsed.msg == b"":
            issues.append(
                _portability(
                    "Fluent Bit issue #12583: RFC 5424 events with an empty message may not match",
                    frame.offset,
                    frame,
                    "empty MSG",
                )
            )

    if profile.compat == "fluentd" and has_nested_header(parsed.msg):
        issues.append(
            _portability(
                "Fluentd issue #5630: parser_syslog may rescan and match an inner header",
                parsed.msg_offset,
                frame,
                parsed.msg[:48].decode("latin-1"),
            )
        )

    if profile.compat == "otel-stanza" and parsed.pri is None and contains_pri(parsed.msg):
        issues.append(
            _portability(
                "OTel stanza issue #54140: allow_skip_pri_header may adopt a later '<N>' token",
                parsed.msg_offset,
                frame,
                parsed.msg[:48].decode("latin-1"),
            )
        )

    return issues
