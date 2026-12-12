"""Rule registry tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import re

import pytest

from baysoz_syslogcanon.model import Severity
from baysoz_syslogcanon.rules import RULES, all_rules, get_rule


def test_rule_ids_are_stable_and_unique() -> None:
    ids = [rule.id for rule in all_rules()]
    assert len(ids) == len(set(ids))
    assert ids == sorted(ids)
    for rule_id in ids:
        assert re.fullmatch(r"[A-Z]{3,4}\d{3}", rule_id), rule_id


def test_rule_metadata_is_complete() -> None:
    for rule in all_rules():
        assert rule.title
        assert len(rule.description) >= 40
        assert rule.remediation
        assert rule.references
        assert all(
            reference.startswith(("https://", "http://", "mailto:"))
            for reference in rule.references
        )


def test_severity_labels_and_sarif_levels() -> None:
    assert Severity.LOW.label == "low"
    assert Severity.MEDIUM.sarif_level == "warning"
    assert Severity.HIGH.sarif_level == "error"
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.from_name("critical") is Severity.CRITICAL


def test_get_rule_is_case_insensitive() -> None:
    assert get_rule("sys012") is RULES["SYS012"]


def test_get_rule_unknown_raises() -> None:
    with pytest.raises(KeyError):
        get_rule("NOPE999")


def test_core_rule_families_exist() -> None:
    for rule_id in ("FRA001", "SYS001", "SYS012", "SYS017", "PORT001"):
        assert rule_id in RULES
