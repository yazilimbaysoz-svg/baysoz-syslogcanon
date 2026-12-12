"""Built-in corpus tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

from baysoz_syslogcanon.corpus import CASES, run_selftest


def test_every_case_passes() -> None:
    outcomes = run_selftest()
    failures = [outcome for outcome in outcomes if not outcome.passed]
    assert not failures, [outcome.case.name for outcome in failures]


def test_case_names_are_unique() -> None:
    names = [case.name for case in CASES]
    assert len(names) == len(set(names))


def test_cases_are_documented() -> None:
    for case in CASES:
        assert case.description
        assert isinstance(case.expected, frozenset)


def test_valid_cases_expect_no_findings() -> None:
    valid = [case for case in CASES if case.name.startswith("valid-")]
    assert len(valid) >= 3
    assert all(case.expected == frozenset() for case in valid)
