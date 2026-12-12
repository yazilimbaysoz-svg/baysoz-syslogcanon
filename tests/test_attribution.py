"""Attribution and packaging tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = (
    "LICENSE",
    "README.md",
    "pyproject.toml",
    "SECURITY.md",
    "CHANGELOG.md",
    "PLAN.md",
    "docs/MARKET_RESEARCH.md",
    "docs/ARCHITECTURE.md",
    ".github/workflows/ci.yml",
)


def test_required_files_exist_and_attribute() -> None:
    for relative in REQUIRED:
        path = ROOT / relative
        assert path.is_file(), relative
        text = path.read_text(encoding="utf-8")
        assert "Baysöz Labs" in text, relative
        assert "baysozlabs@proton.me" in text, relative


def test_no_forbidden_legal_suffixes() -> None:
    pattern = re.compile(r"\b(Holding|Corp|Corporation|Inc|LLC|GmbH|Ltd)\b")
    for relative in ("LICENSE", "README.md", "pyproject.toml"):
        text = (ROOT / relative).read_text(encoding="utf-8")
        assert pattern.search(text) is None, relative


def test_license_is_mit() -> None:
    text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert text.startswith("MIT License")
    assert "Copyright (c) 2026 Baysöz Labs" in text


def test_python_sources_attribute_baysoz() -> None:
    paths = list((ROOT / "src").rglob("*.py")) + list((ROOT / "tests").rglob("*.py"))
    assert paths
    for path in paths:
        text = path.read_text(encoding="utf-8")
        assert "Baysöz Labs" in text, path
        assert "baysozlabs@proton.me" in text, path


def test_readme_has_badges_and_real_output() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "shields.io" in text
    assert "Baysöz Labs" in text
    assert "syslogcanon scan" in text
