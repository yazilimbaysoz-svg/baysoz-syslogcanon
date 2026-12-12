"""CLI contract tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_syslogcanon.cli import main

CLEAN = b"<13>1 2024-01-01T00:00:00Z host app - - - ok\n"
INJECTION = b"<13>1 2024-01-01T00:00:00Z host app - - - a\r\nb"
HIGH_ONLY = b"<999>1 2024-01-01T00:00:00Z host app - - - ok\n"


def test_version_attributes_baysoz(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "baysoz-syslogcanon 0.1.0" in output
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_help_attributes_baysoz(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    output = capsys.readouterr().out
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output
    assert "Exit codes" in output


def test_scan_clean_exit_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "clean.log"
    target.write_bytes(CLEAN)
    assert main(["scan", str(target)]) == 0
    assert "no findings" in capsys.readouterr().out


def test_scan_high_finding_gate(tmp_path: Path) -> None:
    target = tmp_path / "high.log"
    target.write_bytes(HIGH_ONLY)
    assert main(["scan", str(target), "--fail-on", "high"]) == 1
    assert main(["scan", str(target), "--fail-on", "critical"]) == 0
    assert main(["scan", str(target), "--fail-on", "none"]) == 0


def test_scan_critical_injection(tmp_path: Path) -> None:
    target = tmp_path / "inject.log"
    target.write_bytes(INJECTION)
    assert main(["scan", str(target), "--framing", "single"]) == 1


def test_scan_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "clean.log"
    target.write_bytes(CLEAN)
    assert main(["scan", str(target), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"][0]["frameCount"] == 1


def test_scan_sarif(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "clean.log"
    target.write_bytes(CLEAN)
    assert main(["scan", str(target), "--format", "sarif"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"


def test_scan_output_file(tmp_path: Path) -> None:
    target = tmp_path / "clean.log"
    target.write_bytes(CLEAN)
    destination = tmp_path / "report.json"
    assert main(["scan", str(target), "--format", "json", "--output", str(destination)]) == 0
    assert json.loads(destination.read_text(encoding="utf-8"))["schemaVersion"] == 1


def test_parse_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "parse.log"
    target.write_bytes(b"<34>1 2003-10-11T22:14:15.003Z host su - ID47 - hi")
    assert main(["parse", str(target)]) == 0
    payload = json.loads(capsys.readouterr().out)
    parsed = payload["messages"][0]["parsed"]
    assert parsed["hostname"] == "host"
    assert parsed["appName"] == "su"
    assert parsed["message"] == "hi"


def test_rules_and_explain(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules", "--format", "json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert any(rule["id"] == "SYS012" for rule in rules)

    assert main(["explain", "SYS012"]) == 0
    assert "CR/LF log injection" in capsys.readouterr().out


def test_explain_unknown(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["explain", "NOPE999"]) == 2
    assert "unknown rule id" in capsys.readouterr().err


def test_profiles(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profiles"]) == 0
    output = capsys.readouterr().out
    assert "rfc5424-strict" in output
    assert "vector" in output


def test_selftest_passes(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["selftest"]) == 0
    assert "selftest: 26/26 passed" in capsys.readouterr().out


def test_differential(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "ipv6.log"
    target.write_bytes(b"<13>1 2024-01-01T00:00:00Z 2001:db8:: app - - - ok\n")
    assert main(["differential", str(target)]) == 0
    assert "vector" in capsys.readouterr().out


def test_missing_file_returns_two(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", str(tmp_path / "missing.log")]) == 2
    assert "I/O error" in capsys.readouterr().err
