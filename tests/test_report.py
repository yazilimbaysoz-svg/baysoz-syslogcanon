"""Report renderer tests. Baysöz Labs <baysozlabs@proton.me>"""

from __future__ import annotations

import json

from baysoz_syslogcanon.model import Severity
from baysoz_syslogcanon.report import (
    render_json,
    render_rule_text,
    render_rules_json,
    render_rules_text,
    render_sarif,
    render_text,
    tool_metadata,
)
from baysoz_syslogcanon.rules import get_rule
from baysoz_syslogcanon.scanner import scan_bytes

INJECTION = b"<13>1 2024-01-01T00:00:00Z host app - - - a\r\nb"
CLEAN = b"<13>1 2024-01-01T00:00:00Z host app - - - ok"


def test_tool_metadata_attribution() -> None:
    metadata = tool_metadata()
    assert metadata["vendor"] == "Baysöz Labs"
    assert metadata["contact"] == "baysozlabs@proton.me"


def test_json_is_valid_and_complete() -> None:
    result = scan_bytes(INJECTION, path="demo.log", mode="single")
    payload = json.loads(render_json([result]))
    assert payload["schemaVersion"] == 1
    assert payload["tool"]["name"] == "baysoz-syslogcanon"
    assert payload["summary"]["total"] == 1
    entry = payload["results"][0]
    assert entry["path"] == "demo.log"
    assert entry["findings"][0]["ruleId"] == "SYS012"
    assert len(entry["findings"][0]["fingerprint"]) == 32


def test_sarif_is_valid_and_maps_severity() -> None:
    result = scan_bytes(INJECTION, path="demo.log", mode="single")
    payload = json.loads(render_sarif([result]))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-syslogcanon"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["tool"]["driver"]["rules"][0]["id"] == "SYS012"
    assert run["results"][0]["level"] == "error"
    physical = run["results"][0]["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "demo.log"
    assert run["results"][0]["partialFingerprints"]["syslogcanon/v1"]


def test_sarif_clean_run_is_valid() -> None:
    payload = json.loads(render_sarif([scan_bytes(CLEAN)]))
    run = payload["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["invocations"][0]["executionSuccessful"] is True


def test_text_gate_and_attribution() -> None:
    result = scan_bytes(INJECTION, mode="single")
    rendered = render_text([result], Severity.HIGH)
    assert "Baysöz Labs" in rendered
    assert "baysozlabs@proton.me" in rendered
    assert "SYS012" in rendered
    assert "gate FAIL" in rendered
    assert "TOTAL 1 finding(s)" in rendered


def test_text_threshold_none_passes() -> None:
    result = scan_bytes(INJECTION, mode="single")
    rendered = render_text([result], None)
    assert "gate PASS" in rendered
    assert "fail-on none" in rendered


def test_rule_renderers() -> None:
    rule = get_rule("SYS012")
    text = render_rule_text(rule)
    assert rule.id in text
    assert "remediation:" in text
    payload = json.loads(render_rules_json())
    assert any(item["id"] == "SYS012" for item in payload)
    assert "SYS012" in render_rules_text()
