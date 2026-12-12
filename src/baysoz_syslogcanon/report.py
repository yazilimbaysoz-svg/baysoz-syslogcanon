"""Text, JSON and SARIF 2.1.0 renderers.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

All renderers are deterministic: no wall-clock timestamps, no random values,
and stable ordering. Fingerprints depend only on rule, path, offset and
bounded evidence.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from typing import Any

from .about import CONTACT, HOMEPAGE, VENDOR, VERSION_LINE, __version__
from .model import Rule, ScanResult, Severity
from .rules import RULES, all_rules


def tool_metadata() -> dict[str, Any]:
    return {
        "name": "baysoz-syslogcanon",
        "version": __version__,
        "vendor": VENDOR,
        "contact": CONTACT,
        "homepage": HOMEPAGE,
    }


def _summary(results: Sequence[ScanResult]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
    for result in results:
        for key in ("critical", "high", "medium", "low", "total"):
            counts[key] += result.severity_counts()[key]
    return counts


def render_json(results: Sequence[ScanResult]) -> str:
    payload = {
        "tool": tool_metadata(),
        "schemaVersion": 1,
        "summary": _summary(results),
        "results": [result.to_dict() for result in results],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def _artifact_uri(path: str) -> str:
    if path.startswith("<") and path.endswith(">"):
        return "stdin"
    return path.replace("\\", "/")


def _sarif_rule(rule: Rule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "name": rule.id,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {
            "text": f"{rule.description}\n\nRemediation: {rule.remediation}",
            "markdown": f"{rule.description}\n\n**Remediation:** {rule.remediation}",
        },
        "helpUri": rule.references[0] if rule.references else HOMEPAGE,
        "defaultConfiguration": {"level": rule.severity.sarif_level},
        "properties": {
            "severity": rule.severity.label,
            "tags": list(rule.tags),
            "references": list(rule.references),
        },
    }


def _sarif_result(finding: Any, rule_index: int) -> dict[str, Any]:
    location = finding.location
    message = finding.message
    if finding.evidence:
        message = f"{message} (evidence: {finding.evidence})"
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": finding.severity.sarif_level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(location.path)},
                    "region": {
                        "startLine": location.line,
                        "startColumn": location.column,
                        "endLine": location.line,
                        "endColumn": location.column + 1,
                        "snippet": {"text": finding.evidence},
                    },
                }
            }
        ],
        "partialFingerprints": {"syslogcanon/v1": finding.fingerprint},
        "properties": {
            "severity": finding.severity.label,
            "byteOffset": location.byte_offset,
            "frameIndex": location.frame_index,
            "framing": location.framing,
        },
    }


def render_sarif(results: Sequence[ScanResult]) -> str:
    used = sorted({finding.rule_id for result in results for finding in result.findings})
    index_of = {rule_id: index for index, rule_id in enumerate(used)}
    sarif_results: list[dict[str, Any]] = []
    for result in results:
        for finding in result.findings:
            sarif_results.append(_sarif_result(finding, index_of[finding.rule_id]))

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-syslogcanon",
                        "version": __version__,
                        "informationUri": HOMEPAGE,
                        "organization": VENDOR,
                        "rules": [_sarif_rule(RULES[rule_id]) for rule_id in used],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [],
                        "properties": {"contact": CONTACT},
                    }
                ],
                "results": sarif_results,
                "properties": {
                    "vendor": VENDOR,
                    "contact": CONTACT,
                    "profiles": sorted({result.profile for result in results}),
                },
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_text(results: Sequence[ScanResult], threshold: Severity | None) -> str:
    lines: list[str] = [VERSION_LINE, ""]
    for result in results:
        lines.append(
            f"== {result.path} == profile={result.profile} framing={result.framing} "
            f"frames={result.frame_count} bytes={result.bytes_scanned}"
        )
        if not result.findings:
            lines.append("no findings")
        for finding in result.findings:
            location = finding.location
            lines.append(
                f"{finding.severity.label.upper():<8} {finding.rule_id:<7} "
                f"{location.path}:{location.line}:{location.column}  {finding.title}"
            )
            lines.append(f"         {finding.message}")
            if finding.evidence:
                lines.append(f"         evidence: {finding.evidence}")
        counts = result.severity_counts()
        gate = "FAIL" if result.exceeds(threshold) else "PASS"
        lines.append(
            f"-- {counts['total']} finding(s): {counts['critical']} critical, "
            f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low "
            f"— gate {gate}"
        )
        lines.append("")

    summary = _summary(results)
    if threshold is None:
        threshold_label = "none"
    else:
        threshold_label = threshold.label
    failed = any(result.exceeds(threshold) for result in results)
    lines.append(
        f"TOTAL {summary['total']} finding(s): {summary['critical']} critical, "
        f"{summary['high']} high, {summary['medium']} medium, {summary['low']} low "
        f"— fail-on {threshold_label} — {'FAIL' if failed else 'PASS'}"
    )
    return "\n".join(lines) + "\n"


def render_rule_text(rule: Rule) -> str:
    lines = [
        f"{rule.id}  [{rule.severity.label.upper()}]  {rule.title}",
        f"  {rule.description}",
        f"  remediation: {rule.remediation}",
    ]
    if rule.tags:
        lines.append(f"  tags: {', '.join(rule.tags)}")
    for reference in rule.references:
        lines.append(f"  ref: {reference}")
    return "\n".join(lines)


def render_rules_text() -> str:
    blocks = [render_rule_text(rule) for rule in all_rules()]
    return "\n\n".join(blocks) + "\n"


def render_rules_json() -> str:
    return json.dumps([rule.to_dict() for rule in all_rules()], indent=2, ensure_ascii=False) + "\n"


def iter_rule_ids(rules: Iterable[Rule]) -> list[str]:
    return [rule.id for rule in rules]
