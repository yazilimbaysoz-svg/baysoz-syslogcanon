"""Command-line interface for baysoz-syslogcanon.

Baysöz Labs <baysozlabs@proton.me>
SPDX-License-Identifier: MIT

Exit codes: 0 = gate passed, 1 = gate failed or self-test failed,
2 = usage, I/O or rule lookup error.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .about import HOMEPAGE, VERSION_LINE
from .corpus import run_selftest
from .framing import FRAMING_MODES, split_frames
from .model import Severity, bounded_evidence
from .parser import parse_frame
from .profile import PROFILES
from .report import (
    render_json,
    render_rule_text,
    render_rules_json,
    render_rules_text,
    render_sarif,
    render_text,
    tool_metadata,
)
from .rules import get_rule
from .scanner import scan_bytes

_THRESHOLDS: dict[str, Severity | None] = {
    "none": None,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="syslogcanon",
        description=(
            "Offline RFC 5424 / RFC 3164 syslog framing, parsing and log-injection "
            "conformance oracle by Baysöz Labs <baysozlabs@proton.me>."
        ),
        epilog=(
            "Exit codes: 0 gate passed, 1 gate failed, 2 usage/I/O error.\n"
            f"{VERSION_LINE}\n{HOMEPAGE}"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=VERSION_LINE)
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    scan = subparsers.add_parser(
        "scan",
        help="scan one or more syslog streams and enforce a severity gate",
        description="Scan syslog streams and emit text, JSON or SARIF 2.1.0.",
    )
    scan.add_argument("files", nargs="+", metavar="FILE", help="file path or '-' for stdin")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--framing", choices=FRAMING_MODES, default="auto")
    scan.add_argument("--profile", choices=sorted(PROFILES), default="auto")
    scan.add_argument("--fail-on", choices=tuple(_THRESHOLDS), default="high")
    scan.add_argument("--max-message-bytes", type=int, default=None)
    scan.add_argument("--output", metavar="FILE", default=None)

    parse_cmd = subparsers.add_parser(
        "parse",
        help="parse the first frame and print its structured fields as JSON",
        description="Best-effort parse of the first frame, including diagnostics.",
    )
    parse_cmd.add_argument("file", metavar="FILE", help="file path or '-' for stdin")
    parse_cmd.add_argument("--framing", choices=FRAMING_MODES, default="auto")
    parse_cmd.add_argument("--max-message-bytes", type=int, default=None)

    rules = subparsers.add_parser(
        "rules",
        help="list every rule with severity, tags, remediation and references",
    )
    rules.add_argument("--format", choices=("text", "json"), default="text")

    explain = subparsers.add_parser("explain", help="explain one rule by id")
    explain.add_argument("rule_id", metavar="RULE_ID")

    profiles = subparsers.add_parser("profiles", help="list compatibility profiles")
    profiles.add_argument("--format", choices=("text", "json"), default="text")

    subparsers.add_parser(
        "selftest",
        help="run the built-in adversarial corpus with exact expected rule sets",
    )

    differential = subparsers.add_parser(
        "differential",
        help="scan one stream under every profile and show rule deltas",
    )
    differential.add_argument("file", metavar="FILE", help="file path or '-' for stdin")
    differential.add_argument("--framing", choices=FRAMING_MODES, default="auto")
    differential.add_argument("--max-message-bytes", type=int, default=None)

    return parser


def _read_source(argument: str) -> tuple[str, bytes]:
    if argument == "-":
        return "<stdin>", sys.stdin.buffer.read()
    return argument, Path(argument).read_bytes()


def _emit(text: str, output: str | None) -> None:
    if output is None:
        sys.stdout.write(text)
        return
    Path(output).write_text(text, encoding="utf-8")


def _scan_command(args: argparse.Namespace) -> int:
    threshold = _THRESHOLDS[args.fail_on]
    results = []
    try:
        for argument in args.files:
            path, data = _read_source(argument)
            results.append(
                scan_bytes(
                    data,
                    path=path,
                    mode=args.framing,
                    profile=args.profile,
                    max_message_bytes=args.max_message_bytes,
                )
            )
    except OSError as exc:
        print(f"syslogcanon: I/O error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = render_json(results)
    elif args.format == "sarif":
        rendered = render_sarif(results)
    else:
        rendered = render_text(results, threshold)

    try:
        _emit(rendered, args.output)
    except OSError as exc:
        print(f"syslogcanon: cannot write output: {exc}", file=sys.stderr)
        return 2

    failed = any(result.exceeds(threshold) for result in results)
    return 1 if failed else 0


def _parse_command(args: argparse.Namespace) -> int:
    try:
        path, data = _read_source(args.file)
    except OSError as exc:
        print(f"syslogcanon: I/O error: {exc}", file=sys.stderr)
        return 2

    split = split_frames(
        data,
        mode=args.framing,
        max_message_bytes=args.max_message_bytes or 65536,
    )
    messages: list[dict[str, object]] = []
    payload: dict[str, object] = {
        "tool": tool_metadata(),
        "path": path,
        "framing": split.mode,
        "frameCount": len(split.frames),
        "messages": messages,
        "framingIssues": [
            {
                "ruleId": issue.rule_id,
                "message": issue.message,
                "byteOffset": issue.offset,
                "evidence": bounded_evidence(issue.evidence),
            }
            for issue in split.issues
        ],
    }
    for frame in split.frames:
        parsed, issues = parse_frame(frame.data, frame)
        messages.append(
            {
                "frameIndex": frame.index,
                "framing": frame.framing,
                "byteOffset": frame.offset,
                "parsed": parsed.to_dict(),
                "issues": [
                    {
                        "ruleId": issue.rule_id,
                        "message": issue.message,
                        "byteOffset": issue.offset,
                        "evidence": bounded_evidence(issue.evidence),
                    }
                    for issue in issues
                ],
            }
        )

    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return 0


def _rules_command(args: argparse.Namespace) -> int:
    if args.format == "json":
        sys.stdout.write(render_rules_json())
    else:
        sys.stdout.write(VERSION_LINE + "\n\n" + render_rules_text())
    return 0


def _explain_command(args: argparse.Namespace) -> int:
    try:
        rule = get_rule(args.rule_id)
    except KeyError as exc:
        print(f"syslogcanon: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(VERSION_LINE + "\n\n" + render_rule_text(rule) + "\n")
    return 0


def _profiles_command(args: argparse.Namespace) -> int:
    if args.format == "json":
        payload = [PROFILES[name].to_dict() for name in sorted(PROFILES)]
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0
    lines = [VERSION_LINE, ""]
    for name in sorted(PROFILES):
        profile = PROFILES[name]
        flags = []
        if profile.strict_rfc5424:
            flags.append("strict-rfc5424")
        if profile.compat:
            flags.append(f"compat={profile.compat}")
        if profile.muted_rules:
            flags.append("muted=" + ",".join(sorted(profile.muted_rules)))
        suffix = f" [{', '.join(flags)}]" if flags else ""
        lines.append(f"{name:<16} {profile.description}{suffix}")
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _selftest_command() -> int:
    outcomes = run_selftest()
    lines = [VERSION_LINE, ""]
    failures = 0
    for outcome in outcomes:
        case = outcome.case
        if outcome.passed:
            lines.append(f"PASS  {case.name:<32} {case.description}")
        else:
            failures += 1
            expected = ", ".join(sorted(case.expected)) or "-"
            actual = ", ".join(sorted(outcome.actual)) or "-"
            lines.append(f"FAIL  {case.name:<32} expected [{expected}] actual [{actual}]")
    lines.append("")
    total = len(outcomes)
    lines.append(
        f"selftest: {total - failures}/{total} passed — "
        f"{'PASS' if failures == 0 else 'FAIL'}"
    )
    sys.stdout.write("\n".join(lines) + "\n")
    return 0 if failures == 0 else 1


def _differential_command(args: argparse.Namespace) -> int:
    try:
        path, data = _read_source(args.file)
    except OSError as exc:
        print(f"syslogcanon: I/O error: {exc}", file=sys.stderr)
        return 2

    baseline = frozenset(
        finding.rule_id
        for finding in scan_bytes(
            data,
            path=path,
            mode=args.framing,
            profile="auto",
            max_message_bytes=args.max_message_bytes,
        ).findings
    )
    lines = [VERSION_LINE, "", f"profile differential for {path} (baseline: auto)"]
    for name in sorted(PROFILES):
        result = scan_bytes(
            data,
            path=path,
            mode=args.framing,
            profile=name,
            max_message_bytes=args.max_message_bytes,
        )
        ids = frozenset(finding.rule_id for finding in result.findings)
        added = ", ".join(sorted(ids - baseline)) or "-"
        removed = ", ".join(sorted(baseline - ids)) or "-"
        marker = "" if ids == baseline else "  <-- differs"
        rendered = ", ".join(sorted(ids)) or "-"
        lines.append(
            f"{name:<16} rules=[{rendered}] added=[{added}] removed=[{removed}]{marker}"
        )
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        return _scan_command(args)
    if args.command == "parse":
        return _parse_command(args)
    if args.command == "rules":
        return _rules_command(args)
    if args.command == "explain":
        return _explain_command(args)
    if args.command == "profiles":
        return _profiles_command(args)
    if args.command == "selftest":
        return _selftest_command()
    if args.command == "differential":
        return _differential_command(args)

    parser.error(f"unhandled command: {args.command}")
    return 2  # pragma: no cover - argparse exits first


__all__ = ["main"]
