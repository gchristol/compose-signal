"""Command-line interface. No input values are echoed to stdout or stderr."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import __version__
from .model import Finding, Report
from .parser import InputError, load_path
from .rules import RULES, TRUST
from .scan import scan


def _invalid_report(message: str, line: int | None = None) -> Report:
    report = Report(complete=False)
    report.findings.append(Finding(
        "CS000", "error", None, line, "Input could not be analyzed", message,
        "Review the explicitly selected file or reduce it to a safe, supported, single-document Compose example.",
        TRUST,
    ))
    return report


def _location(service: int | None, line: int | None) -> str:
    label = f"service #{service}" if service is not None else "document"
    return f"{label}, line {line}" if line is not None else label


def render_text(report: Report) -> str:
    counts = report.summary()
    lines = [
        f"ComposeSignal {__version__} | explicit-file-only",
        f"Services: {report.service_count} | Errors: {counts['error']} | Warnings: {counts['warning']} | Info: {counts['info']}",
        "Coverage: supported checks on the explicit file only; not runtime validation."
        if report.complete else "Coverage: INCOMPLETE. Do not treat this report as a pass.",
        "Privacy: raw input values and service names are omitted.",
        "",
    ]
    if not report.findings:
        lines.append("No findings in the supported checks. This is not a security guarantee.")
    for f in report.ordered_findings():
        location = _location(f.service_index, f.line)
        if f.related_service_index is not None:
            location += " -> " + _location(f.related_service_index, f.related_line)
        lines.extend([
            f"[{f.severity.upper()}] {f.rule_id} {f.title} ({location})",
            f"  {f.detail}",
            f"  Suggestion: {f.suggestion}",
            f"  Reference: {f.reference}",
            "",
        ])
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="compose-signal",
        description="Privacy-first static diagnostics for one explicit Docker Compose YAML file.",
        epilog="Exit codes: 0 below threshold, 1 findings reach threshold, 2 invalid or incomplete analysis.",
    )
    parser.add_argument("file", type=Path, nargs="?", help="Explicit UTF-8 Compose YAML file (no automatic discovery).")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=("error", "warning", "info", "none"), default="error")
    parser.add_argument("--explain", choices=sorted(RULES), help="Explain a rule without reading a file.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if args.explain:
        if args.file is not None:
            parser.error("--explain does not accept an input file")
        rule = RULES[args.explain]
        if args.format == "json":
            from dataclasses import asdict
            print(json.dumps({"rule_id": args.explain, **asdict(rule)}, ensure_ascii=True, indent=2))
        else:
            print(f"{args.explain} [{rule.severity.upper()}] {rule.title}\n{rule.detail}\nSuggestion: {rule.suggestion}\nReference: {rule.reference}")
        return 0
    if args.file is None:
        parser.error("an explicit input file is required")

    try:
        report = scan(load_path(args.file))
    except InputError as exc:
        report = _invalid_report(exc.message, exc.line)
    except Exception:
        # Never print exception text: a tokenizer or unforeseen malformed shape
        # might include raw YAML. The internal API still raises for developers.
        report = _invalid_report("Analysis encountered an internal error; use a synthetic reproduction when reporting it.")

    if args.format == "json":
        print(json.dumps(report.as_dict(), ensure_ascii=True, indent=2))
    else:
        print(render_text(report), end="")
    return report.exit_code(args.fail_on)
