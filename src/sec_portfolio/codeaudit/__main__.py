"""Command line entry point for the code audit.

    python -m sec_portfolio.codeaudit module.py --declared pydantic,requests
    python -m sec_portfolio.codeaudit module.py --sbom

Exit codes: 0 clean, 1 findings present, 2 the file could not be read.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

from .astscan import AuditReport, audit_source
from .sbom import to_cyclonedx

__version__ = "0.1.0"


def _names(values: Sequence[str] | None) -> list[str]:
    names: list[str] = []
    for value in values or ():
        names.extend(part.strip() for part in value.split(",") if part.strip())
    return names


def _report_payload(report: AuditReport, path: Path) -> dict:
    return {
        "path": str(path),
        "clean": report.clean,
        "findings": [
            {
                "rule_id": finding.rule_id,
                "severity": finding.severity,
                "path": finding.path,
                "line": finding.line,
                "message": finding.message,
            }
            for finding in report.findings
        ],
        "imports": [
            {
                "module": record.module,
                "classification": record.classification,
                "line": record.line,
            }
            for record in report.imports
        ],
    }


def _print_text(report: AuditReport, path: Path) -> None:
    print(f"codeaudit {__version__} - {path}")
    print(f"clean: {'yes' if report.clean else 'no'}")
    print(f"findings: {len(report.findings)}")
    for finding in report.findings:
        print(f"  {finding.rule_id}  {finding.severity}  line {finding.line}  {finding.message}")
    print(f"imports: {len(report.imports)}")
    for record in report.imports:
        print(f"  {record.classification:<12} {record.module} (line {record.line})")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.codeaudit",
        description="Audit AI-generated Python for import provenance and dangerous calls.",
    )
    parser.add_argument("path", type=Path, help="Python file to audit")
    parser.add_argument(
        "--declared",
        action="append",
        metavar="NAME[,NAME]",
        help="declared dependency; repeatable and comma-separated",
    )
    parser.add_argument(
        "--allowlist",
        action="append",
        metavar="NAME[,NAME]",
        help="reviewed package that is neither declared nor stdlib",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--sbom",
        action="store_true",
        help="print a CycloneDX-shaped AI-SBOM instead of the report",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        report = audit_source(
            args.path,
            _names(args.declared),
            frozenset(_names(args.allowlist)),
        )
    except (OSError, SyntaxError, UnicodeDecodeError, RecursionError) as error:
        print(f"codeaudit: cannot read {args.path}: {error}")
        return 2

    if args.sbom:
        print(json.dumps(to_cyclonedx(report, __version__), indent=2))
    elif args.json:
        print(json.dumps(_report_payload(report, args.path), indent=2))
    else:
        _print_text(report, args.path)

    return 0 if report.clean else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
