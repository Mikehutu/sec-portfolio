"""``python -m sec_portfolio.frameworkaudit``: audit pinned framework versions offline."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .advisories import AdvisoryDB, AdvisoryParseError
from .report import VALID_STATES, EmbargoError, audit

EXIT_CLEAN, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.frameworkaudit",
        description="Offline pinned-version advisory audit with embargo publication guard.",
    )
    parser.add_argument("--pins", required=True, help="JSON mapping of pinned package versions")
    parser.add_argument("--advisories", required=True, help="path to local advisory database JSON")
    parser.add_argument(
        "--state",
        choices=VALID_STATES,
        default="fixed",
        help="disclosure lifecycle state controlling publication",
    )
    parser.add_argument("--json", action="store_true", help="emit structured JSON output")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        pins = json.loads(Path(args.pins).read_text(encoding="utf-8"))
        if not isinstance(pins, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in pins.items()
        ):
            raise ValueError("pins JSON must map package names to version strings")
        db = AdvisoryDB.load(Path(args.advisories))
        report = audit(pins, db)
    except (OSError, ValueError, AdvisoryParseError) as exc:
        print(f"frameworkaudit: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        published_text = report.publish(args.state)
    except EmbargoError as exc:
        print(f"frameworkaudit: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        out = report.to_dict()
        out["state"] = args.state
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        print(published_text, end="")
    return EXIT_CLEAN if report.clean else EXIT_FINDINGS


if __name__ == "__main__":
    raise SystemExit(main())
