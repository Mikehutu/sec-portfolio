"""Command line entry point: ``python -m sec_portfolio.logtriage``."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path

from ..llm import Provider, provider_from_env
from .core import LogParseError, parse_jsonl, triage

EXIT_OK, EXIT_REPORT_ERRORS, EXIT_INPUT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.logtriage",
        description="Detect periodic C2 beacons in a JSONL day and score residual candidates.",
    )
    parser.add_argument("--input", required=True, type=Path, help="JSONL day to triage")
    parser.add_argument("--out", required=True, type=Path, help="JSON report destination")
    parser.add_argument("--noise-budget", type=int, default=5, help="max alerts emitted")
    parser.add_argument(
        "--live",
        action="store_true",
        help="score residual candidates with the configured "
        "model endpoint (default: degraded, deterministic only)",
    )
    return parser


def main(argv: Sequence[str] | None = None, provider: Provider | None = None) -> int:
    """Run the CLI; ``provider`` is injectable so tests never touch the network."""
    args = build_parser().parse_args(argv)
    try:
        events = parse_jsonl(args.input)
    except (LogParseError, OSError) as exc:
        print(f"logtriage: cannot read {args.input}: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    if provider is None and args.live:
        provider = provider_from_env()
    report = triage(events, provider=provider, noise_budget=args.noise_budget)
    payload = asdict(report)
    payload["input"] = str(args.input)
    payload["events_ingested"] = len(events)
    payload["noise_budget"] = args.noise_budget
    try:
        args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"logtriage: cannot write {args.out}: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    return EXIT_REPORT_ERRORS if report.errors else EXIT_OK


if __name__ == "__main__":  # pragma: no cover - exercised through __main__
    raise SystemExit(main())
