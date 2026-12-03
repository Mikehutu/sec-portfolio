"""``python -m sec_portfolio.fuzz``: run the black-box mutator and minimise the first crash."""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections.abc import Sequence

from ..llm import Provider, provider_from_env
from .engine import DEFAULT_SEEDS, crashes, ddmin, fuzz

EXIT_CRASH, EXIT_NO_CRASH, EXIT_USAGE = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.fuzz",
        description="Black-box mutation fuzzing of the bundled synthetic frame decoder.",
    )
    parser.add_argument("--iterations", type=int, default=5000, help="mutation iterations")
    parser.add_argument(
        "--seed", type=int, default=1, help="RNG seed; the same seed reproduces the run exactly"
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="also ask the configured model endpoint for edge-case inputs",
    )
    return parser


def main(argv: Sequence[str] | None = None, provider: Provider | None = None) -> int:
    """Run the CLI; ``provider`` is injectable so tests never touch the network."""
    args = build_parser().parse_args(argv)
    if args.iterations < 0:
        print("fuzz: --iterations must be non-negative", file=sys.stderr)
        return EXIT_USAGE
    if provider is None and args.live:
        provider = provider_from_env()
    run = fuzz(DEFAULT_SEEDS, args.iterations, provider=provider, rng=random.Random(args.seed))
    report = {
        "iterations": run.iterations,
        "crashes": [
            {
                "iteration": record.iteration,
                "stage": record.stage,
                "len": len(record.data),
                "hex": record.data.hex(),
            }
            for record in run.crashes
        ],
        "llm_proposals": run.llm_proposals,
        "llm_parse_failures": run.llm_parse_failures,
        "invalid_inputs": run.invalid_inputs,
        "provider_mode": "live" if args.live else "unavailable",
        "minimized": None,
    }
    if run.crashes:
        first = min(run.crashes, key=lambda record: record.iteration)
        reduced = ddmin(first.data, crashes)
        report["minimized"] = {"len": len(reduced), "hex": reduced.hex()}
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_CRASH if run.crashes else EXIT_NO_CRASH


if __name__ == "__main__":
    raise SystemExit(main())
