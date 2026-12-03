"""``python -m sec_portfolio.credmon``: match a local IAM inventory against a synthetic corpus."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .matcher import IamKey, NonSyntheticCorpus, load_corpus, match
from .report import render

EXIT_OK, EXIT_MATCHES, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.credmon",
        description="Synthetic-only k-anonymity credential exposure monitor (notification-only).",
    )
    parser.add_argument("--corpus", required=True, help="path to synthetic corpus JSON")
    parser.add_argument("--inventory", required=True, help="path to IAM inventory JSON")
    parser.add_argument(
        "--candidates", required=True, help="path to JSON list of synthetic candidate strings"
    )
    parser.add_argument("--json", action="store_true", help="emit JSON instead of text report")
    return parser


def _load_inventory(path: Path) -> list[IamKey]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
        raise ValueError("inventory JSON must be a list of objects")
    return [
        IamKey(
            key_id=str(item["key_id"]),
            principal=str(item["principal"]),
            created_at=str(item["created_at"]),
            last_used_at=item.get("last_used_at"),
        )
        for item in raw
    ]


def _load_candidates(path: Path) -> list[str]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(x, str) for x in raw):
        raise ValueError("candidates JSON must be a list of strings")
    return list(raw)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        corpus = load_corpus(Path(args.corpus))
        inventory = _load_inventory(Path(args.inventory))
        candidates = _load_candidates(Path(args.candidates))
        report = match(inventory, corpus, candidates)
    except (OSError, ValueError, KeyError, TypeError, NonSyntheticCorpus) as exc:
        print(f"credmon: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(render(report), end="")
    return EXIT_MATCHES if report.matches else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
