"""``python -m sec_portfolio.ir``: extract IOCs, generate a YARA rule, and map a timeline."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .rules import RuleTooWeak, build_yara, extract_iocs
from .timeline import IncidentEvent, MockIsolationAPI, timeline

EXIT_OK, EXIT_RULE_ERROR, EXIT_IO_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.ir",
        description="Deterministic IOC extraction, YARA rule generation, and NIST timeline.",
    )
    parser.add_argument("--sample", required=True, help="path to sample file (read-only)")
    parser.add_argument("--events", help="optional JSONL file of incident events")
    parser.add_argument(
        "--min-string-len", type=int, default=4, help="minimum string length for YARA strings"
    )
    parser.add_argument(
        "--isolate-host", help="optional host ID to exercise against the mock isolation API"
    )
    return parser


def _load_events(path: Path) -> list[IncidentEvent]:
    events: list[IncidentEvent] = []
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"events line {line_no}: invalid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"events line {line_no}: expected JSON object")
        malicious_val = obj.get("malicious", False)
        if not isinstance(malicious_val, bool):
            raise ValueError(f"events line {line_no}: malicious must be a boolean")
        events.append(
            IncidentEvent(
                timestamp=obj.get("timestamp", ""),
                event_type=obj.get("event_type", ""),
                description=obj.get("description", ""),
                host_id=obj.get("host_id", ""),
                phase=obj.get("phase"),
                malicious=malicious_val,
            )
        )
    return events


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    sample_path = Path(args.sample)
    try:
        raw_bytes = sample_path.read_bytes()
    except OSError as exc:
        print(f"ir: cannot read sample: {exc}", file=sys.stderr)
        return EXIT_IO_ERROR

    sample_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    is_pe = raw_bytes[:2] == b"MZ"
    text = raw_bytes.decode("latin-1")
    iocs = extract_iocs(text)

    try:
        yara_rule = build_yara(iocs, sample_sha256, min_string_len=args.min_string_len, is_pe=is_pe)
    except (RuleTooWeak, ValueError) as exc:
        print(f"ir: {exc}", file=sys.stderr)
        return EXIT_RULE_ERROR

    report: dict[str, object] = {
        "sample_sha256": sample_sha256,
        "is_pe": is_pe,
        "iocs": iocs.to_dict(),
        "yara_rule": yara_rule,
    }

    if args.events:
        try:
            events = _load_events(Path(args.events))
            tl = timeline(events)
        except (OSError, ValueError, TypeError) as exc:
            print(f"ir: events error: {exc}", file=sys.stderr)
            return EXIT_IO_ERROR
        report["timeline"] = tl.to_dict()

    if args.isolate_host is not None:
        token = "mock-session-token"
        api = MockIsolationAPI(token=token)
        try:
            ticket = api.isolate(args.isolate_host, "cli mock containment", auth_token=token)
        except ValueError as exc:
            print(f"ir: isolate error: {exc}", file=sys.stderr)
            return EXIT_IO_ERROR
        report["mock_containment"] = {
            "ticket_id": ticket.ticket_id,
            "host_id": ticket.host_id,
            "already_isolated": ticket.already_isolated,
            "audit_records": len(api.audit_log),
        }

    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
