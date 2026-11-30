"""Log triage: deterministic C2 beacon detection plus bounded model scoring.

The beacon decision is arithmetic; an injected model only scores residual rare-process
candidates, and its absence is a declared degraded mode.

    python -m sec_portfolio.logtriage --input day.jsonl --out report.json
"""

from __future__ import annotations

from .core import (
    BEACON_RULE_ID,
    MODEL_RULE_ID,
    Alert,
    BeaconFinding,
    Event,
    LogParseError,
    TriageReport,
    detect_beacons,
    parse_jsonl,
    triage,
)

__all__ = [
    "BEACON_RULE_ID",
    "MODEL_RULE_ID",
    "Alert",
    "BeaconFinding",
    "Event",
    "LogParseError",
    "TriageReport",
    "detect_beacons",
    "parse_jsonl",
    "triage",
]
