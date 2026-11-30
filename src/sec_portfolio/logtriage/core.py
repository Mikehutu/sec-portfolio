"""Deterministic C2 beacon triage over a JSONL SIEM/EDR day.

parse_jsonl -> detect_beacons (pure arithmetic, no model) -> triage (one bounded
model batch over residual rare-process candidates). Beacon score per the RITA
reference: 0.5*(1-CV_dt) + 0.3*(1-CV_bytes) + 0.2*duration_bonus, the bonus
ramping to 1 at 30 minutes. When no byte accounting is present the byte term is
withheld, not awarded: absent evidence must not inflate a score.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

BEACON_RULE_ID = "C2-BEACON"
MODEL_RULE_ID = "MODEL-RARE-PROCESS"
DURATION_RAMP_SECONDS = 30 * 60.0
MODEL_MIN_SCORE = 0.5
RARE_MAX_EVENTS = 3
MAX_MODEL_CANDIDATES = 20
KINDS = {
    "ts": float,
    "host": str,
    "process": str,
    "dst_ip": str,
    "dst_port": int,
    "action": str,
    "user": str,
}


class LogParseError(ValueError):
    """A record could not be read. ``field`` names the offending field."""

    def __init__(self, field: str, detail: str, line_no: int | None = None) -> None:
        self.field = field
        self.line_no = line_no
        where = f"line {line_no}: " if line_no is not None else ""
        super().__init__(f"{where}field {field!r}: {detail}")


@dataclass(frozen=True)
class Event:
    """One SIEM/EDR record. ``bytes`` is optional byte accounting."""

    ts: float
    host: str
    process: str
    dst_ip: str
    dst_port: int
    action: str
    user: str
    bytes: int = 0


@dataclass(frozen=True)
class Alert:
    """A deduplicated alert. Model alerts carry no destination tuple."""

    rule_id: str
    host: str
    dst_ip: str | None
    dst_port: int | None
    score: float
    evidence: str


@dataclass(frozen=True)
class BeaconFinding:
    """A destination tuple whose inter-arrival times are suspiciously regular."""

    host: str
    dst_ip: str
    dst_port: int
    hits: int
    cv_dt: float
    cv_bytes: float
    duration_s: float
    score: float
    rule_id: str = BEACON_RULE_ID

    def as_alert(self) -> Alert:
        evidence = (
            f"{self.hits} hits, CV_dt={self.cv_dt:.3f}, CV_bytes={self.cv_bytes:.3f}, "
            f"duration={self.duration_s:.0f}s"
        )
        return Alert(self.rule_id, self.host, self.dst_ip, self.dst_port, self.score, evidence)


@dataclass
class TriageReport:
    alerts: list[Alert] = field(default_factory=list)
    provider_mode: str = "unavailable"
    degraded: bool = True
    suppressed: int = 0
    errors: list[str] = field(default_factory=list)
    degraded_reason: str = ""


class Provider(Protocol):
    name: str

    def complete(self, messages: Sequence[dict], temperature: float = 0.0) -> str: ...


# --------------------------------------------------------------------------- parse


def _value(record: dict[str, Any], name: str, line_no: int) -> Any:
    if name not in record:
        raise LogParseError(name, "missing", line_no)
    value, kind = record[name], KINDS[name]
    if kind is str:
        if not isinstance(value, str) or not value:
            detail = f"expected non-empty string, got {type(value).__name__}"
            raise LogParseError(name, detail, line_no)
        return value
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise LogParseError(name, f"expected number, got {type(value).__name__}", line_no)
    if kind is int and not 1 <= value <= 65535:
        raise LogParseError(name, f"out of range: {value}", line_no)
    return value


def parse_jsonl(path: str | Path) -> list[Event]:
    """Read a JSONL day. Blank lines are skipped; a bad record raises LogParseError."""

    events: list[Event] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line_no, raw in enumerate(handle, start=1):
            if not raw.strip():
                continue
            try:
                record = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise LogParseError("json", f"invalid JSON ({exc.msg})", line_no) from exc
            if not isinstance(record, dict):
                raise LogParseError("record", "expected a JSON object", line_no)
            nbytes = record.get("bytes", 0)
            if isinstance(nbytes, bool) or not isinstance(nbytes, int) or nbytes < 0:
                detail = f"expected non-negative integer, got {nbytes!r}"
                raise LogParseError("bytes", detail, line_no)
            values = {name: _value(record, name, line_no) for name in KINDS}
            events.append(Event(**values, bytes=nbytes))
    return events


# --------------------------------------------------------------------------- beacon


def _cv(values: Sequence[float], *, no_data_is_zero: bool) -> float:
    """Coefficient of variation. A non-positive mean makes the statistic undefined."""

    if len(values) < 2:
        return 0.0
    mean = statistics.fmean(values)
    if mean <= 0:
        return 0.0 if no_data_is_zero else float("inf")
    return statistics.pstdev(values) / mean


def detect_beacons(
    events: Sequence[Event], min_hits: int = 6, max_cv: float = 0.25
) -> list[BeaconFinding]:
    """Flag destination tuples with regular inter-arrival times, best score first."""

    if min_hits < 2:
        raise ValueError("min_hits must be at least 2")
    groups: dict[tuple[str, str, int], list[Event]] = {}
    for item in events:
        groups.setdefault((item.host, item.dst_ip, item.dst_port), []).append(item)

    findings: list[BeaconFinding] = []
    for (host, dst_ip, dst_port), members in groups.items():
        if len(members) < min_hits:
            continue
        ordered = sorted(members, key=lambda e: e.ts)
        intervals = [b.ts - a.ts for a, b in zip(ordered, ordered[1:], strict=False)]
        cv_dt = _cv(intervals, no_data_is_zero=False)
        if cv_dt > max_cv:
            continue
        byte_counts = [e.bytes for e in ordered]
        cv_bytes = _cv(byte_counts, no_data_is_zero=True)
        duration = max(0.0, ordered[-1].ts - ordered[0].ts)
        bytes_term = 0.0 if not any(byte_counts) else 0.3 * (1.0 - cv_bytes)
        bonus = min(1.0, duration / DURATION_RAMP_SECONDS)
        score = 0.5 * (1.0 - cv_dt) + bytes_term + 0.2 * bonus
        findings.append(
            BeaconFinding(
                host,
                dst_ip,
                dst_port,
                len(ordered),
                round(cv_dt, 6),
                round(cv_bytes, 6),
                duration,
                round(max(0.0, min(1.0, score)), 6),
            )
        )
    findings.sort(key=lambda f: (-f.score, f.host, f.dst_ip, f.dst_port))
    return findings


# --------------------------------------------------------------------------- model


def _rare_candidates(
    events: Sequence[Event], findings: Sequence[BeaconFinding]
) -> list[tuple[str, str, int]]:
    """Residual host/process pairs the deterministic detector did not explain."""

    flagged = {(f.host, f.dst_ip, f.dst_port) for f in findings}
    counts: dict[tuple[str, str], int] = {}
    for item in events:
        if (item.host, item.dst_ip, item.dst_port) not in flagged:
            key = (item.host, item.process)
            counts[key] = counts.get(key, 0) + 1
    rare = [(host, process, n) for (host, process), n in counts.items() if n <= RARE_MAX_EVENTS]
    rare.sort(key=lambda item: (item[2], item[0], item[1]))
    return rare[:MAX_MODEL_CANDIDATES]


def _messages(candidates: Sequence[tuple[str, str, int]]) -> list[dict]:
    system = (
        "You are a SOC triage assistant. Score each rare host/process pair for malicious "
        "intent from 0.0 to 1.0 using only the counts given. Reply with JSON only: "
        '{"findings": [{"host": str, "process": str, "score": float, "reason": str}]}'
    )
    payload = [{"host": h, "process": p, "events": n} for h, p, n in candidates]
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": "Candidates:\n" + json.dumps(payload, indent=2)},
    ]


def _parse_model_output(
    raw: str, candidates: Sequence[tuple[str, str, int]]
) -> tuple[list[Alert], list[str]]:
    """Turn model text into typed alerts. Anything unparseable becomes an error."""

    allowed = {(host, process) for host, process, _ in candidates}
    try:
        data = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return [], [f"model output was not valid JSON: {str(raw)[:120]!r}"]
    entries = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(entries, list):
        return [], ["model output had no 'findings' list"]

    alerts: list[Alert] = []
    errors: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append(f"unparseable model finding: {entry!r}")
            continue
        host, process, score = entry.get("host"), entry.get("process"), entry.get("score")
        if not isinstance(host, str) or not isinstance(process, str):
            errors.append(f"unparseable model finding: {entry!r}")
        elif isinstance(score, bool) or not isinstance(score, (int, float)):
            errors.append(f"unparseable model finding: {entry!r}")
        elif (host, process) not in allowed:
            errors.append(f"model finding for a candidate it was not given: {host}/{process}")
        else:
            clamped = max(0.0, min(1.0, float(score)))
            reason = entry.get("reason")
            if clamped >= MODEL_MIN_SCORE:
                text = reason if isinstance(reason, str) and reason else "model scored rare process"
                alerts.append(Alert(MODEL_RULE_ID, host, None, None, round(clamped, 6), text))
    return alerts, errors


# --------------------------------------------------------------------------- triage


def triage(
    events: Sequence[Event], provider: Provider | None = None, noise_budget: int = 5
) -> TriageReport:
    """Run beacons first, then bounded model scoring, then dedupe under the budget."""

    findings = detect_beacons(events)
    alerts = [finding.as_alert() for finding in findings]

    errors: list[str] = []
    if provider is None:
        provider_mode, degraded = "unavailable", True
        degraded_reason = "no provider injected; deterministic detection only"
    else:
        provider_mode = "fake" if getattr(provider, "name", "") == "fake" else "live"
        degraded, degraded_reason = False, ""
        candidates = _rare_candidates(events, findings)
        if candidates:
            try:
                raw = provider.complete(_messages(candidates))
            except Exception as exc:  # any provider failure is the declared degraded mode
                provider_mode, degraded = "unavailable", True
                degraded_reason = f"provider failed: {exc}"
            else:
                model_alerts, parse_errors = _parse_model_output(raw, candidates)
                alerts += model_alerts
                errors += parse_errors

    unique: dict[tuple[str, str, str | None, int | None], Alert] = {}
    for alert in alerts:
        unique.setdefault((alert.host, alert.rule_id, alert.dst_ip, alert.dst_port), alert)
    ordered = sorted(
        unique.values(),
        key=lambda a: (-a.score, a.host, a.rule_id, a.dst_ip or "", a.dst_port or 0),
    )
    kept = ordered[: max(0, noise_budget)]
    return TriageReport(
        alerts=kept,
        provider_mode=provider_mode,
        degraded=degraded,
        suppressed=len(ordered) - len(kept),
        errors=errors,
        degraded_reason=degraded_reason,
    )
