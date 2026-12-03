"""NIST SP 800-61r3 incident timeline mapping and mock endpoint isolation API."""

from __future__ import annotations

import hmac
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

NIST_PHASES: tuple[str, ...] = (
    "detection",
    "analysis",
    "containment",
    "eradication",
    "recovery",
)

_EVENT_PHASE_MAP: dict[str, str] = {
    "alert": "detection",
    "beacon": "detection",
    "detection": "detection",
    "initial_access": "detection",
    "malicious_exec": "detection",
    "triage": "analysis",
    "analysis": "analysis",
    "ioc_extract": "analysis",
    "yara_match": "analysis",
    "isolate": "containment",
    "containment": "containment",
    "block_ip": "containment",
    "quarantine": "containment",
    "eradication": "eradication",
    "remove_artifact": "eradication",
    "patch": "eradication",
    "recovery": "recovery",
    "restore": "recovery",
    "verify_clean": "recovery",
}


class AuthorizationError(PermissionError):
    """Raised when a containment call does not carry a valid authorisation token."""


@dataclass(frozen=True)
class IncidentEvent:
    """Raw incident event prior to sorting and NIST phase mapping."""

    timestamp: str | datetime
    event_type: str
    description: str
    host_id: str = ""
    phase: str | None = None
    malicious: bool = False


@dataclass(frozen=True)
class TimelineEntry:
    """Normalised, phase-mapped event in a chronological incident timeline."""

    timestamp: str
    phase: str
    event_type: str
    description: str
    host_id: str
    malicious: bool


@dataclass(frozen=True)
class Timeline:
    """Chronological NIST-mapped incident timeline with computed dwell time."""

    entries: list[TimelineEntry]
    dwell_seconds: float | None

    def to_dict(self) -> dict[str, object]:
        return {
            "dwell_seconds": self.dwell_seconds,
            "entries": [
                {
                    "timestamp": entry.timestamp,
                    "phase": entry.phase,
                    "event_type": entry.event_type,
                    "description": entry.description,
                    "host_id": entry.host_id,
                    "malicious": entry.malicious,
                }
                for entry in self.entries
            ],
        }


def _parse_timestamp(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        raw = value.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise ValueError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    else:
        raise ValueError("event timestamp is required and cannot be empty")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _resolve_phase(event: IncidentEvent) -> str:
    if event.phase is not None:
        if not isinstance(event.phase, str):
            raise ValueError(f"phase must be a string, got {type(event.phase).__name__}")
        normalised = event.phase.strip().lower()
        if normalised not in NIST_PHASES:
            raise ValueError(f"unknown NIST phase {event.phase!r}; expected one of {NIST_PHASES}")
        return normalised
    if not isinstance(event.event_type, str):
        raise ValueError(f"event_type must be a string, got {type(event.event_type).__name__}")
    key = event.event_type.strip().lower()
    if key in _EVENT_PHASE_MAP:
        return _EVENT_PHASE_MAP[key]
    raise ValueError(
        f"cannot map event_type {event.event_type!r} to a NIST phase; specify phase explicitly"
    )


def timeline(events: Sequence[IncidentEvent]) -> Timeline:
    """Sort ``events`` by timestamp, map to NIST phases, and compute dwell time.

    ``dwell_seconds`` is the elapsed seconds from the first malicious event (falling
    back to the first ``detection`` event if no event is flagged ``malicious=True``)
    to the first ``containment`` event, or ``None`` if either anchor is absent.
    """
    parsed: list[tuple[datetime, int, IncidentEvent, str]] = []
    for idx, event in enumerate(events):
        if not isinstance(event.description, str):
            raise ValueError(f"event {idx}: description must be a string")
        if not isinstance(event.host_id, str):
            raise ValueError(f"event {idx}: host_id must be a string")
        if not isinstance(event.malicious, bool):
            raise ValueError(f"event {idx}: malicious must be a boolean")
        ts = _parse_timestamp(event.timestamp)
        phase = _resolve_phase(event)
        parsed.append((ts, idx, event, phase))

    parsed.sort(key=lambda item: (item[0], item[1]))

    entries: list[TimelineEntry] = []
    first_malicious_ts: datetime | None = None
    first_detection_ts: datetime | None = None
    first_containment_ts: datetime | None = None

    for ts, _, event, phase in parsed:
        if event.malicious and first_malicious_ts is None:
            first_malicious_ts = ts
        if phase == "detection" and first_detection_ts is None:
            first_detection_ts = ts
        if phase == "containment" and first_containment_ts is None:
            first_containment_ts = ts
        entries.append(
            TimelineEntry(
                timestamp=ts.isoformat().replace("+00:00", "Z"),
                phase=phase,
                event_type=event.event_type,
                description=event.description,
                host_id=event.host_id,
                malicious=event.malicious,
            )
        )

    anchor = first_malicious_ts if first_malicious_ts is not None else first_detection_ts
    dwell_seconds: float | None = None
    if anchor is not None and first_containment_ts is not None:
        dwell_seconds = (first_containment_ts - anchor).total_seconds()

    return Timeline(entries=entries, dwell_seconds=dwell_seconds)


@dataclass(frozen=True)
class IsolationTicket:
    """Ticket returned by :class:`MockIsolationAPI` on an accepted isolation call."""

    ticket_id: str
    host_id: str
    reason: str
    isolated_at: str
    already_isolated: bool = False


@dataclass(frozen=True)
class IsolationAuditRecord:
    """One audit record written for each accepted isolation call."""

    timestamp: str
    host_id: str
    reason: str
    ticket_id: str
    action: str


@dataclass
class MockIsolationAPI:
    """Mock endpoint-isolation interface enforcing auth, idempotency, and audit.

    This mock never performs network calls or touches any real EDR.
    """

    token: str
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    _isolated: dict[str, IsolationTicket] = field(default_factory=dict, init=False, repr=False)
    audit_log: list[IsolationAuditRecord] = field(default_factory=list, init=False)
    _counter: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or not self.token:
            raise ValueError("MockIsolationAPI requires a non-empty authorisation token")

    def is_isolated(self, host_id: str) -> bool:
        return isinstance(host_id, str) and host_id.strip() in self._isolated

    def isolate(self, host_id: str, reason: str, auth_token: str) -> IsolationTicket:
        """Isolate ``host_id`` idempotently after validating ``auth_token``."""
        if not isinstance(auth_token, str):
            raise AuthorizationError("invalid containment authorisation token")
        try:
            ok = hmac.compare_digest(auth_token.encode("utf-8"), self.token.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise AuthorizationError("invalid containment authorisation token") from exc
        if not ok:
            raise AuthorizationError("invalid containment authorisation token")
        if not isinstance(host_id, str) or not host_id.strip():
            raise ValueError("host_id must be a non-empty string")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason must be a non-empty string")

        host_key = host_id.strip()
        now_dt = self.now()
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=UTC)
        ts = now_dt.astimezone(UTC).isoformat().replace("+00:00", "Z")
        existing = self._isolated.get(host_key)
        if existing is not None:
            ticket = IsolationTicket(
                ticket_id=existing.ticket_id,
                host_id=existing.host_id,
                reason=existing.reason,
                isolated_at=existing.isolated_at,
                already_isolated=True,
            )
            self.audit_log.append(
                IsolationAuditRecord(
                    timestamp=ts,
                    host_id=host_key,
                    reason=reason.strip(),
                    ticket_id=existing.ticket_id,
                    action="already_isolated",
                )
            )
            return ticket

        self._counter += 1
        ticket_id = f"ISO-{self._counter:04d}"
        ticket = IsolationTicket(
            ticket_id=ticket_id,
            host_id=host_key,
            reason=reason.strip(),
            isolated_at=ts,
            already_isolated=False,
        )
        self._isolated[host_key] = ticket
        self.audit_log.append(
            IsolationAuditRecord(
                timestamp=ts,
                host_id=host_key,
                reason=reason.strip(),
                ticket_id=ticket_id,
                action="isolated",
            )
        )
        return ticket
