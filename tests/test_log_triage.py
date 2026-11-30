"""Tests for sec_portfolio.logtriage (slice s01-log-triage).

Covers the slice acceptance criteria:
  AC1 beacon fixture -> exactly one C2-BEACON alert
  AC2 benign fixture -> zero alerts at noise_budget=5
  AC3 raising provider -> declared degraded mode, CLI still exits 0
  AC4 malformed record -> LogParseError naming the field
  AC5 full module suite

All tests run offline: the socket guard in conftest.py blocks network and the
model provider is injected, never built from the environment.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sec_portfolio.llm import FakeProvider, ProviderError
from sec_portfolio.logtriage import (
    BEACON_RULE_ID,
    MODEL_RULE_ID,
    Event,
    LogParseError,
    detect_beacons,
    parse_jsonl,
    triage,
)
from sec_portfolio.logtriage.cli import main

FIXTURES = Path(__file__).resolve().parent / "fixtures"
BEACON_DAY = FIXTURES / "beacon_day.jsonl"
BENIGN_DAY = FIXTURES / "benign_day.jsonl"
BASE = 1796083200.0


def event(ts, host="ws-01", process="chrome.exe", dst_ip="198.51.100.10", dst_port=443, nbytes=512):
    return Event(
        ts=ts,
        host=host,
        process=process,
        dst_ip=dst_ip,
        dst_port=dst_port,
        action="allowed",
        user="CORP\\jdoe",
        bytes=nbytes,
    )


def record(
    ts, host="ws-01", process="chrome.exe", dst_ip="198.51.100.10", dst_port=443, nbytes=512
):
    return {
        "ts": float(ts),
        "host": host,
        "process": process,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "action": "allowed",
        "user": "CORP\\jdoe",
        "bytes": nbytes,
    }


def write_jsonl(path, records):
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    return path


def rare_day(path):
    """Two events from a single rare process: one bounded model candidate."""
    records = [
        record(
            BASE, host="ws-09", process="weird.exe", dst_ip="192.0.2.50", dst_port=4444, nbytes=120
        ),
        record(
            BASE + 60,
            host="ws-09",
            process="weird.exe",
            dst_ip="192.0.2.50",
            dst_port=4444,
            nbytes=120,
        ),
    ]
    return write_jsonl(path, records)


class RaisingProvider:
    """Provider that fails the way an unreachable endpoint does."""

    name = "raising"

    def complete(self, messages, temperature=0.0):
        raise ProviderError("endpoint unreachable")


# --------------------------------------------------------------------------- parse


def test_parse_reads_the_beacon_day():
    events = parse_jsonl(BEACON_DAY)
    assert len(events) == 27
    assert sum(1 for e in events if e.dst_ip == "203.0.113.77") == 14
    assert all(isinstance(e.ts, float) for e in events)


def test_parse_missing_field_names_the_field(tmp_path):
    path = write_jsonl(tmp_path / "bad.jsonl", [{"ts": 1.0, "host": "ws-01"}])
    with pytest.raises(LogParseError) as excinfo:
        parse_jsonl(path)
    assert excinfo.value.field == "process"
    assert "process" in str(excinfo.value)


def test_parse_invalid_json_names_the_json_field(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"ts": 1.0, "host": \n', encoding="utf-8")
    with pytest.raises(LogParseError) as excinfo:
        parse_jsonl(path)
    assert excinfo.value.field == "json"


def test_parse_wrong_port_type_names_dst_port(tmp_path):
    bad = record(BASE)
    bad["dst_port"] = "443"
    path = write_jsonl(tmp_path / "bad.jsonl", [bad])
    with pytest.raises(LogParseError) as excinfo:
        parse_jsonl(path)
    assert excinfo.value.field == "dst_port"


# --------------------------------------------------------------------------- beacon


def test_beacon_planted_beacon_found():
    report = triage(parse_jsonl(BEACON_DAY), provider=None)
    assert report.provider_mode == "unavailable"
    assert report.degraded is True
    assert report.errors == []
    assert len(report.alerts) == 1
    alert = report.alerts[0]
    assert alert.rule_id == BEACON_RULE_ID
    assert (alert.host, alert.dst_ip, alert.dst_port) == ("ws-01", "203.0.113.77", 443)
    assert 0.0 <= alert.score <= 1.0


def test_beacon_detector_scores_the_regular_flow():
    findings = detect_beacons(parse_jsonl(BEACON_DAY))
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == BEACON_RULE_ID
    assert finding.hits == 14
    assert finding.cv_dt <= 0.25
    assert 0.0 <= finding.score <= 1.0
    assert finding.score > 0.5


def test_beacon_min_hits_gate_ignores_short_groups():
    # Five perfectly regular hits is below the default min_hits=6.
    events = [
        event(1000.0 + 60 * k, host="ws-07", dst_ip="203.0.113.9", dst_port=443) for k in range(5)
    ]
    assert detect_beacons(events) == []
    assert len(detect_beacons(events, min_hits=5)) == 1


def test_fixture_beacon_jitter_stays_within_two_seconds():
    """Plan constraint: the planted beacon fires every 60 s with at most 2 s jitter.

    Checked under both readings -- fire times within 2 s of the 60 s grid, and
    consecutive inter-arrival times within 60 +/- 2 s -- so the fixture cannot
    drift out of the declared bound unnoticed.
    """
    beacon = sorted(
        (e for e in parse_jsonl(BEACON_DAY) if e.dst_ip == "203.0.113.77"),
        key=lambda e: e.ts,
    )
    assert len(beacon) >= 6
    intervals = [b.ts - a.ts for a, b in zip(beacon, beacon[1:], strict=False)]
    assert max(abs(gap - 60.0) for gap in intervals) <= 2.0
    grid = beacon[0].ts
    assert max(abs(e.ts - (grid + 60.0 * k)) for k, e in enumerate(beacon)) <= 2.0


# --------------------------------------------------------------------------- benign


def test_benign_day_is_clean():
    events = parse_jsonl(BENIGN_DAY)
    assert detect_beacons(events) == []
    report = triage(events, provider=None, noise_budget=5)
    assert report.alerts == []
    assert report.suppressed == 0
    assert report.errors == []


def test_benign_day_makes_no_model_call():
    provider = FakeProvider(responses=[])
    report = triage(parse_jsonl(BENIGN_DAY), provider=provider)
    assert report.alerts == []
    assert provider.calls == []
    assert report.provider_mode == "fake"
    assert report.degraded is False


# --------------------------------------------------------------------------- degraded


def test_degraded_when_provider_raises(tmp_path):
    report = triage(parse_jsonl(rare_day(tmp_path / "day.jsonl")), provider=RaisingProvider())
    assert report.provider_mode == "unavailable"
    assert report.degraded is True
    assert report.errors == []
    assert "endpoint unreachable" in report.degraded_reason


def test_degraded_run_keeps_cli_exit_zero(tmp_path):
    input_path = rare_day(tmp_path / "day.jsonl")
    out = tmp_path / "report.json"
    code = main(["--input", str(input_path), "--out", str(out)], provider=RaisingProvider())
    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["provider_mode"] == "unavailable"
    assert payload["degraded"] is True
    assert payload["errors"] == []


# --------------------------------------------------------------------------- model


def test_model_scores_rare_process_in_one_batch(tmp_path):
    provider = FakeProvider(
        responses=[
            json.dumps(
                {
                    "findings": [
                        {
                            "host": "ws-09",
                            "process": "weird.exe",
                            "score": 0.91,
                            "reason": "unsigned binary with no parent process",
                        }
                    ]
                }
            )
        ]
    )
    report = triage(parse_jsonl(rare_day(tmp_path / "day.jsonl")), provider=provider)
    assert report.provider_mode == "fake"
    assert report.degraded is False
    assert report.errors == []
    assert len(provider.calls) == 1
    assert "weird.exe" in provider.calls[0][-1]["content"]
    assert [a.rule_id for a in report.alerts] == [MODEL_RULE_ID]
    assert report.alerts[0].score == pytest.approx(0.91)


def test_unparseable_model_output_is_an_error_and_cli_exits_one(tmp_path):
    input_path = rare_day(tmp_path / "day.jsonl")
    out = tmp_path / "report.json"
    provider = FakeProvider(responses=["I think this host looks suspicious."])
    code = main(["--input", str(input_path), "--out", str(out)], provider=provider)
    assert code == 1
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["errors"]
    assert payload["provider_mode"] == "fake"


def test_noise_budget_caps_alerts_and_reports_suppressed():
    events = []
    for k in range(6):
        events.append(event(1000.0 + 60 * k, host="h-a", process="a.exe", dst_ip="203.0.113.1"))
        events.append(
            event(
                1000.0 + 45 * k,
                host="h-b",
                process="b.exe",
                dst_ip="203.0.113.2",
                dst_port=8443,
            )
        )
    for i in range(6):
        for k in range(2):
            events.append(
                event(
                    5000.0 + 300 * k,
                    host=f"r-{i}",
                    process="rare.exe",
                    dst_ip="192.0.2.60",
                    dst_port=4444,
                )
            )
    findings = [
        {"host": f"r-{i}", "process": "rare.exe", "score": 0.8, "reason": "rare"} for i in range(6)
    ]
    provider = FakeProvider(responses=[json.dumps({"findings": findings})])

    report = triage(events, provider=provider, noise_budget=5)
    assert len(report.alerts) == 5
    assert report.suppressed == 3
    keys = {(a.host, a.rule_id, a.dst_ip, a.dst_port) for a in report.alerts}
    assert len(keys) == 5


# --------------------------------------------------------------------------- size


def test_core_module_source_stays_under_300_lines():
    """Plan constraint: the module stays under 300 lines of source, tests excluded.

    Declared counting convention (the plan does not define one): "the module" is
    ``core.py``, the single file that implements the whole contract
    (parse_jsonl -> detect_beacons -> triage). ``cli.py``, ``__init__.py`` and
    ``__main__.py`` are packaging around it and are not part of that count; the package
    totals are reported in the package README so the number is never hidden.
    """

    package = Path(__file__).resolve().parent.parent / "src" / "sec_portfolio" / "logtriage"
    core = package / "core.py"
    physical = len(core.read_text(encoding="utf-8").splitlines())
    non_blank = sum(1 for line in core.read_text(encoding="utf-8").splitlines() if line.strip())
    assert physical < 300, f"core.py is {physical} physical lines (limit 300)"
    assert non_blank < 300, f"core.py is {non_blank} non-blank lines (limit 300)"


# --------------------------------------------------------------------------- cli


def test_cli_writes_report_and_exits_zero(tmp_path):
    out = tmp_path / "report.json"
    code = main(["--input", str(BEACON_DAY), "--out", str(out)])
    assert code == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["provider_mode"] == "unavailable"
    assert payload["degraded"] is True
    assert len(payload["alerts"]) == 1
    assert payload["alerts"][0]["rule_id"] == BEACON_RULE_ID
    assert payload["suppressed"] == 0
    assert payload["events_ingested"] == 27


def test_cli_parse_error_exits_two(tmp_path):
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json}\n", encoding="utf-8")
    assert main(["--input", str(bad), "--out", str(tmp_path / "out.json")]) == 2
