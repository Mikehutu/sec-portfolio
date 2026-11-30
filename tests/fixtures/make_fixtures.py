"""Deterministic fixture generator for the logtriage slice.

Run from the worktree root::

    python3 tests/fixtures/make_fixtures.py

Writes two synthetic JSONL days (committed, no randomness, documentation-range
addresses only):

* ``beacon_day.jsonl`` - one 60 s C2 beacon with at most 2 s jitter, plus
  irregular background traffic on other hosts. Every fire time is within 2 s
  of the 60 s grid, and the offsets change slowly enough that consecutive
  inter-arrival times also stay inside 60 +/- 2 s, so the plan's jitter bound
  holds under either reading.
* ``benign_day.jsonl`` - irregular browsing/DNS traffic with no fixed period;
  every process appears often enough that no rare-process candidate survives.
"""

from __future__ import annotations

import json
from pathlib import Path

BASE = 1796083200.0  # 2026-12-01T00:00:00Z
JITTER = [0, 1, 2, 0, -1, -2, -1, 1, 2, 0, -1, -2, 0, 1]
HERE = Path(__file__).resolve().parent


def rec(ts, host, process, dst_ip, dst_port, nbytes, action="allowed", user="CORP\\jdoe"):
    return {
        "ts": float(ts),
        "host": host,
        "process": process,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "action": action,
        "user": user,
        "bytes": nbytes,
    }


def timeline(start, gaps):
    """Yield epoch timestamps from cumulative gaps."""
    ts = start
    for gap in gaps:
        ts += gap
        yield ts


def beacon_day():
    events = []
    for k, off in enumerate(JITTER):
        events.append(
            rec(
                BASE + 3600 + 60 * k + off,
                "ws-01",
                "svchost.exe",
                "203.0.113.77",
                443,
                512 + 2 * off,
            )
        )
    # Background: no group reaches six hits with a low coefficient of variation.
    for k, ts in enumerate(timeline(BASE + 1800, [0, 7, 240, 31, 900])):
        events.append(rec(ts, "ws-02", "chrome.exe", "198.51.100.10", 443, 4096 + k))
    for k, ts in enumerate(timeline(BASE + 5400, [0, 3, 55, 1200])):
        events.append(rec(ts, "ws-03", "dns.exe", "192.0.2.9", 53, 96 + k))
    for k, ts in enumerate(timeline(BASE + 7200, [0, 610, 45, 2000])):
        events.append(rec(ts, "ws-04", "backup.exe", "192.0.2.20", 22, 2048 + k))
    events.sort(key=lambda e: e["ts"])
    return events


def benign_day():
    events = []
    for k, ts in enumerate(timeline(BASE + 600, [0, 5, 610, 35, 1210, 90, 2400, 20, 900])):
        events.append(rec(ts, "ws-02", "chrome.exe", "198.51.100.10", 443, 4096 + 17 * k))
    for k, ts in enumerate(timeline(BASE + 2400, [0, 45, 30, 600, 25, 300, 20])):
        events.append(rec(ts, "ws-02", "teams.exe", "198.51.100.22", 443, 1800 + 11 * k))
    for k, ts in enumerate(timeline(BASE + 900, [0, 1, 2, 1, 3, 2, 1, 2])):
        events.append(rec(ts, "ws-03", "dns.exe", "192.0.2.9", 53, 96 + k))
    for k, ts in enumerate(timeline(BASE + 3000, [0, 400, 30, 1500, 90])):
        events.append(rec(ts, "ws-04", "curl.exe", "203.0.113.50", 80, 700 + 5 * k))
    events.sort(key=lambda e: e["ts"])
    return events


def write(path, events):
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True) + "\n")
    return len(events)


def main():
    beacon = write(HERE / "beacon_day.jsonl", beacon_day())
    benign = write(HERE / "benign_day.jsonl", benign_day())
    print(f"beacon_day.jsonl: {beacon} events")
    print(f"benign_day.jsonl: {benign} events")


if __name__ == "__main__":
    main()
