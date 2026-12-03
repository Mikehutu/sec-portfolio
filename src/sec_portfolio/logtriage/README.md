# logtriage

> **In Plain English (ELI5):** Normal computer traffic is messy and random—like people walking through a mall. Malware "phoning home" to an attacker ticks like a metronome every 60 seconds. `logtriage` reads a day of server logs, uses simple math to spot that steady heartbeat without needing AI, and optionally asks an LLM to check leftover rare programs.

Deterministic C2 beacon detection over a JSONL SIEM/EDR day, with a model used only on
residual candidates. Runs with no model and no network, and says so in its output.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.logtriage \
    --input day.jsonl --out report.json
```

Exit codes: `0` clean run, `1` the report carries `errors` (unparseable model output),
`2` the input could not be read. Provider unavailability is **not** an error: it is the
declared degraded mode.

Flags: `--noise-budget N` (default 5) caps emitted alerts; `--live` scores residual
candidates against the configured model endpoint (`SEC_PORTFOLIO_BASE_URL`,
`SEC_PORTFOLIO_MODEL`, `SEC_PORTFOLIO_API_KEY`). Without `--live` the report says
`provider_mode: unavailable` and `degraded: true`.

## Input

One JSON object per line:

```json
{"ts": 1796083200.0, "host": "ws-01", "process": "chrome.exe", "dst_ip": "198.51.100.10",
 "dst_port": 443, "action": "allowed", "user": "CORP\\jdoe", "bytes": 4096}
```

`ts` is epoch seconds; `bytes` is optional byte accounting. A malformed record raises
`LogParseError` whose `field` attribute names the offending field (`json` for a line that
is not JSON, `record` for a non-object).

## What it detects

Events are grouped by `(host, dst_ip, dst_port)`. A group with at least `min_hits=6` events
whose inter-arrival coefficient of variation is at or below `max_cv=0.25` is flagged as
`C2-BEACON`. The score is a composite, so a reviewer can see why:

```
score = 0.5 * (1 - CV_dt) + 0.3 * (1 - CV_bytes) + 0.2 * duration_bonus
```

`duration_bonus` ramps linearly from 0 to 1 over 30 minutes. When the log carries no byte
accounting at all, the byte term is withheld rather than awarded.

## Model stage

Only residual rare-process candidates — host/process pairs with at most 3 events, beacon
groups excluded, capped at 20 — are sent to the provider, in one batch. Findings must be
JSON (`{"findings": [{host, process, score, reason}]}`); anything unparseable, or naming a
candidate it was not given, becomes an entry in `errors`. Scores below 0.5 are dropped.

## Noise budget

Alerts are deduplicated by `(host, rule_id, dst_ip, dst_port)`, sorted by score, and capped
at `noise_budget`. The number dropped is always reported as `suppressed`; the cap never
hides alerts silently.

## What this proves

- On the committed fixture, the detector finds exactly one planted 60-second beacon
  (`CV_dt = 0.023`, 14 hits, score 0.874) and produces zero alerts on the benign day.
- The fixture's declared jitter bound holds: every fire time is within 2 s of the 60 s grid
  and every inter-arrival is within 60 +/- 2 s, enforced by
  `test_fixture_beacon_jitter_stays_within_two_seconds`.
- A failing or absent provider produces `provider_mode: unavailable`, `degraded: true`, and
  still exits 0.
- The scoring formula and thresholds are traceable to the RITA reference
  (docs/research/s01-log-triage.md).

## Size

The plan caps the module at 300 lines of source, tests excluded, without defining a counting
convention. This package declares one: **the module is `core.py`**, the single file that
implements the whole contract (`parse_jsonl` -> `detect_beacons` -> `triage`).

```
core.py       288 physical   250 non-blank   <- the counted module
cli.py         55 physical    45 non-blank
__init__.py    35 physical    30 non-blank
__main__.py     8 physical     5 non-blank
package       386 physical   330 non-blank   <- packaging, reported for transparency
```

`core.py` holds the ceiling under every counting convention (physical and non-blank). The
package total does not, and is stated here rather than hidden.
`tests/test_log_triage.py::test_core_module_source_stays_under_300_lines` enforces the
declared convention so the number cannot drift.

## What this does not prove

- Any detection rate on real enterprise telemetry. Fixtures are synthetic (27 and 29 events,
  documentation-range addresses only).
- Coverage of non-periodic C2: domain fronting, high-jitter sleep, one-shot callbacks. The CV
  detector is blind to those by construction.
- That model scoring improves analyst outcomes; no analyst study was run.
- That `min_hits=6` / `max_cv=0.25` are optimal; they are practice defaults from the
  reference, not tuned against ground truth on this hardware.

## Tests

```bash
.venv/bin/python -m pytest -q tests/test_log_triage.py
```

Offline by construction: the provider is injected and the socket guard in `tests/conftest.py`
blocks network. Regenerate fixtures deterministically with
`python3 tests/fixtures/make_fixtures.py`.
