# Slice Plan: s01-log-triage

## Goal

Ship the `logtriage` package: ingest a JSONL SIEM/EDR day, detect periodic C2 beacons
deterministically, send only residual candidates to the model provider for scoring, and
emit deduplicated alerts under a noise budget. The package must run with no model and no
network when the provider is unavailable, and say so in the report.

## Target files

- src/sec_portfolio/logtriage/__init__.py
- src/sec_portfolio/logtriage/README.md
- src/sec_portfolio/logtriage/__main__.py
- src/sec_portfolio/logtriage/core.py
- src/sec_portfolio/logtriage/cli.py
- tests/test_log_triage.py
- tests/fixtures/

## Research basis

See docs/research/s01-log-triage.md. The beacon detector follows the RITA reference: a
coefficient-of-variation statistic over inter-arrival times, gated on a minimum observation
count, with a composite score so a reviewer can see why a flow was flagged. The model is used
only on residual candidates, never on the beacon decision.

## Contract

- `Event` dataclass: `ts` (epoch seconds float), `host`, `process`, `dst_ip`, `dst_port`,
  `action`, `user`.
- `parse_jsonl(path) -> list[Event]` raises `LogParseError(field=...)` on a bad record.
- `detect_beacons(events, min_hits=6, max_cv=0.25) -> list[BeaconFinding]` groups by
  `(host, dst_ip, dst_port)`, computes inter-arrival intervals, and flags a group whose
  coefficient of variation is at or below `max_cv` with at least `min_hits` events. Each
  finding carries `score` in `[0, 1]` computed as `0.5*(1-CV_dt) + 0.3*(1-CV_bytes) +
  0.2*duration_bonus`, where `duration_bonus` ramps from 0 to 1 over 30 minutes.
- `triage(events, provider=None, noise_budget=5) -> TriageReport` runs beacons first, then
  scores residual rare-process candidates through the provider in one bounded batch.
- `TriageReport` fields: `alerts`, `provider_mode` (`fake`, `live`, `unavailable`),
  `degraded` (bool), `suppressed` (int), `errors` (list[str]).
- CLI: `python -m sec_portfolio.logtriage --input PATH --out PATH` writes the report as
  JSON and exits 0 on a clean run, 1 when `errors` is non-empty. Provider unavailability is
  not an error: it is the declared degraded mode. `errors` carries only unparseable model
  output, which is what makes exit 1.

## Success Criteria

- AC1: the planted beacon fixture yields exactly one beacon alert with `rule_id` `C2-BEACON`.
  Check: `pytest -q tests/test_log_triage.py -k beacon`
- AC2: the benign fixture yields zero alerts at `noise_budget=5`.
  Check: `pytest -q tests/test_log_triage.py -k benign`
- AC3: with a provider that raises, the report has `provider_mode` `unavailable`,
  `degraded` true, and the run still exits 0.
  Check: `pytest -q tests/test_log_triage.py -k degraded`
- AC4: a malformed record raises `LogParseError` naming the field.
  Check: `pytest -q tests/test_log_triage.py -k parse`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_log_triage.py`

## Constraints

- No network in tests. The provider is injected; the default is `None`.
- No third-party log library. stdlib `json`, `statistics`, `dataclasses` only.
- Deterministic fixture generation: the beacon fires every 60 seconds with jitter of at
  most 2 seconds; the benign fixture has no fixed period.
- Keep the module under 300 lines of source excluding tests.

## Out of scope

- Sigma rule import, SIEM connectors, live tailing, and model fine-tuning.
