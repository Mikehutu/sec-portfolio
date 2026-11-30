# Changelog

## Unreleased — s01-log-triage

### Added

- `sec_portfolio.logtriage`: JSONL ingest with typed records and `LogParseError` naming the
  offending field.
- Deterministic C2 beacon detector: coefficient-of-variation over inter-arrival times, gated
  on `min_hits=6` / `max_cv=0.25`, emitting a composite score in `[0, 1]`.
- Optional model stage: one bounded batch of residual rare-process candidates, with
  unparseable model output recorded as `errors`.
- Deduplication and noise budget with an always-reported `suppressed` count.
- CLI `python -m sec_portfolio.logtriage --input PATH --out PATH` (`--noise-budget`,
  `--live`), exit 0 clean, 1 on report errors, 2 on unreadable input.
- Declared degraded mode (`provider_mode: unavailable`, `degraded: true`) when no provider
  is injected or the provider fails.
- Synthetic fixtures: `beacon_day.jsonl` (one planted 60 s beacon) and `benign_day.jsonl`
  (irregular traffic), regenerable via `tests/fixtures/make_fixtures.py`.
