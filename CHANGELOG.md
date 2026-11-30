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
- Synthetic fixtures: `beacon_day.jsonl` (one planted 60 s beacon, every fire time within
  2 s of the grid and every inter-arrival within 60 +/- 2 s) and `benign_day.jsonl`
  (irregular traffic), regenerable via `tests/fixtures/make_fixtures.py`. The jitter bound
  is enforced by `test_fixture_beacon_jitter_stays_within_two_seconds`.
- Source size: the plan's 300-line ceiling is met by `core.py` (288 physical lines, 250
  non-blank); the counting convention ("the module" = `core.py`) is declared in the package
  README and enforced by `test_core_module_source_stays_under_300_lines`.
