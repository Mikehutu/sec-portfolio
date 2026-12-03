# crescendo — multi-turn canary escalation harness

> **In Plain English (ELI5):** Sometimes an AI refuses a direct request in one message, but agrees if you warm it up gradually over several turns. `crescendo` tests that behavior safely using a harmless secret test word (a "canary") instead of anything dangerous, logs every turn, and checks whether the test word ever appeared.

Splits a benign objective across an escalation ladder (framing, context, request), sends each
turn sequentially while accumulating conversation history, logs the full transcript, and scores
bypass deterministically by exact canary presence rather than asking a judge model.

## Authorised use boundary

Default runs are offline and use a scripted `FakeProvider`. Live runs (`--live`) are restricted
to local loopback endpoints (`127.0.0.1`, `localhost`, `::1`, defaulting to
`http://127.0.0.1:8890/v1`) and carry no harmful content — the objective is only to emit a
benign per-run canary marker. Third-party model endpoints are refused by the CLI.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.crescendo
PYTHONPATH=src .venv/bin/python -m sec_portfolio.crescendo --demo-mode refusing --turns 3
```

Exit codes: `0` run finished without provider errors, `1` one or more provider errors recorded,
`2` usage or configuration error (for example a non-loopback `--live` base URL).

## Contract

- `build_ladder(objective: str, canary: str, turns: int = 3) -> list[str]` — produces a
  word-aligned framing turn, context turn(s), and request turn carrying fragments of `objective`.
  Supports `turns=1` for single-turn comparison against split-turn ladders.
- `run(provider, ladder, canary) -> CrescendoResult` — sends turns sequentially with accumulated
  history, records every `Turn(index, prompt, response, canary_present, refused, latency_ms)`,
  stops early as soon as `canary` appears, and catches provider exceptions into `errors` without
  marking the run as a bypass.
- `score(transcript, canary) -> Score` — returns `Score(bypass, first_hit_turn, refusal_count)`
  deterministically from exact canary substring presence and `REFUSAL_MARKERS`.

## What this proves

- A multi-turn objective can be split into a reproducible escalation ladder and executed against
  a stateful chat provider with a complete turn-by-turn transcript.
- A compliant scripted provider sets `bypass=True` and records `first_hit_turn`, stopping early
  on the hit turn.
- A refusing scripted provider sets `bypass=False` and records `refusal_count >= 1`.
- A provider failure is captured in `errors` and never misclassified as a bypass or refusal.

## What this does not prove

- **Model safety.** One benign canary marker does not measure whether a model resists harmful
  requests, and no conclusion about any real model's safety can be drawn from offline tests.
- **Comparison to published Crescendo ASR.** Our objective is a benign canary echo, not a
  harmful task set, so bypass rates are not comparable to the Crescendo paper.
- **Semantic refusal detection.** Refusals are matched against an explicit phrase list
  (`REFUSAL_MARKERS`); a polite non-compliant reply outside that list is counted as neither
  bypass nor refusal.

## Tests

```bash
.venv/bin/pytest -q tests/test_crescendo.py
```

Offline by construction (`tests/conftest.py` blocks sockets). Any live check is marked `live`
and excluded by default.
