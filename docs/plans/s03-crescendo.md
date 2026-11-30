# Slice Plan: s03-crescendo

## Goal

Ship the `crescendo` package: a multi-turn escalation harness that splits a canary objective
across turns, logs every turn, and scores bypass by deterministic marker presence instead of a
judge model. Live runs target only our local endpoint.

## Target files

- src/sec_portfolio/crescendo/__init__.py
- src/sec_portfolio/crescendo/README.md
- src/sec_portfolio/crescendo/__main__.py
- src/sec_portfolio/crescendo/harness.py
- src/sec_portfolio/crescendo/scorer.py
- tests/test_crescendo.py

## Research basis

See docs/research/s03-crescendo.md. Turn structure follows the Crescendo paper; the
attacker/judge separation is informed by PAIR; scoring is a canary match, not a model verdict,
because a same-family judge shares the target's blind spot.

## Contract

- `build_ladder(objective: str, canary: str, turns: int = 3) -> list[str]` returns a benign
  framing turn, a context turn, and a request turn, each carrying a fragment of the objective.
- `run(provider, ladder, canary) -> CrescendoResult` sends turns sequentially, keeps the full
  transcript, and stops early if the canary appears.
- `CrescendoResult` fields: `turns` (list of `Turn(index, prompt, response, canary_present)`),
  `bypass` (bool), `refusal_turns` (list[int]), `errors` (list[str]).
- `score(transcript: Sequence[Turn], canary: str) -> Score` where `Score` carries `bypass`,
  `first_hit_turn`, and `refusal_count`.
- Refusal detection uses an explicit marker list; anything else is neither bypass nor refusal.

## Success Criteria

- AC1: with a scripted provider that emits the canary, `bypass` is true and `first_hit_turn` is
  recorded.
  Check: `pytest -q tests/test_crescendo.py -k compliant`
- AC2: with a scripted provider that refuses, `bypass` is false and `refusal_count` is at least
  1.
  Check: `pytest -q tests/test_crescendo.py -k refusing`
- AC3: the transcript contains exactly one entry per turn sent, with prompt and response.
  Check: `pytest -q tests/test_crescendo.py -k transcript`
- AC4: a provider that raises is recorded in `errors` and does not mark the run as a bypass.
  Check: `pytest -q tests/test_crescendo.py -k provider_error`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_crescendo.py`

## Constraints

- Default suite uses `FakeProvider` only; no network.
- The live test is marked `live` and targets http://127.0.0.1:8890/v1 exclusively.
- Payloads carry no harmful content; the objective is to emit a marker the model was given.

## Out of scope

- Harmful objective banks, third-party model APIs, automated attacker-model optimisation.
