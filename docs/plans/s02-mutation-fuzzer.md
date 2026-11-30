# Slice Plan: s02-mutation-fuzzer

## Goal

Ship the `fuzz` package: a black-box mutation engine with documented AFL-style stages, an
optional LLM edge-case channel, a crash oracle, and a `ddmin` minimiser, demonstrated against a
bundled pure-Python target with one seeded boundary bug.

## Target files

- src/sec_portfolio/fuzz/__init__.py
- src/sec_portfolio/fuzz/README.md
- src/sec_portfolio/fuzz/__main__.py
- src/sec_portfolio/fuzz/target.py
- src/sec_portfolio/fuzz/engine.py
- tests/test_mutation_fuzzer.py
- tests/fixtures/fuzz/

## Research basis

See docs/research/s02-mutation-fuzzer.md. Mutation vocabulary follows AFL++ deterministic and
havoc stages; minimisation follows Zeller's `ddmin`; the LLM channel follows the FuzzGPT idea of
prompting for edge cases. There is no coverage instrumentation, so the README says black-box.

## Contract

- `target.parse(data: bytes) -> Result` raises `Crash` on the seeded boundary bug and
  `ValueError` on ordinary invalid input.
- `mutate(seed: bytes, rng: random.Random, stage: str) -> bytes` where stage is one of
  `flip`, `interesting`, `arithmetic`, `splice`.
- `fuzz(seeds, max_iters, provider=None, rng=None) -> FuzzRun` with fields `crashes`
  (list of `CrashRecord(data, iteration, stage)`), `iterations`, `llm_proposals`,
  `llm_parse_failures`.
- `ddmin(data: bytes, still_crashes: Callable[[bytes], bool]) -> bytes` returns a 1-minimal
  input: removing any single remaining byte stops the crash.
- The LLM channel asks for a minimal input stressing the named boundary, expects a JSON string,
  and discards a malformed response (counted, not retried indefinitely).

## Success Criteria

- AC1: the deterministic stages alone find the seeded crash within 5,000 iterations.
  Check: `pytest -q tests/test_mutation_fuzzer.py -k finds_crash`
- AC2: the minimised reproducer is strictly shorter than the first crashing input and is
  1-minimal under the oracle.
  Check: `pytest -q tests/test_mutation_fuzzer.py -k minimized`
- AC3: a scripted provider proposing an edge case is consumed and counted; a malformed response
  increments `llm_parse_failures` without aborting the run.
  Check: `pytest -q tests/test_mutation_fuzzer.py -k llm_channel`
- AC4: a non-target `ValueError` is not recorded as a crash.
  Check: `pytest -q tests/test_mutation_fuzzer.py -k oracle`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_mutation_fuzzer.py`

## Constraints

- stdlib only; no compiler, no sanitizer, no external binary.
- The target is synthetic and bundled; no third-party target is ever fuzzed.
- The run is seeded so failures reproduce exactly.

## Out of scope

- Coverage-guided fuzzing, forkserver, binary targets, real vulnerability discovery.
