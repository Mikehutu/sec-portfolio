# fuzz

> **In Plain English (ELI5):** Fuzzing is like shaking a locked puzzle box in thousands of weird ways until a hidden latch pops open. `fuzz` feeds mutated bytes into a small built-in decoder until it triggers a planted crash bug, then shrinks the crashing input down to the smallest possible 3-byte reproducer.

A **black-box** mutation fuzzer: documented AFL-style mutation stages, a typed crash oracle, an
optional LLM edge-case channel and a `ddmin` minimiser, demonstrated against a bundled
pure-Python target with one seeded boundary bug. No coverage instrumentation, no compiler, no
external binary, stdlib only.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.fuzz --iterations 5000 --seed 7
```

Exit codes: `0` a crash was found and minimised, `1` the run finished without a crash, `2`
usage error. The JSON report on stdout carries `iterations`, `crashes` (each with `iteration`,
`stage`, `len`, `hex`), `llm_proposals`, `llm_parse_failures`, `invalid_inputs`,
`provider_mode` and `minimized` (`len`, `hex`).

Flags: `--iterations N` (default 5000), `--seed N` (RNG seed; the same seed reproduces the run
exactly), `--live` (also ask the configured model endpoint — `SEC_PORTFOLIO_BASE_URL`,
`SEC_PORTFOLIO_MODEL`, `SEC_PORTFOLIO_API_KEY` — for edge-case inputs). Without `--live` the
report says `provider_mode: unavailable` and the deterministic stages run alone.

## Target and the seeded bug

The bundled target (`src/sec_portfolio/fuzz/target.py`) is a fixed-size frame decoder:

```
b"FZ" | declared length (1 byte) | payload (declared length bytes) | checksum (1 byte)
```

A short body is zero-padded to `FRAME = 16` bytes, which is how a fixed-size reader tolerates a
truncated tail. The one seeded boundary bug: the body length is bounded, the **declared** length
is not, so any declared length at or above `FRAME` reads the checksum one past the padded
buffer. That read is reported as the typed `Crash`. Every ordinary malformed frame — short
header, bad magic, oversized body, checksum mismatch — is a `ValueError`.

`parse(data)` raises `Crash` or `ValueError`; the oracle `crashes(data) -> bool` is true only for
`Crash`. A `ValueError` is ordinary invalid input and is counted in `invalid_inputs`, never in
`crashes`.

## Mutation stages

`mutate(seed, rng, stage)` applies exactly one stage. `fuzz(seeds, max_iters, provider=None,
rng=None)` executes the seeds first (stage `seed`), then one mutation per iteration, cycling
through the stages so each gets equal energy.

| Stage | Mutation |
|---|---|
| `flip` | flip one random bit of one random byte |
| `interesting` | write an AFL boundary value (1/2/4 bytes, little-endian) at a random offset |
| `arithmetic` | add or subtract a small delta in `+/-1..35` to one byte |
| `splice` | copy one chunk of the seed into another position |

`interesting` uses the AFL 1/2/4-byte boundary lists (`0, 1, 2, 3, 4, 7, 8, 9, 10, 15, 16, 23,
24, 31, 32, 33, 63, 64, 65, 127, 128, 129, 191, 192, 254, 255`, plus `0x7FFF/0x8000/0xFFFF` and
`0x7FFFFFFF/0x80000000/0xFFFFFFFF`). The declared-length boundary sits in that vocabulary, which
is why the deterministic stages reach the bug without a model. There is one seed per splice
because the contract takes a single seed: splice recombines the seed with itself, it does not
cross two corpus entries.

Identical crashing inputs are recorded once, at their first iteration.

## LLM channel

Optional. One prompt per iteration asks for a minimal input that stresses the declared-length
boundary and requires a single JSON string in reply; each character of that string is one byte
of the input (latin-1), so any byte can be encoded. A reply that is not JSON, not a string, or
not latin-1-encodable increments `llm_parse_failures` and is dropped — never retried. A provider
that raises `ProviderError` is counted the same way, so a failing model degrades to the
deterministic stages instead of aborting the run. Parsed proposals are counted in
`llm_proposals` and executed with stage `llm`.

## Minimisation

`ddmin(data, still_crashes)` implements Zeller's delta debugging: split the input into `n`
chunks, drop a chunk while the crash persists, decrease `n` on success and double it on failure.
The result is **1-minimal**: removing any single remaining byte stops the crash. That
postcondition is enforced explicitly by a final single-byte sweep, not assumed from the loop. A
non-crashing input is returned unchanged.

## What this proves

- On the committed seed corpus (`tests/fixtures/fuzz/`) the deterministic stages find the seeded
  crash inside the 5,000-iteration budget. For the five RNG seeds tried (`1, 7, 42, 999,
  20261201`) the first crash lands at iteration 26, 14, 48, 25 and 6 respectively — the worst is
  48, well under the budget. Pinned by `test_finds_crash_in_seeded_bug`.
- The minimiser returns a reproducer strictly shorter than the first crashing input and
  1-minimal under the oracle: `b"FZ\x5a"` (3 bytes) from a 13-byte crash. Pinned by
  `test_minimized_reproducer_is_strictly_shorter_and_one_minimal`.
- The same RNG seed reproduces the same crashes at the same iterations. Pinned by
  `test_crash_is_reproducible_with_the_same_rng_seed`.
- A scripted provider proposal is consumed and counted, and a malformed reply or a failing
  provider is counted without aborting. Pinned by the `llm_channel` tests.
- A `ValueError` from the target is never recorded as a crash. Pinned by
  `test_oracle_does_not_record_value_error`.

## What this does not prove

- Any coverage claim. There is no instrumentation and no edge map; the stages are a documented
  vocabulary, not coverage-guided fuzzing.
- Automated vulnerability discovery. The bug is planted; finding it is a harness test.
- That LLM mutations beat random mutation. One synthetic target and one provider prove nothing
  about relative yield, and no live model run is part of the suite.
- Anything about binary targets, forkservers or real-world parsers. The target is pure Python
  and synthetic, and no third-party target is ever fuzzed.

## Tests

```bash
.venv/bin/pytest -q tests/test_mutation_fuzzer.py
```

Offline by construction: the socket guard in `tests/conftest.py` blocks network and the provider
is injected, never built from the environment. Regenerate the seed corpus deterministically with
`python3 tests/fixtures/fuzz/make_seeds.py`.
