# Research — s02-mutation-fuzzer

## Question

What does LLM-guided mutation fuzzing actually add over a deterministic mutator, how are
crash reproducers minimised, and what can we honestly demonstrate on a CPU-only host without
touching a third-party target?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| FuzzGPT [1] | Uses LLMs to generate edge-case programs for DL libraries, seeded by API documentation and prior bug patterns | The idea of prompting for boundary values the mutator would not invent | Program synthesis for deep-learning APIs and the large model dependency |
| TitanFuzz [2] | Zero-shot LLM fuzzing of DL library APIs, executed in an isolated environment | The "generate, execute, classify outcome" loop and the isolated-execution stance | Framework-specific generators and GPU execution |
| AFL++ [3][4] | Coverage-guided fuzzing with deterministic and havoc mutation stages plus power schedules | The mutation vocabulary: bit flips, interesting integers, arithmetic, dictionary splicing | Forkserver, shared-memory coverage bitmap, and instrumentation we cannot justify for a pure-Python target |
| Delta debugging [5][6] | `ddmin` reduces a failure-inducing input while preserving the failure | The minimisation algorithm and the "still fails" oracle | Full test-case isolation machinery |

## Technique notes

AFL++ splits mutation into deterministic stages (bit flips at fixed offsets, byte/word/dword
interesting values, arithmetic) and a havoc stage that stacks random mutations, with power
schedules deciding how much energy each seed gets [3][4]. We do not have coverage feedback
without instrumentation, so the honest design is a **black-box mutator with a documented
stage list**, plus an LLM channel that proposes semantically plausible edge cases:

- Deterministic stages: boundary integers (0, -1, `2**31-1`, `2**63-1`), length changes at
  buffer boundaries, and dictionary tokens from the target's docstring.
- LLM channel: one prompt per iteration asking for a minimal input that stresses the named
  boundary, parsed as a JSON string. A malformed response is discarded and counted, not
  retried forever.
- Oracle: the target raises `Crash` (a typed exception) on the seeded bug; any other
  exception is recorded as a non-target failure.

Minimisation follows `ddmin` [5][6]: start with granularity `n = 2`, split the input into
`n` chunks, try removing each chunk while the crash persists, increase `n` on failure,
decrease on success. The result is 1-minimal: removing any single remaining chunk stops the
crash. The plan's acceptance criterion is that the reproducer is strictly shorter than the
first crashing input.

## Feasibility on our hardware

Pure Python, no compiler, no sanitizer. The bundled target is a small module with one seeded
boundary bug (an index computed from an input length), so the crash is deterministic and
reproducible. A few thousand iterations run in seconds on CPU. The LLM channel is optional;
the deterministic mutator alone must find the bug, which keeps the test offline.

## Design decisions forced by the research

1. Coverage-guided fuzzing is out of scope without instrumentation; the README says
   "black-box mutator", not "coverage-guided fuzzer".
2. The LLM is an additional mutation source, not the engine. The deterministic stages must
   find the seeded bug on their own, so the test does not depend on model quality.
3. Minimisation is `ddmin` with an explicit 1-minimal check, not "try deleting lines".
4. Non-target exceptions are recorded separately; conflating them with the seeded crash would
   inflate the result.
5. The target is bundled and synthetic. No external binary, no third-party target.

## Claims we can make

- The harness finds the seeded boundary bug within a bounded iteration budget and produces a
  1-minimal reproducer.
- The mutation stage list and the minimiser are documented and testable.
- The LLM channel is optional and its parse-failure rate is reported.

## Claims we cannot make

- "Automated zero-day discovery." Finding a bug we planted is a harness test, not discovery.
- Any coverage claim; there is no instrumentation and no edge map.
- That LLM mutations outperform random mutation in general; one target proves nothing.

## Sources

1. FuzzGPT: Large Language Models are Edge-Case Fuzzers —
   https://arxiv.org/abs/2304.02014
2. TitanFuzz: Large Language Models are Zero-Shot Fuzzers —
   https://arxiv.org/abs/2212.14834
3. AFL++ fuzzing approach, deterministic and havoc stages —
   https://aflplus.plus/docs/afl-fuzz_approach/
4. AFL++ paper, "Combining Incremental Steps of Fuzzing Research" —
   https://aflplus.plus/papers/aflpp-woot2020.pdf
5. Delta Debugging project, Zeller — https://www.st.cs.uni-saarland.de/dd/?lang=en
6. The Debugging Book, "Reducing Failure-Inducing Inputs" —
   https://www.debuggingbook.org/html/DeltaDebugger.html

Fetched: 0; search-result only: 6
