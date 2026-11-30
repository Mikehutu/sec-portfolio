# ARCHITECTURE — sec-portfolio

## Context

One monorepo, twelve packages, one factory. The factory runs one slice per cycle, builds
in a git worktree, verifies with the project's pytest command, and merges on a
fast-forward when every gate passes. The builder and validator are both `pi` running
DeepSeek-V4.1-Flash-1017 on the local endpoint, with the factory phase policy enforcing
builder, validator and security toolsets.

## Components

- `src/sec_portfolio/llm.py` — one provider interface. `OpenAICompatProvider` talks to
  http://127.0.0.1:8890/v1. `FakeProvider` returns scripted responses for tests. No
  package imports a vendor SDK.
- Twelve package modules under `src/sec_portfolio/{package}/`, each with a pure core module
  and a CLI module. Cores take plain Python data, return dataclasses, and never read
  environment variables.
- `tests/` — one module per slice. A session fixture blocks outbound sockets so an
  accidental network call fails the suite.
- `docs/spec/` — the portfolio contract checked by `sdd-factory spec check`.
- `docs/plans/` — one plan per slice, with target files and command-bound acceptance
  criteria.

## Interfaces

- Python API: each package exposes one entry function, for example
  `logtriage.core.triage(events, provider=None) -> TriageReport`.
- CLI: `python -m sec_portfolio.<name> --input <fixture> --out <path>` writes JSON.
- Model provider protocol:
  `complete(messages: list[dict], temperature: float) -> str`.
- Factory verify hook: `.venv/bin/pytest -q --tb=short` from the repo root.

## Data Flow

1. A fixture file in `tests/fixtures/` is read by the package core.
2. Deterministic detectors run first and produce candidate findings with rule IDs.
3. Only residual or ambiguous candidates are sent to the provider, in a bounded batch.
4. The provider response is parsed into a score; a parse failure is recorded as an
   error finding, never as a pass.
5. The report is serialized to JSON with rule IDs, counts and the provider mode used.
6. The CLI exits non-zero when the report contains an error finding.

## Decisions

- **Monorepo over twelve repositories.** One TASKS.md, one ledger, one verify command.
  Packages stay import-independent so any one can be extracted later.
- **Deterministic core, model at the edge.** A reviewer without a GPU can run the full
  suite. Model behaviour is covered by scripted responses and an opt-in live test.
- **Fake provider in tests.** Tests assert on our parsing and scoring logic, not on model
  quality. Live-model tests are marked `live` and excluded by default.
- **No network in the default suite.** A socket-blocking autouse fixture makes the
  constraint mechanical instead of a convention.
- **Single-model waiver.** Builder, validator and security reviewer are one model family.
  Family independence is waived in docs/adr/0001-single-model-waiver.md; the deterministic
  gates and the separate validator context remain.
- **Mock external boundaries.** Containment, breach data and TEE attestation sit behind
  interfaces with mock implementations, so no package needs credentials or hardware.

## Failure Modes

- Provider unreachable: the core records `provider_mode: unavailable`, falls back to
  heuristic scoring, and marks the report degraded. Tests assert the degraded path.
- Provider returns unparseable output: recorded as an error finding; the CLI exits 1.
- Fixture schema drift: the parser raises a typed error naming the offending field.
- Validator contract failure: the factory fails the slice closed; no merge.
- Socket access in a test: the autouse guard raises, so the suite fails rather than
  silently depending on the network.
- Sealed-store key loss: the enclave package refuses to unseal and reports KEY_UNAVAILABLE.
