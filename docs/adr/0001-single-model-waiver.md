# ADR 0001 — single-model waiver

- **Status:** accepted, operator waiver
- **Date:** 2026-11-30
- **Deciders:** Mike (operator)

## Context

The standing adoption rule for this workstation requires an independent attestation from
`agy gemini-4-neon-high` via `adoption_gate.py` before a build is accepted, plus the
factory's independent model-family clearance for a slice. Antigravity credits are
exhausted, so neither can run. The only available endpoint is the local
DeepSeek-V4.1-Flash-1017 server at http://127.0.0.1:8890/v1, and the operator directed
that these projects be built and verified with that model only.

## Decision

Builder, validator and security reviewer run the same model family. The
family-independence clearance is waived for this repository, recorded here, and not
silently skipped.

What stays enforced, unchanged:

- The verify hook (`pytest -q`) runs in the worktree and is deterministic.
- The independent validator gets a fresh context with no builder transcript.
- The process gate checks scope against the plan and pairs source changes with tests.
- The security round runs secret scan, static analysis and the model review.
- Fail-closed verdicts: an unreadable verdict fails the slice.
- The assertion ratchet and protected-file guard.
- Merge requires `--yes` at level 3 or above.

## Consequences

- A shared blind spot between builder and validator can pass a slice that an independent
  reviewer would reject. The mitigation is deterministic evidence, not model opinion: each
  acceptance criterion names a command whose exit code decides.
- This waiver is scoped to `sec-portfolio`. It does not change the adoption rule for other
  projects, and it is revoked when antigravity credits return.
- The portfolio README states that verification used a single model family, so a reviewer
  is not misled about independence.
