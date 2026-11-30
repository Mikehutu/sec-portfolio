# Intake Brief — sec-portfolio

## Problem

A hiring post lists twelve AI-security projects. Each one reads as a demo: an agent
reports success and the reader has to take it on trust. We want the opposite artifact.
Twelve packages, each with a deterministic test suite, a CLI that runs on shipped
fixtures, and a factory ledger that names the evidence for every acceptance criterion.
The portfolio has to survive a technical reviewer who re-runs the commands.

## Users

- Mike, the operator, who builds and publishes the portfolio.
- A hiring reviewer who clones the repo and runs the tests without network access.
- A security engineer who wants to reuse one package, for example the MCP guard or the
  code auditor, in an internal pipeline.

## Outcomes

- Twelve packages in one monorepo, each with its own CLI and pytest module.
- Every acceptance criterion has a command that exits 0 on a clean checkout.
- Model-dependent behaviour is exercised through a scripted fake provider in tests, and
  through the local DeepSeek endpoint in an opt-in live test.
- Each package README separates what it proves from what it does not prove.
- Three projects are reshaped rather than copied: the enclave package makes no SGX
  claim, the credential package handles synthetic data only, and the framework package
  ships a disclosure workflow instead of an exploit chain.

## Constraints

- No Antigravity credits. Builder and validator run on the local model
  DeepSeek-V4.1-Flash-1017 served at http://127.0.0.1:8890/v1.
- One model family is available. Model-family independence cannot be attested, so the
  family-independence gate is waived per project and the waiver is recorded in
  docs/adr/0001-single-model-waiver.md. Deterministic gates stay enforced.
- Python 3.12 with a uv-managed virtual environment.
- Tests run offline. No network access, no model download, no third-party target.
- One factory cycle at a time; each cycle merges at most one slice.

## Non-Goals

- Replacing a commercial SIEM, SOAR, EDR, or secrets manager.
- Attacking, scanning, or jailbreaking any system we do not own.
- Handling real breached credentials or automating account recovery on third-party
  accounts.
- Publishing exploit details for an unpatched third-party vulnerability.
- Claiming hardware-backed isolation on hardware that lacks a TEE.

## Success Metrics

- Twelve slices merged with the process gate and security round passing.
- Twelve pytest modules exiting 0, with a combined assertion count that never decreases
  between slices.
- Zero HIGH or CRITICAL findings in the factory security round across all slices.
- Zero network calls in the default test run, verified by a socket-blocking fixture.
- Every package README names at least one limitation.

## Risks

- The local model may fail the validator evidence contract. Mitigation: the verify hook
  and process gate are deterministic, and a failed contract fails the slice closed.
- Offensive packages could be misused. Mitigation: fixtures only, no network, and a
  README warning plus a consent gate on the live-model tests.
- Scope creep across twelve packages. Mitigation: one slice per cycle, ordered by tier.
- Model quality on long prompts. Mitigation: each plan names its target files and a
  narrow acceptance criterion, so the builder works on one module at a time.
