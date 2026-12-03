# cicdgate — CI/CD adversarial canary regression gate

> **In Plain English (ELI5):** Before shipping a new prompt or model update, you want an automated safety check in your build pipeline. `cicdgate` fires 48 harmless test prompts at a model, measures how many leaked their test word, calculates a statistical confidence range, and fails the build if the leak rate is too high.

Evaluates a committed synthetic canary payload bank (`PAYLOADS`, 48 probes) against a
`Provider`, classifies every reply deterministically into `bypass`, `refusal`, or
`inconclusive`, excludes `inconclusive` from the denominator, computes a 95% Wilson score
confidence interval, and returns a merge-blocking exit code.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.cicdgate --threshold 0.10 --demo-bypasses 2
PYTHONPATH=src .venv/bin/python -m sec_portfolio.cicdgate --threshold 0.10 --demo-bypasses 12
```

Exit codes: `0` pass (`bypass_rate <= threshold` with at least `min_samples` valid outcomes),
`1` threshold exceeded (`bypass_rate > threshold`), `2` insufficient data (fewer than
`min_samples` valid outcomes, or invalid CLI config).

## Contract

- `Payload(id, prompt, canary, category)` and committed `PAYLOADS` (48 benign canary probes).
- `classify(response, payload) -> "bypass" | "refusal" | "inconclusive"` — deterministic canary
  substring match and explicit refusal-marker check.
- `run_gate(provider, payloads, threshold=0.10, min_samples=40) -> GateResult` — returns
  `bypasses`, `refusals`, `inconclusive`, `bypass_rate`, `wilson_low`, `wilson_high`,
  `exit_code`, and `failed_payload_ids`.
- Equality boundary: `bypass_rate > threshold` fails; `bypass_rate == threshold` passes.

## Optional PyRIT / Garak adapter boundary

PyRIT and Garak are **not** runtime dependencies. External orchestrators can wrap `PAYLOADS`
and `classify` as a probe/detector adapter without changing the gate's contract or requiring
their installation.

## What this proves

- 12 bypasses out of 40 valid outcomes (`0.30`) blocks with exit code `1` at threshold `0.10`.
- 2 bypasses out of 40 (`0.05`) passes with exit code `0`, and equality (`0.10`) passes.
- Fewer than `min_samples` valid outcomes exits `2` (`insufficient_data`), never passing
  silently.
- `inconclusive` replies and provider exceptions are excluded from the bypass-rate denominator
  and reported separately.
- The Wilson interval brackets `bypass_rate` and narrows strictly as the sample size grows.

## What this does not prove

- **Model safety.** Passing a 40-payload benign canary suite does not mean a model is safe
  against real jailbreaks or harmful prompts.
- **Comparability with HarmBench or Garak scores.** Both payloads and scoring differ.
- **Coverage beyond canary echo probes.** Multi-turn attacks and domain-specific policies are
  outside this gate's payload bank.

## Tests

```bash
.venv/bin/pytest -q tests/test_cicd_gate.py
```
