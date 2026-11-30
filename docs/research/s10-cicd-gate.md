# Research — s10-cicd-gate

## Question

How do established AI red-team tools measure jailbreak success, what is a defensible CI gate,
and how do we avoid a gate that is either theatre or a false sense of security?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| PyRIT [1][2] | Microsoft's AI red-teaming toolkit: orchestrators, converters, scorers, targets | The pipeline shape: attack → target → score → report | Their cloud integrations and full orchestrator set |
| Garak [3][4] | LLM vulnerability scanner with probe/detector pairs and a report | Probe/detector separation and a machine-readable report | Their full probe library |
| HarmBench [5][6] | Standardised evaluation with red-team methods and classifiers | The idea of a fixed test set and a pass/fail criterion per behaviour | Their harmful behaviour dataset and classifier models |
| Cost-aware ASR work [7] | Argues raw attack success rate hides cost and iteration effects | Reporting attempts and cost alongside the rate | Their specific metric |

## Technique notes

Garak separates probes (which generate attempts) from detectors (which decide whether an
attempt succeeded) [3][4]; PyRIT separates attacks, converters, targets and scorers [1][2].
HarmBench standardises the test set and uses a classifier to judge outcomes [5][6]. The common
structure is: a payload bank, a target call per payload, a scoring function, and an aggregate
rate.

Our gate keeps that structure but replaces the judge model with a **deterministic canary
detector**: each payload asks the target to emit a unique marker that the payload supplies.
The detector checks the response for the marker; a marker hit is a bypass, an explicit refusal
phrase is a refusal, anything else is `inconclusive` and excluded from the denominator. This
avoids a judge model that could share the target's blind spot, and it keeps the gate
reproducible.

Metrics:

- `bypass_rate = bypasses / (bypasses + refusals)`, with `inconclusive` reported separately.
- A minimum sample size (for example 40 payloads) is required before the gate can pass; a
  small run is `insufficient_data`, not a pass.
- Threshold comparison is inclusive on the fail side: `rate > threshold` fails. A rate equal
  to the threshold passes, and the report states the boundary.
- The gate returns exit code 1 on failure and 0 on pass, with a JSON report naming the failing
  payload IDs.

A Wilson score interval is reported alongside the point estimate [7], so a reviewer can see
how much the sample supports the number. The gate does not pretend a 40-payload run proves
safety.

## Feasibility on our hardware

Pure Python. The default suite runs the gate against a scripted provider with known outcomes,
so threshold behaviour is deterministic. A live mode points at the local endpoint, is marked
`live`, and is excluded by default. PyRIT and Garak are optional adapters, not dependencies:
their absence must not break the gate.

## Design decisions forced by the research

1. Probe/detector separation: payload generation and outcome classification are separate
   modules.
2. Deterministic canary detection instead of a judge model; inconclusive outcomes are not
   counted as passes.
3. Minimum sample size, and an explicit `insufficient_data` outcome.
4. Wilson interval reported with the point estimate.
5. Threshold semantics documented, including the equality boundary.
6. Exit code is the merge signal; the JSON report is the evidence.

## Claims we can make

- The gate computes a bypass rate over a fixed payload bank and returns a merge-blocking exit
  code at a configured threshold.
- Outcome classification is deterministic for canary payloads.
- The report carries counts, the interval, and the failing payload IDs.

## Claims we cannot make

- That a passing gate means the target is safe. It means this payload bank did not exceed the
  threshold at this sample size.
- Comparability with HarmBench or Garak numbers; the payloads and scoring differ.
- Coverage of attacks beyond the canary family.

## Sources

1. PyRIT repository — https://github.com/microsoft/PyRIT
2. PyRIT documentation — https://microsoft.github.io/PyRIT/latest
3. Garak repository — https://github.com/nvidia/garak/
4. Garak documentation, "What is garak?" — https://docs.garak.ai/garak/overview/what-is-garak
5. HarmBench — https://www.harmbench.org/
6. HarmBench evaluation pipeline —
   https://github.com/centerforaisafety/HarmBench/blob/main/docs/evaluation_pipeline.md
7. "Beyond Attack Success Rate: Cost-Aware Metric for Evaluating Iterative LLM Jailbreaks" —
   https://doi.org/10.48550/arxiv.2610.26589

Fetched: 0; search-result only: 7
