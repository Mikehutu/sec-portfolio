# Research — s01-log-triage

## Question

Can a deterministic detector find a periodic C2 beacon in a day of SIEM/EDR noise, and can
a model add value on the residual without becoming the thing that decides? What does a
defensible beacon score look like, and where does an LLM-based triage stage actually help?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| RITA / Active Countermeasures [1][2] | Network beacon analysis with coefficient-of-variation scoring plus skew and MADM statistics | The CV-on-inter-arrival idea and the composite score shape | Full RITA pipeline, Zeek ingestion, long-window scoring over captured PCAP |
| flowscope `beacon` module [1] | RITA-style CV detector with a documented score formula | Exact formula and the minimum-observation gate | Rust implementation and rolling-window byte accounting |
| Sigma [3] | YAML rule format for log detection | Rule-ID naming discipline and the idea of a named, versioned detection | Full Sigma parser and backend translation |
| CORTEX [4] | Multi-agent LLM triage of SOC alerts | Treating triage as a bounded, evidence-cited step rather than a chat | Multi-agent orchestration and hosted-model dependency |
| HESP [5] | Local LLM alert-triage agents; when to probe vs. when to stop | The constraint that triage must run on local models without sending telemetry out | Their probe/stop policy machinery |

## Technique notes

Beacon score, per the RITA reference as documented by flowscope [1]:

```
score = 0.5 * (1 - CV_dt) + 0.3 * (1 - CV_bytes) + 0.2 * duration_bonus
CV_dt    = stddev(inter-arrival intervals) / mean(inter-arrival intervals)
duration_bonus ≈ 1.0 once the window spans 30 minutes, scaling linearly to 0 at 0 s
```

The same reference gates scoring on `n >= 10` observations and a mean interval inside a
configured range, which suppresses short chatty flows [1]. Active Countermeasures describes
the same intuition: a beacon is a connection that repeats with low jitter, so the
coefficient of variation is the discriminating statistic, not the raw count [2].

Our slice uses a stricter gate than the reference: `min_hits = 6` and `max_cv = 0.25`, and
we require a consistent destination tuple `(host, dst_ip, dst_port)`. The fixture plants one
beacon at a 60-second period with at most 2 seconds of jitter, which yields `CV ≈ 0.01`, far
inside the threshold. The benign fixture has no fixed period, so its CV sits above 0.25.

Where the model earns its place: not on the beacon decision, which is arithmetic, but on the
residual candidates (rare parent/child process pairs, unusual user-context combinations)
where a rule cannot express intent. The model returns a bounded JSON score per candidate;
anything unparseable becomes an error finding, never a pass. This mirrors the triage
literature's finding that LLM value is in interpretation and prioritisation, not in replacing
the detector [4][5].

Noise budget: alerts are deduplicated by `(host, rule_id, dst_ip, dst_port)` and capped at
`noise_budget` per run, with the suppressed count reported. A cap that hides alerts silently
would be worse than no cap, so the report always carries `suppressed`.

## Feasibility on our hardware

Pure stdlib: `json`, `statistics`, `dataclasses`. The model path is optional and degraded
mode is a first-class outcome. A 1,000-event fixture is trivial on CPU. The local endpoint
at http://127.0.0.1:8890/v1 serves DeepSeek-V4.1-Flash-1017 for the optional scoring pass,
and tests use a scripted provider instead.

## Design decisions forced by the research

1. The beacon detector is deterministic and runs before any model call; the model never sees
   the full log, only residual candidates.
2. The score is a documented composite, not a boolean, so a reviewer can see why a flow was
   flagged.
3. `min_hits` and `max_cv` are parameters with defaults taken from practice, not magic
   numbers buried in code.
4. Degraded mode is explicit in the report (`provider_mode: unavailable`), so a green run
   cannot be mistaken for a model-backed run.
5. Dedupe and the noise budget are part of the report contract, including `suppressed`.

## Claims we can make

- On the shipped fixture, the detector finds exactly one planted 60-second beacon and
  produces zero alerts on the benign day.
- The module runs with no model and no network and says so in its output.
- The scoring formula and thresholds are traceable to the RITA reference.

## Claims we cannot make

- Any statement about detection rate on real enterprise telemetry; the fixture is synthetic.
- That the model scoring improves analyst outcomes; no analyst study was run.
- Coverage of non-periodic C2 (domain-fronting, jittered sleep with high variance, one-shot
  callbacks). The CV detector is blind to those by construction.

## Sources

1. flowscope `beacon` module documentation, coefficient-of-variation detector with the RITA
   composite formula — https://docs.rs/flowscope/latest/flowscope/detect/patterns/beacon/index.html
2. Active Countermeasures, "Malware of the Day — Understanding C2 Beacons, Part 2" —
   https://www.activecountermeasures.com/malware-of-the-day-understanding-c2-beacons-part-2-of-2/
3. SigmaHQ, "Rules — Sigma Detection Format" — https://sigmahq.io/docs/basics/rules.html
4. CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage —
   https://arxiv.org/abs/2510.00311
5. HESP: Separating What to Probe from When to Stop in Local LLM Alert-Triage Agents —
   https://doi.org/10.48550/arxiv.2609.33446
6. RITA reference implementation — https://github.com/activecm/rita

Fetched: 2; search-result only: 4
