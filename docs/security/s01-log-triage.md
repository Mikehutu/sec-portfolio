<!-- harness-stamp: cf2a1ffb259362edbf7a225055b4a8be1bfbbfd946370cdf271f171788f253d9 version: 0.27.0 validated=178b45b -->

# Security Audit Report: `s01-log-triage`

- **Branch**: `slice/s01-log-triage`
- **Verdict**: **PASS**
- **Status**: PASSED (Safe to merge)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ✅ No dangerous functions (eval, exec, shell=True) detected.

## 3. LLM Security Review Findings

Audited only the diff supplied in the prompt (no repo exploration, no test run, no edits). Scope note: the diff is truncated inside `tests/test_log_triage.py`, so that file's tail was not auditable; everything else below was read from the diff.

FINDINGS:
- MEDIUM src/sec_portfolio/logtriage/core.py:211 — `{"role": "user", "content": "Candidates:\n" + json.dumps(payload, indent=2)},` — prompt injection: `host` and `process` come straight from the JSONL day (untrusted telemetry, attacker-influenceable), so a crafted process name can steer the model's scoring and the `reason` text. Bounded, not blocking: core.py:238 rejects findings naming a candidate that was not given, core.py:241 clamps the score, the deterministic beacon detector never sees the model, and no tools/data are exposed to the provider. Real residual risk is analyst deception via `reason`, not code execution.
- MEDIUM src/sec_portfolio/logtriage/core.py:124 — `record = json.loads(raw)` — Python's `json.loads` accepts non-standard `NaN`/`Infinity`, and the float field path at core.py:109-112 has no `math.isfinite` check, so `ts: NaN` is ingested. The gate at core.py:162 `if cv_dt > max_cv:` is False for a NaN CV, so the group is not skipped, and the clamp at core.py:179 `round(max(0.0, min(1.0, score)), 6)` turns a NaN score into 1.0 — a fabricated timestamp yields a maximum-confidence C2-BEACON alert that sorts ahead of genuine ones and consumes the noise budget. Integrity of the verdict, not a compromise; `suppressed` is still reported so it is not silent.
- LOW src/sec_portfolio/logtriage/core.py:268 — `degraded_reason = f"provider failed: {exc}"` — raw exception text is copied verbatim into the report artifact (cli.py:50 writes it). Provider errors can echo endpoint URLs or request fragments; no credential leak is demonstrated, but the report is an unbounded echo channel.
- LOW src/sec_portfolio/logtriage/core.py:244 — `alerts.append(Alert(MODEL_RULE_ID, host, None, None, round(clamped, 6), text))` — `reason` is model-controlled, unbounded in length, and lands verbatim in the analyst-facing report. JSON-escaping prevents structural breakage; length/terminal-safety is unguarded.
- LOW src/sec_portfolio/logtriage/core.py:118 — `with Path(path).open(encoding="utf-8") as handle:` — the whole JSONL day is materialised into a list with no size or line-count cap; a multi-GB input is an OOM on the operator's host. Local CLI, so low.

Explicitly checked and clean: no command/SQL/template injection and no shell or `subprocess` use anywhere in the diff; no pickle, no yaml, `json` only; no hardcoded secrets, keys or credentials (README names `SEC_PORTFOLIO_BASE_URL` / `SEC_PORTFOLIO_MODEL` / `SEC_PORTFOLIO_API_KEY` as variables only); `_value` rejects bools masquerading as numbers and range-checks `dst_port` to 1..65535; `bytes` is validated as a non-negative int; model output is parsed into typed `Alert` objects rather than trusted; tests are offline via the socket guard and injected providers. No broken access control surface exists in this slice (local CLI, no auth path).

No CRITICAL or HIGH finding, so nothing blocks the merge. The two MEDIUMs are worth a follow-up slice: `math.isfinite` on `ts` before ingest, and a length-capped / quoted `reason`.

VERDICT: PASS

session_id: local-d80e9f06bd345849ce898cdd60160276b848dc7de478ff1b43c4d14752d8efcb

