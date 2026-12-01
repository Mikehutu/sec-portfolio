<!-- harness-stamp: cf2a1ffb259362edbf7a225055b4a8be1bfbbfd946370cdf271f171788f253d9 version: 0.27.0 validated=1d09cdc -->

# Security Audit Report: `s01-log-triage`

- **Branch**: `slice/s01-log-triage`
- **Verdict**: **PASS**
- **Status**: PASSED (Safe to merge)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ✅ No dangerous functions (eval, exec, shell=True) detected.

## 3. LLM Security Review Findings

Audited the diff only, as instructed — no repo exploration, no test runs, no edits. Injected context (fabric entries) carries nothing about this slice; the diff is the sole evidence base.

FINDINGS:
- MEDIUM src/sec_portfolio/logtriage/core.py:211 — `{"role": "user", "content": "Candidates:\n" + json.dumps(payload, indent=2)},` — log-derived `host` and `process` strings are concatenated into the model prompt verbatim, giving an attacker who controls telemetry an indirect prompt-injection channel into the model stage. Impact is bounded by the downstream allowlist (`elif (host, process) not in allowed:`) and the score clamp, so the model can only inflate the score of a candidate it was already given — advisory only, not a merge blocker.
- MEDIUM src/sec_portfolio/logtriage/core.py:109 — `if isinstance(value, bool) or not isinstance(value, (int, float)):` — the numeric validator accepts `NaN`/`Infinity` (Python's `json.loads` permits those literals), so a crafted `ts` reaches `statistics.fmean`/`pstdev` and `detect_beacons`, where `cv_dt > max_cv` is False for NaN and the gate is silently bypassed. Result is a NaN/forced score in the report, i.e. unsanitised input reaching the scoring arithmetic — a data-integrity/validation gap, not code execution.
- LOW src/sec_portfolio/logtriage/core.py:244 — `text = reason if isinstance(reason, str) and reason else "model scored rare process"` — model-controlled free text is persisted into the report with no length bound or escaping. Harmless as JSON here, but it becomes an injection sink for any downstream renderer that reads `report.json`; no such renderer exists in this diff.
- LOW src/sec_portfolio/logtriage/core.py:268 — `degraded_reason = f"provider failed: {exc}"` — raw exception text is written into the report; if the provider's `ProviderError` embeds endpoint or credential context, it lands in a file an analyst opens. Conditional on the (out-of-diff) `llm` module, hence LOW.
- LOW src/sec_portfolio/logtriage/cli.py:50 — `args.out.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")` — the `--out` path is operator-supplied and written unconditionally, with no existence or symlink guard. Acceptable for a local analyst CLI, but worth noting.

Explicitly checked and clean:
- No command/SQL/template injection: no `subprocess`, `os.system`, shell, SQL, or template rendering anywhere in the diff.
- No insecure deserialisation: only `json.loads` (on input lines and model output); no `pickle`, no `yaml`, no `eval`/`exec`.
- No hardcoded secrets: the README references `SEC_PORTFOLIO_BASE_URL`, `SEC_PORTFOLIO_MODEL`, `SEC_PORTFOLIO_API_KEY` by name only; no values appear in code or fixtures. Fixtures use documentation-range addresses and a synthetic `CORP\jdoe` identity.
- No broken access control or auth bypass: no auth surface exists — this is a single-user local CLI; `provider_from_env()` is only reached behind `--live`.
- No unsanitised input reaching a system call: the only syscall-adjacent operations are `Path.open` and `Path.write_text` on operator-supplied paths, and `Event(**{n: _value(...) for n in KINDS})` — the kwargs are restricted to the fixed `KINDS` names, so a hostile record cannot inject arbitrary `Event` fields.

The two MEDIUM items are worth a follow-up ticket (reject non-finite numbers in `_value`, and wrap candidate strings in the prompt with an explicit untrusted-data framing), but neither reaches the CRITICAL/HIGH bar that blocks this merge.

VERDICT: PASS

session_id: local-27ef98225facfddf23217c4bb76ad3cbf18ba6f4f7dba1a79ac42374aa95cbfa

