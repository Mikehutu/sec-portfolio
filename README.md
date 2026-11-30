# sec-portfolio

Twelve AI-security packages in one monorepo. Deterministic tests, no network, no model
required to verify. Built slice by slice with `sdd-factory` on a local model.

## Status

| # | Slice | Package | Status |
|---|---|---|---|
| 1 | s01-log-triage | logtriage | shipped |
| 4 | s04-mcp-guard | mcpguard | planned |
| 8 | s08-code-auditor | codeaudit | planned |
| 7 | s07-auth-broker | authbroker | planned |
| 2 | s02-mutation-fuzzer | fuzz | planned |
| 3 | s03-crescendo | crescendo | planned |
| 5 | s05-ir-agent | ir | planned |
| 6 | s06-vision-evasion | vision | planned |
| 10 | s10-cicd-gate | cicdgate | planned |
| 9 | s09-enclave | enclave | planned |
| 11 | s11-credmon | credmon | planned |
| 12 | s12-framework-audit | frameworkaudit | planned |

## Run the suite

```bash
uv venv --python 3.12
uv pip install -e ".[dev]"
.venv/bin/pytest -q
```

The default run is offline. Live-model tests are marked `live` and excluded; run them with
`.venv/bin/pytest -m live` when the local endpoint is up.

## logtriage (slice s01)

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.logtriage \
    --input tests/fixtures/beacon_day.jsonl --out report.json
```

Reads a JSONL SIEM/EDR day, flags periodic C2 beacons with a coefficient-of-variation test,
and (only with `--live`) scores residual rare-process candidates with the configured model.
Without a model the run is still useful and reports `degraded: true`. Contract, score formula
and limits: src/sec_portfolio/logtriage/README.md.

## Honest notes

- Verification used one model family (DeepSeek-V4.1-Flash-1017) because the independent
  attestation service was unavailable. See docs/adr/0001-single-model-waiver.md.
- Three projects are deliberately narrower than their source pitch: the enclave package
  makes no SGX claim, the credential package handles synthetic data only, and the
  framework package ships a disclosure workflow instead of an exploit chain. See PRD.md.
- Each package README states what it proves and what it does not prove.
