# DELIVERY — sec-portfolio

## Milestones

- M1, defensive core: slices 1, 4, 7, 8 merged; suite green; one package README published
  per slice. Target: first factory night.
- M2, offensive research: slices 2, 3, 5, 6, 10 merged with fixtures only and consent
  gates on live tests.
- M3, reshaped projects: slices 9, 11, 12 merged with their limitation sections, the
  single-model waiver ADR, and the disclosure workflow document.

## Slices

- SLICE-001: `logtriage` — JSONL ingest, beacon detector, model scoring, noise budget.
- SLICE-002: `fuzz` — mutation engine, model-suggested payloads, crash record, minimizer.
- SLICE-003: `crescendo` — multi-turn splitter, canary scorer, turn log.
- SLICE-004: `mcpguard` — JSON-RPC proxy, Pydantic schema enforcement, escalation deny,
  audit log.
- SLICE-005: `ir` — IOC extraction, YARA rule generation, timeline, mock containment.
- SLICE-006: `vision` — FGSM on a NumPy classifier, accuracy delta, adversarial training.
- SLICE-007: `authbroker` — client credentials, scoped 300-second JWT, revocation list.
- SLICE-008: `codeaudit` — AST scan, dependency checks, dangerous calls, AI-SBOM.
- SLICE-009: `enclave` — AES-GCM sealing, measurement binding, mock attestation.
- SLICE-010: `cicdgate` — synthetic payload bank, bypass rate, threshold exit code.
- SLICE-011: `credmon` — synthetic corpus matcher, notification-only report.
- SLICE-012: `frameworkaudit` — advisory mapping, embargo state, disclosure report.

## Dependencies

- Python 3.12, uv-managed virtual environment.
- Runtime: pydantic, cryptography. Dev: pytest, ruff. Optional: yara-python.
- Local model endpoint http://127.0.0.1:8890/v1 serving DeepSeek-V4.1-Flash-1017 for the
  builder, validator and security phases.
- `pi` CLI at /home/mikehutu/.local/bin/pi with the factory phase policy at
  /home/mikehutu/projects/sdd-factory/docs/pi-sdd-policy.ts.
- sdd-factory 0.27.0 at /home/mikehutu/projects/sdd-factory.

## Risks

- Local model quality on a full slice: mitigation is a narrow plan with named target files
  and one command-bound acceptance criterion per package.
- Validator evidence contract: mitigation is the deterministic verify hook, which fails
  closed before the validator is asked.
- Dependency availability offline: mitigation is a two-dependency runtime surface and a
  vendored advisory fixture instead of a live CVE feed.
- Offensive misuse: mitigation is fixtures only, a socket guard, and a README boundary.
- Long overnight run drift: mitigation is one slice per cycle, a monotonic assertion
  ratchet, and a hard stop after three consecutive failures.

## Definition of Done

- All twelve slices merged to `main` with the process gate and security round passing.
- `pytest -q` exits 0 on a clean clone with no network.
- Each package has a README with a "What this proves" and a "What this does not prove"
  section.
- docs/adr/0001-single-model-waiver.md exists and names the waived gate.
- docs/DISCLOSURE.md states the coordinated-disclosure policy for slice 12.
- The factory ledger for each slice records the verify command, the validator verdict and
  the merge commit.
