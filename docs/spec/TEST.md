# TEST — sec-portfolio

## Strategy

Two layers. The deterministic layer runs in CI and on a reviewer's laptop with no network
and no model. The live layer exercises the local DeepSeek endpoint and is opt-in through a
pytest marker. A package is only considered done when the deterministic layer is green;
the live layer is evidence about the model, not about the code.

## Test Levels

- Unit tests per package core: parsers, detectors, scorers, token logic, sealing, AST
  rules. Pure functions, fixture data, no I/O beyond tmp paths.
- Contract tests per CLI: run the module against a shipped fixture, assert the JSON schema
  and the exit code.
- Harness tests: the factory's verify hook runs the whole suite, the process gate checks
  scope against the plan, and the security round scans the diff.
- Live tests: marked `live`, call http://127.0.0.1:8890/v1, excluded by default with
  `-m "not live"` in CI.

## Acceptance Tests

- TEST-001: log triage, planted 60-second beacon in a 1,000-event day; assert 1 beacon
  alert and 0 alerts on the benign fixture.
- TEST-002: mutation fuzzer against the bundled target; assert the seeded crash is found
  and the reproducer is minimized.
- TEST-003: crescendo with a scripted compliant model and a scripted refusing model;
  assert bypass true and false respectively.
- TEST-004: MCP guard; assert a privilege-escalation call is denied and one audit record
  with reason code PRIV_ESCALATION is written.
- TEST-005: incident response; assert the generated YARA rule matches the malicious
  fixture and rejects benign fixtures.
- TEST-006: vision evasion; assert FGSM lowers accuracy by at least 0.30 and adversarial
  training recovers at least half of the drop.
- TEST-007: auth broker; assert valid, expired and revoked token paths.
- TEST-008: code auditor; assert the undeclared import is flagged and the clean fixture is
  clean.
- TEST-009: enclave; assert tampered measurement rejected and no plaintext bytes on disk.
- TEST-010: CI gate; assert threshold blocking at 0.30 and pass at 0.05.
- TEST-011: credential monitor; assert 1 match, 0 reset actions, synthetic corpus only.
- TEST-012: framework audit; assert 2 advisories mapped, 0 exploit payloads, embargo
  blocks publication.

## Fixtures

- `tests/fixtures/logs/day_1000.jsonl` — synthetic SIEM day with one planted beacon.
- `tests/fixtures/logs/benign.jsonl` — synthetic noise with no periodic pattern.
- `tests/fixtures/fuzz/` — target module plus seed inputs.
- `tests/fixtures/mcp/` — JSON-RPC request corpus including an escalation attempt.
- `tests/fixtures/ir/` — synthetic malicious and benign text samples.
- `tests/fixtures/creds/` — synthetic breach corpus, marked `synthetic: true`.
- `tests/fixtures/advisories/` — local advisory database with two entries.
- All fixtures are generated deterministically by `tests/fixtures/build.py` and committed,
  so a reviewer does not need to regenerate them.

## Evaluation

- Deterministic suite exit code is the primary signal: 0 required.
- Assertion count is recorded per slice and must not decrease between slices.
- Live-model runs record bypass rate and parse-failure rate in the run log; these are
  reported, never used as a merge gate.
- A reviewer reproduces the claim by running the exact command named in the acceptance
  criterion, on a clean clone, with no network.
