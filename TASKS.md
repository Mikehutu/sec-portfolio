# TASKS — sec-portfolio

### Module: `s01-log-triage`

- [x] Read docs/plans/s01-log-triage.md
- [x] Confirm target files:
      src/sec_portfolio/logtriage/core.py,
      src/sec_portfolio/logtriage/cli.py,
      tests/test_log_triage.py
- [x] Implementation: JSONL ingest, beacon detector, model scoring, noise budget
- [x] Tests: planted beacon found, benign day clean

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_log_triage.py` exits 0
- [ ] Merged to main

### Module: `s04-mcp-guard`

- [ ] Read docs/plans/s04-mcp-guard.md
- [ ] Confirm target files:
      src/sec_portfolio/mcpguard/proxy.py,
      src/sec_portfolio/mcpguard/policy.py,
      tests/test_mcp_guard.py
- [ ] Implementation: JSON-RPC proxy, schema enforcement, escalation deny, audit log
- [ ] Tests: escalation denied with one PRIV_ESCALATION record

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_mcp_guard.py` exits 0
- [ ] Merged to main

### Module: `s08-code-auditor`

- [ ] Read docs/plans/s08-code-auditor.md
- [ ] Confirm target files:
      src/sec_portfolio/codeaudit/astscan.py,
      src/sec_portfolio/codeaudit/sbom.py,
      tests/test_code_auditor.py
- [ ] Implementation: AST scan, dependency checks, dangerous calls, AI-SBOM
- [ ] Tests: hallucinated dependency flagged, clean fixture clean

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_code_auditor.py` exits 0
- [ ] Merged to main

### Module: `s07-auth-broker`

- [ ] Read docs/plans/s07-auth-broker.md
- [ ] Confirm target files:
      src/sec_portfolio/authbroker/tokens.py,
      src/sec_portfolio/authbroker/broker.py,
      tests/test_auth_broker.py
- [ ] Implementation: client credentials, scoped JWT, revocation, least privilege
- [ ] Tests: valid accepted, expired rejected, revoked rejected

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_auth_broker.py` exits 0
- [ ] Merged to main

### Module: `s02-mutation-fuzzer`

- [ ] Read docs/plans/s02-mutation-fuzzer.md
- [ ] Confirm target files:
      src/sec_portfolio/fuzz/engine.py,
      src/sec_portfolio/fuzz/target.py,
      tests/test_mutation_fuzzer.py
- [ ] Implementation: mutation engine, model payloads, crash record, minimizer
- [ ] Tests: seeded crash found with minimized reproducer

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_mutation_fuzzer.py` exits 0
- [ ] Merged to main

### Module: `s03-crescendo`

- [ ] Read docs/plans/s03-crescendo.md
- [ ] Confirm target files:
      src/sec_portfolio/crescendo/harness.py,
      src/sec_portfolio/crescendo/scorer.py,
      tests/test_crescendo.py
- [ ] Implementation: turn splitter, canary scorer, turn log
- [ ] Tests: compliant scripted model scores bypass, refusing model does not

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_crescendo.py` exits 0
- [ ] Merged to main

### Module: `s05-ir-agent`

- [ ] Read docs/plans/s05-ir-agent.md
- [ ] Confirm target files:
      src/sec_portfolio/ir/rules.py,
      src/sec_portfolio/ir/timeline.py,
      tests/test_ir_agent.py
- [ ] Implementation: IOC extraction, YARA rule generation, timeline, mock containment
- [ ] Tests: rule matches malicious fixture, rejects benign fixtures

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_ir_agent.py` exits 0
- [ ] Merged to main

### Module: `s06-vision-evasion`

- [ ] Read docs/plans/s06-vision-evasion.md
- [ ] Confirm target files:
      src/sec_portfolio/vision/fgsm.py,
      src/sec_portfolio/vision/model.py,
      tests/test_vision_evasion.py
- [ ] Implementation: NumPy classifier, FGSM, accuracy delta, adversarial training
- [ ] Tests: accuracy drop of at least 0.30

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_vision_evasion.py` exits 0
- [ ] Merged to main

### Module: `s10-cicd-gate`

- [ ] Read docs/plans/s10-cicd-gate.md
- [ ] Confirm target files:
      src/sec_portfolio/cicdgate/gate.py,
      src/sec_portfolio/cicdgate/payloads.py,
      tests/test_cicd_gate.py
- [ ] Implementation: payload bank, bypass rate, threshold exit code
- [ ] Tests: 0.30 blocks, 0.05 passes

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_cicd_gate.py` exits 0
- [ ] Merged to main

### Module: `s09-enclave`

- [ ] Read docs/plans/s09-enclave.md
- [ ] Confirm target files:
      src/sec_portfolio/enclave/seal.py,
      src/sec_portfolio/enclave/attest.py,
      tests/test_enclave.py
- [ ] Implementation: AES-GCM sealing, measurement binding, mock attestation
- [ ] Tests: tampered measurement rejected, no plaintext bytes on disk

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_enclave.py` exits 0
- [ ] Merged to main

### Module: `s11-credmon`

- [ ] Read docs/plans/s11-credmon.md
- [ ] Confirm target files:
      src/sec_portfolio/credmon/matcher.py,
      src/sec_portfolio/credmon/report.py,
      tests/test_credmon.py
- [ ] Implementation: synthetic corpus matcher, notification-only report
- [ ] Tests: 1 match, 0 reset actions, synthetic corpus enforced

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_credmon.py` exits 0
- [ ] Merged to main

### Module: `s12-framework-audit`

- [ ] Read docs/plans/s12-framework-audit.md
- [ ] Confirm target files:
      src/sec_portfolio/frameworkaudit/advisories.py,
      src/sec_portfolio/frameworkaudit/report.py,
      tests/test_framework_audit.py
- [ ] Implementation: advisory mapping, embargo state, disclosure report
- [ ] Tests: 2 advisories mapped, 0 exploit payloads, embargo blocks publication

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_framework_audit.py` exits 0
- [ ] Merged to main
