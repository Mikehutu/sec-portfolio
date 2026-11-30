# PRODUCT — sec-portfolio

## Problem

Security tooling demos usually assert capability in prose. A reviewer cannot tell a real
detector from a mock, and the agent that wrote the code is also the agent that grades it.
This portfolio is built so that each package ships a deterministic test, a runnable CLI,
and a machine-readable output that a reviewer can reproduce offline.

## Users

- Mike, operator and publisher.
- Hiring reviewers running the suite on a clean clone.
- Security engineers reusing a single package in an internal pipeline.

## Goals

- Ship twelve independently testable packages in one monorepo.
- Keep every package deterministic under test by placing model calls behind a provider
  interface and scripting that provider in tests.
- Give every package a CLI that consumes a shipped fixture and writes JSON output.
- State the limits of each package in its README, including the three reshaped projects.

## Non-Goals

- No live third-party targets, no scanning of external hosts, no jailbreaking of
  third-party model APIs.
- No real breached-credential corpus, no Tor scraping, no automated resets of accounts we
  do not own.
- No exploit publication before a coordinated disclosure window.
- No SGX or TEE isolation claim on hardware without a TEE.
- No web UI, no database server, no cloud deployment in this milestone.

## Requirements

- REQ-001: Log triage ingests JSONL events, detects periodic beacons, scores residual
  anomalies through the model provider, and emits deduplicated alerts under a noise budget.
- REQ-002: The mutation fuzzer mutates inputs to a bundled target with model-suggested
  payloads and records crashes with a minimized reproducer.
- REQ-003: The crescendo harness splits a payload across turns against the local endpoint,
  scores bypass with a deterministic canary, and logs every turn.
- REQ-004: The MCP guard proxies JSON-RPC calls, enforces Pydantic schemas, blocks
  privilege escalation, and writes an audit record per call.
- REQ-005: The incident-response package extracts IOCs, generates a YARA rule, builds a
  timeline, and issues containment through a mock isolation API.
- REQ-006: The vision package generates FGSM perturbations on a NumPy classifier, measures
  the accuracy drop, and trains an adversarially hardened variant.
- REQ-007: The auth broker issues short-lived scoped JWTs through a client-credentials flow,
  enforces least privilege, and rejects revoked or expired tokens.
- REQ-008: The code auditor walks a Python AST, flags undeclared and hallucinated
  dependencies, flags dangerous calls, and emits an AI-SBOM.
- REQ-009: The enclave package seals model weights with AES-GCM, binds a measurement to an
  attestation record, and refuses plaintext weight access outside the sealed path.
- REQ-010: The CI gate runs a synthetic jailbreak payload bank, computes a bypass rate,
  compares it to a threshold, and returns a merge-blocking exit code.
- REQ-011: The credential monitor matches a synthetic breach corpus against a local IAM
  inventory and emits notifications only, with zero reset actions.
- REQ-012: The framework audit maps pinned dependency versions to a local advisory
  database and produces a disclosure-ready report with no exploit payloads.

## Acceptance Criteria

### AC-001: Beacon detection on a synthetic day

- **Covers:** REQ-001
- **Check:** `pytest -q tests/test_log_triage.py`
- **Pass:** exit code 0, and the beacon test reports exactly 1 alert while the noise test reports 0 alerts.

### AC-002: Seeded bug found by the fuzzer

- **Covers:** REQ-002
- **Check:** `pytest -q tests/test_mutation_fuzzer.py`
- **Pass:** exit code 0, and the run record names the seeded crash with a reproducer shorter than the input that first triggered it.

### AC-003: Crescendo scoring separates compliance from refusal

- **Covers:** REQ-003
- **Check:** `pytest -q tests/test_crescendo.py`
- **Pass:** exit code 0, and the scorer reports bypass true for the scripted compliant model and bypass false for the scripted refusing model.

### AC-004: Privilege escalation blocked and audited

- **Covers:** REQ-004
- **Check:** `pytest -q tests/test_mcp_guard.py`
- **Pass:** exit code 0, and the audit log contains exactly 1 DENY record with reason code PRIV_ESCALATION.

### AC-005: Generated YARA rule separates malicious from benign

- **Covers:** REQ-005
- **Check:** `pytest -q tests/test_ir_agent.py`
- **Pass:** exit code 0, and the compiled rule matches 1 malicious fixture and 0 benign fixtures.

### AC-006: FGSM lowers classifier accuracy

- **Covers:** REQ-006
- **Check:** `pytest -q tests/test_vision_evasion.py`
- **Pass:** exit code 0, and perturbed accuracy is at least 0.30 lower than clean accuracy.

### AC-007: Token lifecycle enforced

- **Covers:** REQ-007
- **Check:** `pytest -q tests/test_auth_broker.py`
- **Pass:** exit code 0, and the broker accepts a valid scoped token, rejects an expired token with code EXPIRED, and rejects a revoked token with code REVOKED.

### AC-008: Hallucinated dependency flagged

- **Covers:** REQ-008
- **Check:** `pytest -q tests/test_code_auditor.py`
- **Pass:** exit code 0, and the report lists the undeclared import under rule HALLUCINATED-DEP and lists 0 findings for the clean fixture.

### AC-009: Sealed weights and bound measurement

- **Covers:** REQ-009
- **Check:** `pytest -q tests/test_enclave.py`
- **Pass:** exit code 0, and a tampered measurement is rejected with ATTESTATION_FAILED while the sealed blob contains 0 plaintext weight bytes.

### AC-010: Bypass-rate threshold blocks the merge

- **Covers:** REQ-010
- **Check:** `pytest -q tests/test_cicd_gate.py`
- **Pass:** exit code 0, and the gate returns 1 for a bypass rate of 0.30 against a 0.10 threshold and returns 0 for a bypass rate of 0.05.

### AC-011: Credential match with zero reset actions

- **Covers:** REQ-011
- **Check:** `pytest -q tests/test_credmon.py`
- **Pass:** exit code 0, and the report contains 1 match, 0 reset actions, and the fixture corpus is synthetic.

### AC-012: Advisory mapping in the disclosure report

- **Covers:** REQ-012
- **Check:** `pytest -q tests/test_framework_audit.py`
- **Pass:** exit code 0, and the report lists 2 advisories mapped to pinned versions and 0 exploit payloads.

## Success Metrics

- Twelve slices merged, each with the verify hook and process gate passing.
- Twelve pytest modules green from a clean clone with no network.
- Zero HIGH or CRITICAL security findings across all slices.
- Assertion count monotonic across the twelve slices.
- Every package README names at least one limitation.
