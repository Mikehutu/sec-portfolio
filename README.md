<p align="center">
  <img src="docs/assets/hero-banner.svg" alt="sec-portfolio: 12 Deterministic AI Cybersecurity Packages" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/Packages-12%2F12%20Complete-10b981?style=flat-square" alt="12/12 Complete" />
  <img src="https://img.shields.io/badge/Tests-291%20Passing-10b981?style=flat-square" alt="291 Tests Passing" />
  <img src="https://img.shields.io/badge/Lint-Ruff%20Clean-38bdf8?style=flat-square" alt="Ruff Clean" />
  <img src="https://img.shields.io/badge/Network-Offline--First-6366f1?style=flat-square" alt="Offline-First" />
</p>

## What is this? (Explain Like I'm 5)

Imagine you built a team of helpful AI robots to run your office. They read logs, write code, call tools, and talk to users. Now imagine someone tries to trick those robots—by hiding secret commands in a message, making them run dangerous code, stealing their keys, or sneaking past a camera.

**`sec-portfolio`** is a toolbox of **12 small, self-contained security tools** that protect against those exact problems:

- **Every tool works completely offline** on your own laptop—no paid API keys, no cloud accounts, and no live targets required.
- **Every tool has its own folder and its own beginner-friendly README** under `src/sec_portfolio/<tool>/README.md`.
- **Every claim is backed by real code and automated tests** (`291` passing tests, `0` skipped, with an automatic network blocker so tests can never cheat by calling the internet).

---

## Architecture Overview

<p align="center">
  <img src="docs/assets/architecture.svg" alt="3-Tier Architecture of sec-portfolio" width="100%" />
</p>

---

## The 12 Tools (Click any tool for its ELI5 guide & CLI)

| # | Tool | Folder & README | ELI5 — What it does in one sentence | Tests |
|---|---|---|---|---|
| 1 | **AI Log Parser & Triage Agent** | [`src/sec_portfolio/logtriage/`](src/sec_portfolio/logtriage/README.md) | Watches server logs like a heartbeat monitor to spot malware "phoning home" on a steady rhythm. | [`test_log_triage.py`](tests/test_log_triage.py) |
| 2 | **LLM-Guided Mutation Fuzzer** | [`src/sec_portfolio/fuzz/`](src/sec_portfolio/fuzz/README.md) | Shakes a parser with mutated inputs until it crashes, then shrinks the crash to the tiniest reproducer. | [`test_mutation_fuzzer.py`](tests/test_mutation_fuzzer.py) |
| 3 | **Multi-Turn Crescendo Harness** | [`src/sec_portfolio/crescendo/`](src/sec_portfolio/crescendo/README.md) | Tests whether a chatbot can be nudged step-by-step across multiple turns into echoing a secret test word. | [`test_crescendo.py`](tests/test_crescendo.py) |
| 4 | **MCP Tool Poisoning Proxy** | [`src/sec_portfolio/mcpguard/`](src/sec_portfolio/mcpguard/README.md) | A strict bouncer sitting between an AI agent and its tools, blocking bad arguments, path escapes, and tool tampering. | [`test_mcp_guard.py`](tests/test_mcp_guard.py) |
| 5 | **Automated Incident Response Agent** | [`src/sec_portfolio/ir/`](src/sec_portfolio/ir/README.md) | Pulls clues (IPs, domains, paths) from a suspicious file, writes a YARA detection rule, builds a timeline, and mocks host isolation. | [`test_ir_agent.py`](tests/test_ir_agent.py) |
| 6 | **Vision Model Evasion Generator** | [`src/sec_portfolio/vision/`](src/sec_portfolio/vision/README.md) | Adds tiny mathematical nudges to fool a pure-NumPy classifier, then retrains it to resist those nudges. | [`test_vision_evasion.py`](tests/test_vision_evasion.py) |
| 7 | **Ephemeral Agent Auth Broker** | [`src/sec_portfolio/authbroker/`](src/sec_portfolio/authbroker/README.md) | Hands out 5-minute temporary keycards (JWTs) to AI agents so a stolen keycard expires fast and can be revoked. | [`test_auth_broker.py`](tests/test_auth_broker.py) |
| 8 | **AI-Generated Code Auditor** | [`src/sec_portfolio/codeaudit/`](src/sec_portfolio/codeaudit/README.md) | Reads Python code's structure (AST) to catch made-up packages, dangerous calls (`eval`, `shell=True`), and emits an AI-SBOM. | [`test_code_auditor.py`](tests/test_code_auditor.py) |
| 9 | **Secure Enclave Inference Engine** | [`src/sec_portfolio/enclave/`](src/sec_portfolio/enclave/README.md) | Locks model weights in an AES-GCM vault bound to a SHA-256 fingerprint (software reference contract; no SGX hardware claimed). | [`test_enclave.py`](tests/test_enclave.py) |
| 10 | **CI/CD Adversarial Fuzzing Gate** | [`src/sec_portfolio/cicdgate/`](src/sec_portfolio/cicdgate/README.md) | Runs 48 benign test probes before a code merge and blocks the build if too many slip through. | [`test_cicd_gate.py`](tests/test_cicd_gate.py) |
| 11 | **Credential Exposure Monitor** | [`src/sec_portfolio/credmon/`](src/sec_portfolio/credmon/README.md) | Checks synthetic IAM keys against a synthetic hashed leak list using privacy-preserving 5-char prefixes (notification-only). | [`test_credmon.py`](tests/test_credmon.py) |
| 12 | **Framework Advisory Auditor** | [`src/sec_portfolio/frameworkaudit/`](src/sec_portfolio/frameworkaudit/README.md) | Checks pinned AI library versions against an offline vulnerability list and blocks publishing until a fix is out. | [`test_framework_audit.py`](tests/test_framework_audit.py) |

---

## Quickstart (2 Minutes)

```bash
# 1. Create a virtual environment and install dependencies
uv venv --python 3.12
uv pip install -e ".[dev,yara]"

# 2. Run the entire 291-test offline suite
.venv/bin/pytest -q

# 3. Try any tool directly from the command line
PYTHONPATH=src .venv/bin/python -m sec_portfolio.logtriage \
    --input tests/fixtures/beacon_day.jsonl --out /tmp/report.json
PYTHONPATH=src .venv/bin/python -m sec_portfolio.fuzz --iterations 500 --seed 7
PYTHONPATH=src .venv/bin/python -m sec_portfolio.codeaudit \
    tests/fixtures/audit/hallucinated.py --declared pydantic
PYTHONPATH=src .venv/bin/python -m sec_portfolio.vision --eps 0.15
```

Every tool's exact CLI flags, exit codes, and sample commands are documented inside its own folder README linked in the table above.

---

## Safety, Ethics & Honest Engineering

Three of the original 12 hiring-post ideas were intentionally reshaped to stay safe, legal, and honest (see [`PRD.md`](PRD.md) and [`MISSION.md`](MISSION.md)):

- **`enclave` (Project 9):** Consumer x86/ARM hosts do not expose Intel SGX or Arm CCA realms, so this package ships a hardware-agnostic `TEEProvider` contract + AES-GCM sealing + mock attestation and states up front that it makes **no SGX/TEE hardware isolation claim**.
- **`credmon` (Project 11):** Scraping dark-web leaks or automating password resets on accounts you do not own is unsafe and illegal. This package strictly enforces `synthetic: true` corpora, uses HIBP-style 5-hex k-anonymity buckets, and contains **zero reset/rotate/disable code paths**.
- **`frameworkaudit` (Project 12):** Instead of zero-day exploits or pre-fix teardowns, this package maps pinned versions against an offline OSV/GHSA advisory database and enforces an ISO/IEC 29147 embargo state machine that refuses publication until `fixed` or `published`.

### Independent Verification

- Early Tier A slices (`s01`, `s04`, `s07`, `s08`) were initially built under a single-model waiver ([`docs/adr/0001-single-model-waiver.md`](docs/adr/0001-single-model-waiver.md)).
- All **12/12 packages** have since been independently audited in isolated read-only verification runs by `gemini-4-hydrogen-high`, with every finding remediated, regression-tested, and re-verified to **PASS** (`291 passed`, `0 failed`, `ruff check` and `ruff format --check` clean).
- Every package README explicitly lists both **What this proves** and **What this does not prove**.

---

## Related Security Projects

- **[`model-integrity-toolkit`](https://github.com/Mikehutu/model-integrity-toolkit)** (`mit`) — Completeness-aware baseline & payload SHA-256 verification gate for local HuggingFace, GGUF, ONNX, and fileset model caches (68 tests, zero dependencies).
- **[`agent-security-audit`](https://github.com/Mikehutu/agent-security-audit)** (`asa`) — Read-only host & AI-agent security scanner plus a one-click global `.env` secret-file protection hook across Claude, Antigravity, Cursor, Codex, Hermes, Pi, OpenCode, and more.
