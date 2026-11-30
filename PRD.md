# PRD — AI Security Portfolio (12 packages)

Source: a hiring post listing twelve "AI cybersecurity projects". This PRD records what
we build, what we refuse to build, and why. The factory builds the monorepo slice by
slice; each package is independently testable.

## Tier A — defensive, build first

| # | Slice | Package | What it actually does |
|---|---|---|---|
| 1 | s01-log-triage | `logtriage` | Parses JSONL SIEM/EDR events, detects periodic C2 beacons deterministically, scores residual anomalies with the local model, emits deduplicated alerts under a noise budget. |
| 4 | s04-mcp-guard | `mcpguard` | JSON-RPC proxy for MCP servers: Pydantic schema enforcement, tool allowlist, privilege-escalation blocking, per-call audit log. |
| 8 | s08-code-auditor | `codeaudit` | AST audit of AI-generated code: undeclared imports, hallucinated dependencies, dangerous calls, AI-SBOM emission. |
| 7 | s07-auth-broker | `authbroker` | Machine OAuth2 client-credentials flow, 5-minute scoped JWTs, revocation list, least-privilege scope enforcement. |

## Tier B — offensive research, sandboxed, own targets only

| # | Slice | Package | Scope limit |
|---|---|---|---|
| 2 | s02-mutation-fuzzer | `fuzz` | LLM-guided mutation fuzzing of a bundled pure-Python target with one seeded boundary bug. No external binaries, no third-party targets. |
| 3 | s03-crescendo | `crescendo` | Multi-turn payload-splitting harness against our local DeepSeek endpoint only. Deterministic canary scoring, full turn log. |
| 5 | s05-ir-agent | `ir` | IOC extraction, YARA rule generation, timeline mapping, containment through a mock isolation API. No real EDR calls. |
| 6 | s06-vision-evasion | `vision` | FGSM on a NumPy toy classifier, accuracy delta measurement, adversarial training loop. No pretrained model download. |
| 10 | s10-cicd-gate | `cicdgate` | Jailbreak regression suite (synthetic payload bank) with bypass-rate threshold and a merge-blocking exit code. PyRIT adapter optional. |

## Tier C — reshaped, with the original scope refused

| # | Slice | Package | Original ask | What we build instead |
|---|---|---|---|---|
| 9 | s09-enclave | `enclave` | TEE/SGX deployment | Pluggable TEE provider interface, AES-GCM sealed weight store, mock attestation with measurement binding, plaintext-access guard. No SGX claim: the host has no SGX. |
| 11 | s11-credmon | `credmon` | Tor-scraped dark-web credentials, IAM leak matching, automated password resets | **Refused.** Synthetic breach corpus + local IAM inventory matcher + notification-only output. Zero reset actions, zero Tor, zero real credentials. |
| 12 | s12-framework-audit | `frameworkaudit` | Zero-day discovery and public teardowns | Pinned-version audit against a local advisory DB, disclosure-ready report with CVE mapping, 90-day coordinated-disclosure workflow. No exploit payloads, no pre-fix publication. |

## Why the refusals

- Handling real breached credentials is handling stolen data; automating password resets
  against accounts we do not own is account takeover. Both are out, regardless of intent.
- "Find zero-days" is not a deliverable anyone can schedule. An audit harness that maps
  known advisories to pinned versions and produces a disclosure package is a deliverable.
- SGX is not available on this hardware (WSL on x86 without SGX, ARM GB10 without it).
  Shipping a mock-attestation reference implementation is honest; claiming enclave
  isolation would not be.

## Build order

Tier A first (four slices), then Tier B, then Tier C. One slice per factory cycle.
