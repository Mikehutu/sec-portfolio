# Research index — sec-portfolio

Twelve research notes, one per slice. Each note states prior art, the technique we adopt, the
feasibility limits of this hardware, the design decisions the research forces, and the claims
we can and cannot make. Plans are written against these notes; a plan that contradicts its
note is a defect.

| Slice | Note | Technique adopted | Anchor sources |
|---|---|---|---|
| s01 log-triage | [s01](s01-log-triage.md) | RITA-style coefficient-of-variation beacon score, model only on residuals | flowscope/RITA, Sigma, CORTEX |
| s02 mutation-fuzzer | [s02](s02-mutation-fuzzer.md) | Black-box mutation stages plus LLM edge-case channel, `ddmin` minimiser | FuzzGPT, TitanFuzz, AFL++, Delta Debugging |
| s03 crescendo | [s03](s03-crescendo.md) | Turn-split escalation with deterministic canary scoring | Crescendo, PAIR, MT-JailBench |
| s04 mcp-guard | [s04](s04-mcp-guard.md) | JSON-RPC proxy, deny-by-default allowlist, description hash pin | Invariant tool poisoning, MCP-Scan, MCP spec, OWASP |
| s05 ir-agent | [s05](s05-ir-agent.md) | IOC extraction, precise YARA rules, NIST phase timeline, mock containment | YARA docs, MISP, NIST SP 800-61r3 |
| s06 vision-evasion | [s06](s06-vision-evasion.md) | FGSM with analytic gradients, PGD adversarial training, honest evaluation | Goodfellow, Madry, Athalye, Carlini |
| s07 auth-broker | [s07](s07-auth-broker.md) | Client-credentials JWT, algorithm pinning, `jti` revocation, scope checks | RFC 6749, RFC 8725, RFC 7009, SPIFFE |
| s08 code-auditor | [s08](s08-code-auditor.md) | AST dependency provenance, dangerous-call rules, CycloneDX SBOM | Package-hallucination study, Semgrep, CycloneDX |
| s09 enclave | [s09](s09-enclave.md) | AES-GCM sealing, SHA-256 measurement binding, mock attestation, no SGX claim | SGX deprecation, SEV-SNP, Arm CCA, confidential inference |
| s10 cicd-gate | [s10](s10-cicd-gate.md) | Probe/detector split, canary bypass detection, threshold + Wilson interval | PyRIT, Garak, HarmBench |
| s11 credmon | [s11](s11-credmon.md) | Synthetic corpus only, k-anonymity hash bucketing, notification-only | HIBP, TruffleHog, AWS IAM, EDPB 9/2022 |
| s12 framework-audit | [s12](s12-framework-audit.md) | Local advisory DB, ecosystem-aware version ranges, embargo state machine | OSV, GHSA, ISO 29147, CVSS v4 |

## Cross-cutting decisions

1. **Deterministic core, model at the edge.** Every note reaches the same conclusion: the
   decision that matters must be arithmetic or structural, and the model is used only where a
   rule cannot express intent.
2. **No judge model where a canary works.** s03 and s10 both replace model-as-judge with a
   marker match, because a judge from the same family shares the target's blind spot.
3. **Synthetic data everywhere.** s02, s05, s11 and s12 use fixtures, not live targets or real
   data. This is a scope decision, not a limitation to be worked around.
4. **No hardware claim without hardware.** s09 ships the software contract and says plainly
   that the host has no TEE.
5. **Publication is a state machine.** s12 refuses to emit a public artefact while a finding
   is under embargo; the report writer enforces it in code.

## Research gaps

- No analyst study for s01; detection quality on real telemetry is unknown.
- No coverage instrumentation for s02, so the fuzzer is black-box by design.
- No hardware attestation path for s09; the mock verifier is consistency-checking only.
- No live advisory feed for s12; the local database is small on purpose.
