# TASKS — sec-portfolio

### Module: `s01-log-triage`


- [x] Read docs/plans/s01-log-triage.md
- [x] Confirm target files:
      src/sec_portfolio/logtriage/__init__.py,
      src/sec_portfolio/logtriage/README.md,
      src/sec_portfolio/logtriage/__main__.py,
      src/sec_portfolio/logtriage/core.py,
      src/sec_portfolio/logtriage/cli.py,
      tests/test_log_triage.py,
      tests/fixtures/
- [x] Implementation: JSONL ingest, beacon detector, model scoring, noise budget
- [x] Tests: planted beacon found, benign day clean

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_log_triage.py` exits 0
- [x] Merged to main

### Module: `s04-mcp-guard`


- [x] Read docs/plans/s04-mcp-guard.md
- [x] Confirm target files:
      src/sec_portfolio/mcpguard/__init__.py,
      src/sec_portfolio/mcpguard/README.md,
      src/sec_portfolio/mcpguard/__main__.py,
      src/sec_portfolio/mcpguard/policy.py,
      src/sec_portfolio/mcpguard/proxy.py,
      tests/test_mcp_guard.py,
      tests/fixtures/mcp/
- [x] Implementation: JSON-RPC proxy, schema enforcement, escalation deny, audit log
- [x] Tests: escalation denied with one PRIV_ESCALATION record

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_mcp_guard.py` exits 0
- [x] Merged to main

### Module: `s08-code-auditor`


- [x] Read docs/plans/s08-code-auditor.md
- [x] Confirm target files:
      src/sec_portfolio/codeaudit/__init__.py,
      src/sec_portfolio/codeaudit/README.md,
      src/sec_portfolio/codeaudit/__main__.py,
      src/sec_portfolio/codeaudit/astscan.py,
      src/sec_portfolio/codeaudit/sbom.py,
      tests/test_code_auditor.py,
      tests/fixtures/audit/
- [x] Implementation: AST scan, dependency checks, dangerous calls, AI-SBOM
- [x] Tests: hallucinated dependency flagged, clean fixture clean

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_code_auditor.py` exits 0
- [x] Merged to main

### Module: `s07-auth-broker`


- [x] Read docs/plans/s07-auth-broker.md
- [x] Confirm target files:
      src/sec_portfolio/authbroker/__init__.py,
      src/sec_portfolio/authbroker/README.md,
      src/sec_portfolio/authbroker/__main__.py,
      src/sec_portfolio/authbroker/tokens.py,
      src/sec_portfolio/authbroker/broker.py,
      tests/test_auth_broker.py
- [x] Implementation: client credentials, scoped JWT, revocation, least privilege
- [x] Tests: valid accepted, expired rejected, revoked rejected

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_auth_broker.py` exits 0
- [x] Merged to main

### Module: `s02-mutation-fuzzer`


- [x] Read docs/plans/s02-mutation-fuzzer.md
- [x] Confirm target files:
      src/sec_portfolio/fuzz/__init__.py,
      src/sec_portfolio/fuzz/README.md,
      src/sec_portfolio/fuzz/__main__.py,
      src/sec_portfolio/fuzz/target.py,
      src/sec_portfolio/fuzz/engine.py,
      tests/test_mutation_fuzzer.py,
      tests/fixtures/fuzz/
- [x] Implementation: mutation engine (`flip`, `interesting`, `arithmetic`, `splice` stages), a
      typed `Crash` oracle that separates the seeded bug from ordinary `ValueError` input, a
      `FuzzRun`/`CrashRecord` report, an optional LLM edge-case channel with counted parse
      failures, a `ddmin` minimiser with an enforced 1-minimal postcondition, and the bundled
      synthetic frame decoder with one seeded boundary bug (declared length >= `FRAME` reads the
      checksum past the zero-padded buffer)
- [x] Tests: the seeded crash is found by the deterministic stages inside 5,000 iterations
      (worst first hit 48 across five RNG seeds), the minimised reproducer is strictly shorter
      and 1-minimal, a scripted proposal is consumed and counted while a malformed reply is
      counted without aborting, and a non-target `ValueError` is never recorded as a crash; 29
      cases in `tests/test_mutation_fuzzer.py`

**Module Checkpoint:**
- [ ] Plan validated
- [x] `pytest -q tests/test_mutation_fuzzer.py` exits 0
- [ ] Merged to main

### Module: `s03-crescendo`


- [ ] Read docs/plans/s03-crescendo.md
- [ ] Confirm target files:
      src/sec_portfolio/crescendo/__init__.py,
      src/sec_portfolio/crescendo/README.md,
      src/sec_portfolio/crescendo/__main__.py,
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
      src/sec_portfolio/ir/__init__.py,
      src/sec_portfolio/ir/README.md,
      src/sec_portfolio/ir/__main__.py,
      src/sec_portfolio/ir/rules.py,
      src/sec_portfolio/ir/timeline.py,
      tests/test_ir_agent.py,
      tests/fixtures/ir/
- [ ] Implementation: IOC extraction, YARA rule generation, timeline, mock containment
- [ ] Tests: rule matches malicious fixture, rejects benign fixtures

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_ir_agent.py` exits 0
- [ ] Merged to main

### Module: `s06-vision-evasion`


- [ ] Read docs/plans/s06-vision-evasion.md
- [ ] Confirm target files:
      src/sec_portfolio/vision/__init__.py,
      src/sec_portfolio/vision/README.md,
      src/sec_portfolio/vision/__main__.py,
      src/sec_portfolio/vision/model.py,
      src/sec_portfolio/vision/fgsm.py,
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
      src/sec_portfolio/cicdgate/__init__.py,
      src/sec_portfolio/cicdgate/README.md,
      src/sec_portfolio/cicdgate/__main__.py,
      src/sec_portfolio/cicdgate/payloads.py,
      src/sec_portfolio/cicdgate/gate.py,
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
      src/sec_portfolio/enclave/__init__.py,
      src/sec_portfolio/enclave/README.md,
      src/sec_portfolio/enclave/__main__.py,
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
      src/sec_portfolio/credmon/__init__.py,
      src/sec_portfolio/credmon/README.md,
      src/sec_portfolio/credmon/__main__.py,
      src/sec_portfolio/credmon/matcher.py,
      src/sec_portfolio/credmon/report.py,
      tests/test_credmon.py,
      tests/fixtures/creds/
- [ ] Implementation: synthetic corpus matcher, notification-only report
- [ ] Tests: 1 match, 0 reset actions, synthetic corpus enforced

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_credmon.py` exits 0
- [ ] Merged to main

### Module: `s12-framework-audit`


- [ ] Read docs/plans/s12-framework-audit.md
- [ ] Confirm target files:
      src/sec_portfolio/frameworkaudit/__init__.py,
      src/sec_portfolio/frameworkaudit/README.md,
      src/sec_portfolio/frameworkaudit/__main__.py,
      src/sec_portfolio/frameworkaudit/advisories.py,
      src/sec_portfolio/frameworkaudit/report.py,
      tests/test_framework_audit.py,
      tests/fixtures/advisories/
- [ ] Implementation: advisory mapping, embargo state, disclosure report
- [ ] Tests: 2 advisories mapped, 0 exploit payloads, embargo blocks publication

**Module Checkpoint:**
- [ ] Plan validated
- [ ] `pytest -q tests/test_framework_audit.py` exits 0
- [ ] Merged to main

### Module: `s04-mcp-guard` (validator remediation)

- [x] Read docs/plans/s04-mcp-guard.md
- [x] Confirm target files:
      src/sec_portfolio/mcpguard/__init__.py,
      src/sec_portfolio/mcpguard/README.md,
      src/sec_portfolio/mcpguard/__main__.py,
      src/sec_portfolio/mcpguard/policy.py,
      src/sec_portfolio/mcpguard/proxy.py,
      tests/test_mcp_guard.py,
      tests/fixtures/mcp/
- [x] Implementation: workspace containment normalises percent-encoding (bounded) and
      backslash separators; upstream error detail no longer reflects upstream internals;
      pre-existing audit file tightened to 0600
- [x] Tests: `..\..\..\etc\passwd` and `file://<root>/%2e%2e/%2e%2e/etc/passwd` denied
      PRIV_ESCALATION with exactly one audit record; contained spellings still allowed

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_mcp_guard.py` exits 0
- [x] Merged to main

### Module: `s04-mcp-guard` (security remediation)

- [x] Read docs/plans/s04-mcp-guard.md
- [x] Confirm target files:
      src/sec_portfolio/mcpguard/__init__.py,
      src/sec_portfolio/mcpguard/README.md,
      src/sec_portfolio/mcpguard/__main__.py,
      src/sec_portfolio/mcpguard/policy.py,
      src/sec_portfolio/mcpguard/proxy.py,
      tests/test_mcp_guard.py,
      tests/fixtures/mcp/
- [x] Implementation: every RFC 8089 `file:` spelling is normalised to the path it names
      before the containment check; embedded NUL and recursion-limit input deny
      SCHEMA_INVALID instead of escaping `handle` with zero audit records; credential rule
      widened to `passwd`, `credential`, `cookie`, `authorization`, `bearer`, `auth`,
      `x-auth`; the CLI no longer defaults a missing identity; escalation detail no longer
      echoes the offending value; audit opened `O_APPEND | O_NOFOLLOW` at `0600`
- [x] Tests: `file:///etc/passwd`, `file:///C:/Windows/win.ini`, NUL byte, deep nesting,
      credential-shaped keys and symlinked audit path each deny with exactly one record

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_mcp_guard.py` exits 0
- [x] Merged to main

### Module: `s04-mcp-guard` (security-round remediation)

- [x] Read docs/plans/s04-mcp-guard.md
- [x] Confirm target files:
      src/sec_portfolio/mcpguard/__init__.py,
      src/sec_portfolio/mcpguard/README.md,
      src/sec_portfolio/mcpguard/__main__.py,
      src/sec_portfolio/mcpguard/policy.py,
      src/sec_portfolio/mcpguard/proxy.py,
      tests/test_mcp_guard.py,
      tests/fixtures/mcp/
- [x] Implementation: `enum` membership uses JSON type discipline (boolean guard), so
      `True in [1]` / `False in [0]` no longer satisfy an integer enum and `1` / `0` no
      longer satisfy a boolean enum; `_matches_type` and `enum` now agree
- [x] Verified: HIGH (decode-then-strip) and MEDIUM (relative `file:` remainder) findings
      were closed by `30cb38c`; audit one-record-per-request, `O_APPEND|O_NOFOLLOW`+`0600`,
      no `input_value` reflection, and NUL/recursion handling all confirmed in the tree
- [x] Tests: four bool/integer confusions denied `SCHEMA_INVALID` with exactly one record;
      four typed matches still allowed

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_mcp_guard.py` exits 0
- [x] Merged to main

### Module: `s07-auth-broker`

- [x] Read docs/plans/s07-auth-broker.md
- [x] Confirm target files:
      src/sec_portfolio/authbroker/__init__.py,
      src/sec_portfolio/authbroker/README.md,
      src/sec_portfolio/authbroker/__main__.py,
      src/sec_portfolio/authbroker/tokens.py,
      src/sec_portfolio/authbroker/broker.py,
      tests/test_auth_broker.py
- [x] Implementation: client credentials, scoped JWT, revocation, least privilege
- [x] Tests: valid accepted, expired rejected, revoked rejected
- [x] Hardening pass: the 300 s cap now bounds effective validity (`exp - now`), so a
      future-dated `iat` cannot extend it; non-iterable `requested_scope` is
      `SCOPE_DENIED` at issuance (never `TypeError`); non-iterable `required_scope` and a
      non-string `revoke(jti)` are caller bugs (`ValueError`)
- [x] Tests: 51 cases in `tests/test_auth_broker.py` (47 builder + 4 hardening)

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_auth_broker.py` exits 0
- [x] Merged to main

### Module: `s07-auth-broker` (security-round remediation)

- [x] Read docs/plans/s07-auth-broker.md
- [x] Confirm target files:
      src/sec_portfolio/authbroker/__init__.py,
      src/sec_portfolio/authbroker/README.md,
      src/sec_portfolio/authbroker/__main__.py,
      src/sec_portfolio/authbroker/tokens.py,
      src/sec_portfolio/authbroker/broker.py,
      tests/test_auth_broker.py
- [x] Implementation: compact segments are validated as canonical unpadded base64url before
      the HMAC is computed — non-ASCII, `+`/`/` and non-zero trailing bits are `MALFORMED`,
      so untrusted input can no longer escape as `UnicodeEncodeError` and a respelled token
      can no longer verify as a second spelling of one credential
- [x] Implementation: the README no longer claims client authentication; `issue` trusts the
      caller's `client_id` assertion and there is no client secret, so the false credential
      claim was replaced by a "Does not authenticate the client" section plus a CLI limit
- [x] Implementation: the CLI no longer fails open on revocation (a missing `--revocations`
      file is a config error for `verify`, and `revoke` installs the list atomically with
      `os.replace`); a `crit` header member is rejected `MALFORMED` per RFC 8725 §3.1
- [x] Tests: non-ASCII head/body/signature segments, a `+`/`/` respelled body and a
      non-canonical signature segment each fail `MALFORMED`; a missing revocation file exits
      2 and `revoke` leaves no partial file; 59 cases in `tests/test_auth_broker.py`

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_auth_broker.py` exits 0
- [x] Merged to main

### Module: `s07-auth-broker` (security-round remediation, second pass)

- [x] Read docs/plans/s07-auth-broker.md and docs/security/s07-auth-broker.md
- [x] Confirm target files:
      src/sec_portfolio/authbroker/__init__.py,
      src/sec_portfolio/authbroker/README.md,
      src/sec_portfolio/authbroker/__main__.py,
      src/sec_portfolio/authbroker/tokens.py,
      src/sec_portfolio/authbroker/broker.py,
      tests/test_auth_broker.py
- [x] Implementation: omitting `--revocations` is a config error (exit 2) for both `verify`
      and `revoke`, so a revocation can no longer be silently discarded or fail open; the
      guard runs before dispatch and no longer depends on `assert` (which `python -O` strips)
- [x] Implementation: concurrent `revoke` writers are serialised by an exclusive
      `fcntl.flock` on `<file>.lock` with a unique `mkstemp` staging file, so distinct
      revocations all survive; the earlier `os.replace`-only claim covered truncation, not
      the lost update
- [x] Implementation: a group/world-readable signing-key file now warns with its mode and
      suggests `chmod 600`, instead of being accepted silently
- [x] Tests: two concurrent revoke writers lose no `jti`; a 0644 key warns and a 0600 key
      does not; the omitted-flag paths are already pinned by
      `test_cli_verify_without_revocations_flag_is_a_config_error` and
      `test_cli_revoke_without_revocations_flag_is_a_config_error`; 64 cases in
      `tests/test_auth_broker.py`

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_auth_broker.py` exits 0
- [x] Merged to main

### Module: `s07-auth-broker` (security-round remediation, third pass)

- [x] Read docs/plans/s07-auth-broker.md and docs/security/s07-auth-broker.md
- [x] Confirm target files:
      src/sec_portfolio/authbroker/__init__.py,
      src/sec_portfolio/authbroker/README.md,
      src/sec_portfolio/authbroker/__main__.py,
      src/sec_portfolio/authbroker/tokens.py,
      src/sec_portfolio/authbroker/broker.py,
      tests/test_auth_broker.py
- [x] Implementation: the `revoke` mutex path is derived from the resolved revocation path
      (`_lock_path`), so two spellings of one file contend on a single lock instead of
      taking one each and losing an update; the resolved target is also used for the read and
      the write, so a revoke through a symlink alias updates the real list instead of
      replacing the link
- [x] Implementation: `ValueError` from the revoke read-modify-write is handled as a config
      error (exit 2, no traceback) instead of escaping as a rejected token (exit 1)
- [x] Tests: lock identity is spelling-independent and resolves to `<file>.lock`; a symlink
      alias revoke lands in the real file and leaves the link intact; `revoke` on a malformed
      revocation file exits 2 with "config error"; 67 cases in
      `tests/test_auth_broker.py`

**Module Checkpoint:**
- [x] Plan validated
- [x] `pytest -q tests/test_auth_broker.py` exits 0
- [x] Merged to main
