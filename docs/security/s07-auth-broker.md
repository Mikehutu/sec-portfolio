<!-- harness-stamp: e76d9393c937718433325c4be690ca89271aa72114c65a110d01a664579d9b5e version: 0.27.0 validated=98a0c4a -->

# Security Audit Report: `s07-auth-broker`

- **Branch**: `slice/s07-auth-broker`
- **Verdict**: **FAIL**
- **Status**: FAILED (Merge blocked)
- **Cause**: explicit VERDICT: FAIL (the security model found a CRITICAL/HIGH risk; read the findings, not this label)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ✅ No dangerous functions (eval, exec, shell=True) detected.

## 3. LLM Security Review Findings

No injected context covers this diff: the [fabric] entries this turn are research-backlog findings and the sec-portfolio single-model waiver (process, not code), so nothing there answers or informs the s07 review. Auditing the diff only, as the skill requires — no repo exploration, no test run.

FINDINGS:

- HIGH src/sec_portfolio/authbroker/__main__.py:64-65 — `if path is None:` / `return set()` — when `--revocations` is omitted entirely, `_load_revocations` returns the empty set that the docstring three lines above calls out as the hazard ("treating an absent file as an empty set would silently re-enable every revoked `jti`"). `verify` then runs with an empty revocation set and exits 0 on a token whose `jti` was revoked by a previous `revoke --revocations r.json` run. The security-round fix covers an absent *file* (`raise ValueError(... does not exist)`, exit 2) but not an absent *flag*, so the fail-open path the CHANGELOG claims closed is still reachable by leaving the argument off. This is broken access control on a revocation control, not a cosmetic gap.

- HIGH src/sec_portfolio/authbroker/__main__.py:163 — `if args.revocations is not None:` — `revoke --jti X` without `--revocations` calls `broker.revoke(X)` on an in-process set, skips `_save_revocations`, and falls through to `return EXIT_OK`. The process exits immediately, so the revocation has zero lifetime: the operator gets success (exit 0) for a revocation that is discarded, and the next `verify` accepts the token. A security control that reports success while doing nothing is a fail-open, and it contradicts the README's "`revoke` records the `jti` in `--revocations` ... so a later `verify` in a different process sees the revocation" without warning that omitting the flag makes `revoke` a no-op.

- MEDIUM src/sec_portfolio/authbroker/__main__.py:85 — `staging = target.with_name(f"{target.name}.tmp")` — `os.replace` buys crash atomicity but not isolation. Both concurrent revokes read the same list, each adds its own `jti`, and the last writer installs its snapshot, dropping the other's revocation; the staging path is a fixed `*.tmp` name shared by every writer, so two runs can also interleave into one truncated file before either renames. The result is either a lost revocation (revoked credential verifies again) or a corrupt file that makes the next `verify` exit 2. CHANGELOG lists "two concurrent `revoke` runs overwrote each other" under Fixed; `os.replace` does not fix that, only the truncation half. Needs a lock or a unique staging name plus a re-read before write.

- LOW src/sec_portfolio/authbroker/__main__.py:32 — `raw = Path(key_file).read_text(encoding="ascii").strip()` — the signing key file is read with no permission check or warning, so a group/world-readable key is accepted silently. The key is the entire trust anchor for every token this broker mints.

Scope notes (not findings):

- tests/test_auth_broker.py is truncated mid-file in the supplied diff (cut at the `forge(...)` helper). Judged only the visible portion; the 59 claimed cases are not verifiable from what was provided.
- `issue` trusting the caller's `client_id` with no client secret is a real limitation, but the package README and CHANGELOG now state it explicitly ("Does not authenticate the client", CLI limitation included). Code and documentation agree, so this is a disclosed design boundary, not a false security claim.
- `--token` on the command line being visible in `ps`/shell history is disclosed in the README CLI section; recorded as accepted, not a finding.
- `KEY=b"s07-...32]` in the test module is a synthetic fixture, consistent with the repo rule that fixtures are synthetic and committed.
- Library core is clean on the points I could quote: `alg` pinned before signature with `crit` rejected, HMAC via `hmac.compare_digest`, every segment canonicalised before `_mac` (closing the `UnicodeEncodeError` escape), duplicate JSON members rejected, `bool` rejected for `iat`/`exp`, `exp - now` bounded so a future `iat` cannot extend effective lifetime, no pickle/yaml, no hardcoded key outside the test fixture.

VERDICT: FAIL

session_id: local-1d61e91e9e513b130b3c82f94a81454a5184a3d44f1e86a2045d61933a7bff1c


Verdict FAIL: explicit VERDICT: FAIL (the security model found a CRITICAL/HIGH risk; read the findings, not this label)

