<!-- harness-stamp: e76d9393c937718433325c4be690ca89271aa72114c65a110d01a664579d9b5e version: 0.27.0 validated=ebde04b -->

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

Auditing only the diff in the prompt, per the sdd-factory-security discipline. No repo exploration, no test run, no edits. Injected memory ([fabric], [qdrant], sessions) contains nothing about this slice's code; it does not inform this review.

FINDINGS:

- HIGH src/sec_portfolio/authbroker/broker.py:77 — `allowed = self._clients.get(client_id)` — issuance is gated only on the client_id string. There is no client secret or credential anywhere in the API (`clients: Mapping[str, Iterable[str]]`), so any caller able to invoke `issue()` mints a token carrying the full registered scope set for whatever client it names. The package asserts a credential the code does not have: README.md:86 `- No attested workload identity. The client credential is a shared secret; SPIFFE/SPIRE` and README.md:3 `A machine OAuth2 client-credentials broker: a client authenticates with its registered`. An integrator reading "the client credential is a shared secret" will assume `issue()` authenticates the client and pass a caller-supplied client_id straight through; that is a security-control claim the code does not enforce (rule 6). Mitigation context: there is no network surface and the signing key remains the effective gate, so exploitation needs key access — if the calling application is accepted as the authenticator, this drops to MEDIUM, but the README claim still has to be corrected or the limitation listed under "What this does not prove".

- MEDIUM src/sec_portfolio/authbroker/tokens.py:94 — `return base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)` — CPython translates `-`→`+` and `_`→`/` before validating against `[A-Za-z0-9+/]`, so standard-base64 `+` and `/` are accepted and decode to the same bytes as their URL-safe spellings. Two distinct token strings therefore verify as one credential — exactly the canonicalisation hazard the package claims to close: README.md:60 `- **Compact segments must be unpadded.** Padding a segment can decode to identical bytes,` and README.md:28 ``MALFORMED` | wrong segment count, non-base64url segment`. An intercepted token can be re-spelled (`-`→`+`) and still verify, defeating exact-string blocklists and string-keyed replay dedup.

- MEDIUM src/sec_portfolio/authbroker/__main__.py:61 — `if not file.exists(): return set()` — a missing revocations file silently yields an empty revocation set, so every previously revoked jti verifies again, with exit code 0. Fail-open on the revocation control: a mistyped path or deleted file disables revocation without a word.

- MEDIUM src/sec_portfolio/authbroker/__main__.py:70 — `Path(path).write_text(json.dumps(sorted(revoked)), encoding="utf-8")` — non-atomic whole-set rewrite with no locking. A crash mid-write truncates the file and loses all revocations; two concurrent `revoke` processes each overwrite the other's addition. Fail-open on revocation.

- LOW src/sec_portfolio/authbroker/__main__.py:112 — `verify.add_argument("--token", required=True)` — a bearer credential passed as a process argument is visible in `ps`/`/proc/<pid>/cmdline` and shell history for the token's lifetime.

- LOW src/sec_portfolio/authbroker/tokens.py:171 — `expected = _mac(f"{head_segment}.{body_segment}", signing_key)` — the body segment is HMAC'd (tokens.py:124 `.encode("ascii")`) before `b64url_decode` validates it, so a non-ASCII body raises an uncaught UnicodeEncodeError (a ValueError) instead of MALFORMED. It fails closed, but it is an unhandled crash path outside the closed error-code set.

- LOW src/sec_portfolio/authbroker/tokens.py:167 — `if algorithm != ALGORITHM:` — only `alg` is validated. A `crit` header or unknown critical extension members are silently ignored, where RFC 8725 §3.1 requires rejecting unsupported `crit`.

- LOW src/sec_portfolio/authbroker/broker.py:144 — `self._revoked.add(jti)` — arbitrary, unvalidated jti values accumulate in an unbounded set; a caller able to reach `revoke` can grow broker memory without limit.

- LOW src/sec_portfolio/authbroker/broker.py:120 — `if payload["exp"] - payload["iat"] > MAX_TTL_SECONDS:` — no check that `iat` is not in the future (and no skew allowance), so a signed token with a future `iat` and `iat+300` expiry passes both the cap and the expiry check. Requires the signing key, so advisory only.

SCOPE NOTE: the diff is complete for the six target files plus the docs — nothing is truncated mid-file. `docs/research/s07-auth-broker.md`, referenced at README.md:9, sits outside the diff and was not reviewed. Test fixture key `KEY=b"s07-...32]` is synthetic and committed per AGENTS.md rule 6 — not a hardcoded secret finding. No pickle/yaml, no shell/SQL/template/prompt construction, and HMAC comparison is constant-time with `alg` pinned before verification — those controls are correct.

VERDICT: FAIL

session_id: local-5239781fd367ff9dd76370b135c078a91ffac51acc9aaa58ae65b2e73b2c3f9f


Verdict FAIL: explicit VERDICT: FAIL (the security model found a CRITICAL/HIGH risk; read the findings, not this label)

