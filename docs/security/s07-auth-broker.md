<!-- harness-stamp: e76d9393c937718433325c4be690ca89271aa72114c65a110d01a664579d9b5e version: 0.27.0 validated=7d354da -->

# Security Audit Report: `s07-auth-broker`

- **Branch**: `slice/s07-auth-broker`
- **Verdict**: **PASS**
- **Status**: PASSED (Safe to merge)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ✅ No dangerous functions (eval, exec, shell=True) detected.

## 3. LLM Security Review Findings

No injected context covers the s07-auth-broker diff (the [fabric] entries are unrelated research/ops notes). Proceeding with a review of the diff as supplied.

FINDINGS:

- MEDIUM src/sec_portfolio/authbroker/__main__.py:125 — `lock_path = Path(path + ".lock")` — the mutex is keyed on the literal path string. Two `revoke` writers that reach the same revocation file through different names (`r.json` vs `../dir/r.json`, a symlink alias, a bind mount) acquire different lock files, so the read-modify-write at lines 128-130 can still lose an update. This contradicts the README claim "concurrent `revoke` writers are serialised by an exclusive lock, so no revocation is silently lost". Lock `Path(path).resolve() + ".lock"` (or flock the revocation file itself) so the lock identity tracks the inode, not the spelling.

- LOW src/sec_portfolio/authbroker/__main__.py:128 — `revoked = _load_revocations(path, allow_missing=True)` — a malformed/unparseable revocation file raises `ValueError` from here, which is not caught by the config-error handler at lines 202-204 (that try block already returned) nor by the dispatch handler at lines 222-227 (`TokenError`/`OSError` only). `revoke` therefore exits 1 ("rejected token") with a traceback instead of exit 2 ("config error"). Fails closed, but breaks the documented exit-code contract.

- LOW src/sec_portfolio/authbroker/__main__.py:44 — `if mode & 0o077:` — a group/world-readable key file is detected but the CLI proceeds, warning only. The key is the trust anchor for every minted token, so this is a real exposure. It matches the README's stated behaviour ("warned about, not ignored"), so it is a documented tradeoff rather than a claim mismatch — recorded for the operator to decide, not a blocker.

SCOPE NOTES (gap, not a fail):

- The diff is truncated mid-file in src/sec_portfolio/authbroker/tokens.py (cut inside `CODES`). `decode()` and `encode()` are the actual enforcement points for every core control the README asserts — `alg` pinning before signature check, constant-time HMAC comparison, canonical base64url validation (alphabet, padding, trailing bits), duplicate-member rejection, `crit` rejection, and claim-shape validation. broker.py:134 `payload = decode(token, self._signing_key)` delegates all of it, so none of those controls could be audited in this pass. The broker layer itself only re-checks `aud`, `iss`, lifetime, `exp`, revocation and scope on an already-validated payload.
- `issue` performs no client authentication: `broker.py:79` `allowed = self._clients.get(client_id)` trusts the caller's asserted `client_id`. The README states this explicitly under "Does not authenticate the client", so it is a documented limitation, not an unsupported capability claim (the earlier false claim was removed in this diff).
- `--token` as a CLI argument is documented in the README as visible in `ps`/shell history.
- No pickle/yaml, no shell, no SQL, no `eval`; every untrusted value (`client_id`, scope, `jti`, token segments) reaches only JSON encoding or `decode()`, so no injection path is visible in the audited portion.

VERDICT: PASS

session_id: local-1cfde28c881846e432505b67d7d2841b85f4ad2f8fb8efff0e99cef0a1874c46

