<!-- harness-stamp: e76d9393c937718433325c4be690ca89271aa72114c65a110d01a664579d9b5e version: 0.27.0 validated=b7b7eb3 -->

# Security Audit Report: `s07-auth-broker`

- **Branch**: `slice/s07-auth-broker`
- **Verdict**: **PASS**
- **Status**: PASSED (Safe to merge)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ✅ No dangerous functions (eval, exec, shell=True) detected.

## 3. LLM Security Review Findings

Injected-context inventory first: the only injected memory this turn is fabric research/activity notes (research-backlog rows, single-model waiver, wiki/backup counts). None of them concern this diff, so the audit is grounded solely in the diff text — as the skill requires (no repo exploration, no test runs, no edits).

FINDINGS:

- MEDIUM src/sec_portfolio/authbroker/__main__.py:229 — `print(broker.issue(args.client_id, args.scope, ttl_seconds=args.ttl))` — `issue` performs no credential check; anyone who can invoke the CLI with access to the signing key mints a token for any registered `client_id`. This is a documented limitation, not a false claim: the package README carries a dedicated "Does not authenticate the client" section and states "The CLI inherits the same limitation". Non-blocking; the trust boundary is explicitly delegated to the caller. Deploying this behind an unauthenticated socket would be a HIGH, so the README warning is load-bearing.
- LOW src/sec_portfolio/authbroker/__main__.py:191 — `verify.add_argument("--token", required=True)` — the bearer credential is passed on argv, so it is exposed in `ps` and shell history for its lifetime. Documented in the CLI section; short TTLs bound the window.
- LOW src/sec_portfolio/authbroker/__main__.py:44 — `if mode & 0o077:` — a group/world-readable signing key produces a stderr warning only, then the process continues (`raw = file.read_text(...)`). Fail-open on the trust anchor, but deliberate and justified in the README (mount modes that cannot be changed). A refusal would be stronger; warning plus documentation is acceptable for a reference implementation.
- LOW src/sec_portfolio/authbroker/__main__.py:144 — `with open(lock_path, "a", encoding="utf-8") as lock_handle:` — the `.lock` sibling is created with a umask-derived mode and a pre-placed symlink would be followed. No bytes are ever written through it, so the impact is nil; noted for completeness only.

Checks that came back clean in the visible code:

- Injection: no `subprocess`, `os.system`, `eval`, `exec`, `pickle`, `yaml.load`, SQL, or template rendering anywhere in the diff. `json.loads` is used on both `clients.json` and the revocation file, and both results are structurally validated (`dict[str, list[str]]`; `list[str]`) before use at __main__.py:61-72 and :91-94.
- Deserialisation: JSON only, no `pickle`/`yaml`. The `clients` file rejects non-object roots, non-string ids and non-string scopes; the revocation file rejects non-list roots and non-string entries.
- Hardcoded secrets: none. `_load_signing_key` reads `--key-file` (hex) or `AUTHBROKER_SIGNING_KEY` from the environment, and `bytes.fromhex` failure becomes a config error rather than a traceback. The key is never logged or embedded.
- Path handling / containment: `_lock_path` (:126) and `_revoke_in_file` (:142) canonicalise with `Path(...).resolve()` and then derive the lock, read and write from that single resolved value — normalisation happens before any containment decision, and there is no string-prefix or `file:` URI classification to bypass with encoding or leading whitespace. The earlier spelling-dependent lock (two aliases → two mutexes → lost revocation) and the symlink-alias write (which would replace the link and leave the real list empty) are both closed in this diff.
- Fail-closed revocation: `--revocations` omitted is `ValueError` → exit 2 for both `verify` and `revoke` (:210-214), the guard runs before dispatch rather than via `assert`, and `_load_revocations` refuses a missing file on the read path (:87-90). A malformed revocation file now surfaces as exit 2 from the dispatch handler (:243-249) instead of a spurious "rejected token" exit 1.
- Concurrency/atomicity: read-modify-write runs under `fcntl.flock(LOCK_EX)` with a `mkstemp` staging file, `fsync`, and `os.replace` — no truncation window and no interleaved writers.
- Access-control claims: the README no longer asserts a client secret or credential check anywhere; the previous HIGH (documentation claiming a control the code does not enforce) is resolved by disclosure rather than by inventing a capability, which is the correct remedy under rule 6.

SCOPE NOTES (gaps, not failures):

- broker.py is truncated mid-file at `issue` (`@@ -0,0 +1,175 @@` then `+        all` and the cut). The issuance body after the `client_id` check, plus `verify` and `revoke`, are outside the diff. Least-privilege at issuance, the `1..300` TTL cap, `alg` pinning, `aud`/`iss` validation, constant-time HMAC comparison and revocation lookup cannot be audited from what is visible.
- tokens.py does not appear in this diff at all. The base64url canonicalisation, `+`/`/` and trailing-bit rejection, duplicate-JSON-member rejection, `crit` rejection and HMAC comparison all live there — the security-critical half of the slice is unauditable here. The operator should supply the tokens.py and full broker.py diff before treating this slice as reviewed.
- tests/test_auth_broker.py is absent, so the CHANGELOG's "67 cases green" and the pinned test names are unverifiable from this diff.

Nothing visible rises to CRITICAL or HIGH. The visible CLI hardening is coherent and fail-closed; the residual risk is the unaudited crypto surface in tokens.py, which is a scope gap rather than a finding in the diff.

VERDICT: PASS

session_id: local-beaddd84de0a8e16f5893515369878cbf083f13c318ebc7db387eec39c0f30fb

