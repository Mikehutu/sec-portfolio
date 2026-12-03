# Changelog

## Unreleased — s02, s03, s05, s06, s09, s10, s11, s12 (portfolio completion)

### Added

- Merged `s02-mutation-fuzzer` (`sec_portfolio.fuzz`): black-box AFL-style mutation stages,
  typed `Crash` oracle, optional LLM channel, and Zeller's `ddmin` minimiser (29 tests).
- `s03-crescendo` (`sec_portfolio.crescendo`): multi-turn benign canary escalation ladder,
  stateful transcript runner, deterministic canary/refusal scorer, loopback-only `--live`
  guard (18 tests).
- `s05-ir-agent` (`sec_portfolio.ir`): deterministic IOC extractor with RFC 1918/loopback
  `internal` tagging, PE-guarded YARA generator compiled via `yara-python`, NIST SP 800-61r3
  timeline with dwell time, and authenticated idempotent `MockIsolationAPI` (10 tests).
- `s06-vision-evasion` (`sec_portfolio.vision`): pure-NumPy softmax classifier with verified
  analytic gradients, FGSM/PGD attacks, ascending epsilon sweep, and Madry-style adversarial
  training reporting clean/FGSM/PGD accuracy separately (6 tests).
- `s10-cicd-gate` (`sec_portfolio.cicdgate`): 48-probe synthetic canary bank, deterministic
  classifier excluding `inconclusive` from the denominator, 95% Wilson interval, and
  merge-blocking exit codes `0`/`1`/`2` (7 tests).
- `s09-enclave` (`sec_portfolio.enclave`): hardware-agnostic `TEEProvider` protocol, AES-GCM
  + PBKDF2-HMAC-SHA256 `SealStore`, SHA-256 measurement binding, `MockAttestation`, and
  `PlaintextGuard` with an independent second provider test; no SGX claim (7 tests).
- `s11-credmon` (`sec_portfolio.credmon`): synthetic-only k-anonymity SHA-256 prefix matcher,
  constant-time suffix comparison, `NonSyntheticCorpus` enforcement, notification-only report,
  and zero reset/rotate/disable callables (5 tests).
- `s12-framework-audit` (`sec_portfolio.frameworkaudit`): offline OSV/GHSA advisory database,
  ecosystem-aware PyPI and npm SemVer comparators, ISO/IEC 29147 embargo state machine, and
  zero offensive markers (6 tests).

## Unreleased — s02-mutation-fuzzer

### Added

- `sec_portfolio.fuzz`: a black-box mutation fuzzer. Four documented AFL-style stages (`flip`,
  `interesting` — the AFL 1/2/4-byte boundary lists — `arithmetic` with +/-1..35 deltas, and
  `splice`), a typed `Crash` oracle that records the seeded bug and never a `ValueError`, a
  `FuzzRun` report (`crashes`, `iterations`, `llm_proposals`, `llm_parse_failures`,
  `invalid_inputs`), an optional LLM edge-case channel, and Zeller's `ddmin` with an explicitly
  enforced 1-minimal postcondition. There is no coverage instrumentation: the README says
  black-box and lists the stages rather than claiming coverage.
- `sec_portfolio.fuzz.target`: a bundled synthetic frame decoder with one seeded boundary bug —
  the body length is bounded but the declared length is not, so a declared length at or above
  `FRAME` reads the checksum one past the zero-padded buffer and raises the typed `Crash`.
  Ordinary malformed frames raise `ValueError`.
- `python -m sec_portfolio.fuzz --iterations N --seed N [--live]`: seeded, reproducible run that
  reports every distinct crash and the minimised reproducer as JSON. Exit codes 0 crash found,
  1 no crash, 2 usage error. `--live` attaches the configured model endpoint to the LLM channel;
  without it the report says `provider_mode: unavailable` and the deterministic stages run alone.
- Committed seed corpus `tests/fixtures/fuzz/` (three valid frames, regenerated deterministically
  by `tests/fixtures/fuzz/make_seeds.py`).

### Verified

- `pytest -q tests/test_mutation_fuzzer.py`: 29 cases green. `ruff check` and
  `ruff format --check` clean on the changed files.

## Unreleased — s07-auth-broker (security-round remediation, third pass)

### Fixed

- The `revoke` mutex was keyed on the literal `--revocations` string (`<path>.lock`), so two
  spellings of one revocation file — `r.json` vs `../dir/r.json`, a symlink alias — acquired
  different lock files and their read-modify-write pairs could still interleave, dropping a
  revocation. The lock path is now derived from the resolved path (`_lock_path`), so lock
  identity tracks the target rather than the spelling. Pinned by
  `test_revoke_lock_identity_is_spelling_independent`.
- Resolving only the lock was not enough: `revoke` still wrote to the literal path, so
  `os.replace` turned a symlink alias into a regular file and left the real revocation list
  empty — the revocation was recorded nowhere the verifier reads. The resolved target is now
  used for the lock, the read and the write. Pinned by
  `test_revoke_through_symlink_alias_updates_the_real_file`.
- `revoke` against a revocation file that exists but does not parse raised `ValueError` from
  inside the dispatch block, where only `TokenError` and `OSError` were caught, so the
  process exited 1 ("rejected token") with a traceback instead of 2 ("config error"). The
  dispatch handler now treats `ValueError` as a configuration fault, matching the documented
  exit-code contract. Pinned by
  `test_cli_revoke_on_malformed_revocations_file_is_a_config_error`.

### Verified

- `pytest -q tests/test_auth_broker.py`: 67 cases green. `ruff check` and
  `ruff format --check` clean on the changed files.

## Unreleased — s07-auth-broker (security-round remediation, second pass)

### Fixed

- The CLI failed open when `--revocations` was omitted rather than pointing at a missing
  file: `_load_revocations(None)` returned an empty set, so `verify` accepted a token whose
  `jti` an earlier `revoke --revocations r.json` had persisted. Omitting the flag is now a
  config error (exit 2) for `verify`, matching the missing-file behaviour. Pinned by
  `test_cli_verify_without_revocations_flag_is_a_config_error`.
- `revoke --jti X` without `--revocations` called `broker.revoke` on an in-process set,
  skipped persistence and returned exit 0 — success reported for a revocation that was
  discarded when the process exited. It is now a config error (exit 2). Pinned by
  `test_cli_revoke_without_revocations_flag_is_a_config_error`.
- Concurrent `revoke` runs could lose a revocation: each read the same list and the last
  writer installed its snapshot, dropping the other's. The read-modify-write now runs under
  an exclusive `fcntl.flock` on `<file>.lock` with a unique `mkstemp` staging name, so
  distinct revocations all survive. Pinned by
  `test_concurrent_revokes_do_not_lose_an_update`. This corrects the earlier claim that
  `os.replace` alone fixed concurrent writers: it fixed truncation, not the lost update.
- A group/world-readable signing-key file was accepted silently, although the key is the
  trust anchor for every token the broker mints. The CLI now warns with the file mode and
  suggests `chmod 600`, and keeps running so a mount whose mode cannot be changed still
  works. Pinned by `test_cli_warns_when_key_file_is_group_or_world_readable` and
  `test_cli_does_not_warn_when_key_file_is_owner_only`.

### Changed

- The `revoke` branch no longer relies on `assert` for its non-None path check: the guard
  runs before dispatch, so it still fails closed under `python -O` instead of vanishing.
- The CLI no longer loads the revocation list into the broker before `revoke`; the
  read-modify-write under the lock is the single source of truth.

### Verified

- `pytest -q tests/test_auth_broker.py`: 64 cases green. `ruff check` and
  `ruff format --check` clean on the changed files.

## Unreleased — s07-auth-broker (security-round remediation)

### Fixed

- A non-ASCII compact segment escaped the closed code set: the body segment was fed to the
  HMAC helper before it was decoded, so `verify` raised `UnicodeEncodeError` from
  `tokens.py` instead of `TokenError("MALFORMED")`. Every segment is now validated as
  unpadded base64url before the MAC is computed. Pinned by
  `test_non_ascii_segment_is_malformed`.
- A token respelled with the standard base64 alphabet (`+`/`/`) verified.
  `base64.b64decode(altchars=b"-_")` accepts both alphabets, so the respelling decoded to
  identical bytes and the signature matched — two strings for one credential, contradicting
  the README's MALFORMED promise. Segments are now alphabet-checked. Pinned by
  `test_standard_base64_alphabet_body_segment_rejected`.
- A signature segment whose trailing padding bits were non-zero also verified: those bits
  are ignored by base64, so the same 32 bytes had a second spelling. Decoded bytes must now
  re-encode to exactly the input segment. Pinned by
  `test_non_canonical_signature_segment_rejected`.
- The CLI failed open on revocation: a missing `--revocations` file silently produced an
  empty revocation set, so every previously revoked `jti` verified again with exit code 0
  after a typo or a deleted file. `verify` now treats an absent file as a config error
  (exit 2); `revoke` still creates it. Pinned by
  `test_cli_verify_missing_revocations_file_is_a_config_error`.
- The CLI rewrote the revocation list in place, so a crash mid-write truncated the file and
  lost every revocation, and two concurrent `revoke` runs overwrote each other. The list is
  now written to a sibling temp file and installed with `os.replace`. Pinned by
  `test_cli_revoke_leaves_no_partial_file`.
- A `crit` header member was silently ignored. RFC 8725 §3.1 requires rejecting a token that
  names a critical extension the recipient does not implement; any `crit` is now
  `MALFORMED`. Pinned by `test_unsupported_critical_header_rejected`.

### Changed

- The package README no longer claims client authentication. `issue` trusts the caller's
  assertion of `client_id` — there is no client secret and no credential check — so the
  false "a client authenticates with its registered identity" claim and the "the client
  credential is a shared secret" limitation were replaced by a dedicated "Does not
  authenticate the client" section, with the CLI limitation stated too. This closes the
  security gate's HIGH finding without inventing a capability the code does not have.

### Verified

- `pytest -q tests/test_auth_broker.py`: 59 cases green. `ruff check` and
  `ruff format --check` clean on the changed files.

## Unreleased — s07-auth-broker (hardening)

### Fixed

- The 300-second cap was enforced only on the declared window (`exp - iat`), so a token
  whose `iat` sat in the future stayed valid for far longer than the cap in wall-clock time:
  a forged token with `iat = now + 10 000` and `exp = iat + 300` verified for 10 300 s. The
  cap now also bounds effective validity (`exp - now`), raising `TTL_EXCEEDED`. The clock is
  read once per verification so both checks see the same instant. Pinned by
  `test_future_dated_iat_cannot_extend_effective_lifetime`.
- `Broker.issue` escaped the closed code set for a non-iterable `requested_scope`: an `int`,
  `None` or arbitrary object raised `TypeError` from `list()` instead of
  `TokenError("SCOPE_DENIED")`, contradicting the package README's "untrusted input fails
  with `TokenError`, never `TypeError`" invariant. The `TypeError` is now caught and
  reported as `SCOPE_DENIED`. Pinned by `test_non_iterable_scope_at_issuance_denied`.
- `Broker.verify` raised `TypeError` for a non-iterable `required_scope` (`None`, an `int`).
  It now raises `ValueError`, matching the existing non-string-entry behaviour for a caller
  bug. Pinned by `test_non_iterable_required_scope_is_a_programming_error`.
- `Broker.revoke` accepted a non-string `jti`, silently adding `None` to the revocation set.
  A non-string is now a `ValueError`; an unknown but well-formed `jti` is still accepted
  (RFC 7009 non-disclosure). Pinned by `test_revoke_requires_a_string_jti`.

### Verified

- Adversarial probe of the verification path: `alg: none` with an empty signature segment,
  `alg: null`, a header with no `alg`, `exp` as float or bool, `scope` as a string,
  non-ASCII signature, `iat`/`exp` equal, and a 10^9-second TTL request all fail closed with
  the expected code. A `sub` swapped and re-signed verifies (the signature is the trust
  anchor, as designed).
- Tests: 51 cases in `tests/test_auth_broker.py` (47 from the builder pass plus 4 hardening
  cases). `pytest -q` green across the repo; `ruff check` and `ruff format --check` clean on
  every changed file.

## Unreleased — s07-auth-broker

### Added

- `sec_portfolio.authbroker`: an OAuth2 client-credentials broker issuing scoped HS256
  JWTs. `Broker(clients, signing_key, audience, issuer, now=...)` mints a token per
  `issue(client_id, requested_scope, ttl_seconds=300)`, verifies it with
  `verify(token, required_scope) -> Claims`, and revokes by `jti` with an idempotent
  `revoke`. Least privilege is enforced twice: at issuance against the client registry and
  at verification against the route requirement.
- Closed error codes (`CODES`): `EXPIRED`, `REVOKED`, `BAD_SIGNATURE`, `ALG_NOT_ALLOWED`,
  `AUD_MISMATCH`, `SCOPE_DENIED`, `TTL_EXCEEDED`, `MALFORMED`. `TokenError` refuses any
  code outside the set.
- Hard 300-second lifetime cap enforced at issuance (`TTL_EXCEEDED` for `ttl_seconds`
  outside `1..300`) and again at verification (a validly signed token claiming a longer
  window is rejected). `alg` is pinned to `HS256` before the signature is checked, so
  `alg: none` reports `ALG_NOT_ALLOWED`; HMAC comparison is constant-time. `aud`, `iss`
  and `exp` are validated on every call — there is no unsafe mode.
- Strict compact-JWS parsing: padded segments, duplicate JSON members, non-JSON segments
  and missing/mistyped claims are `MALFORMED`. The signing key is caller-supplied
  (constructor or `AUTHBROKER_SIGNING_KEY` / `--key-file` hex), never hardcoded, and the
  constructor refuses keys under 16 bytes.
- Untrusted input cannot escape the closed code set: a non-string `client_id`, or a
  non-string or unhashable requested scope, is `SCOPE_DENIED` at issuance instead of a
  `TypeError` from set construction. A non-string `required_scope` at verification is a
  caller bug (route configuration, not client input) and raises `ValueError`.
- CLI: `python -m sec_portfolio.authbroker [--clients ...] [--key-file ...] [--audience
  ...] [--issuer ...] [--revocations ...] issue|verify|revoke`, exit `0` ok / `1` rejected
  token / `2` config error.
- Tests: 47 cases in `tests/test_auth_broker.py` with a fixed clock and fixed key — valid,
  expired (including at the exact expiry instant), revoked, scope denied at both ends,
  TTL cap, `alg: none` and `HS512` confusion, bad signature, tampered payload, wrong
  audience, wrong issuer, malformed and padded tokens, duplicate members, non-string and
  unhashable issuance input, closed code set, and a CLI issue/verify/revoke round trip.

### Limits

- A software reference implementation, not an attested workload-identity system: the client
  credential is a shared secret, and SPIFFE/SPIRE is cited in the package README for the
  attested-identity case this does not cover. Revocation is a per-broker `jti` set
  (JSON file in the CLI), with no distributed propagation.

## Unreleased — s08-code-auditor

### Added

- `sec_portfolio.codeaudit`: an AST-based audit of AI-generated Python. Every import is
  classified `stdlib`, `declared`, `allowlisted` or `hallucinated` (top-level module,
  resolved through import aliases, relative imports skipped); a `HALLUCINATED-DEP` finding is
  raised at the import line for anything not declared or allowlisted here. Declared and
  allowlisted entries are normalised (extras, specifiers, case, `-`/`_`).
- Dangerous-call rules on `ast.Call` nodes: `DANGEROUS-CALL` (`eval`, `exec`, `compile`,
  `os.system`, `tempfile.mktemp`), `SHELL-TRUE` (`subprocess.*` with `shell=True`),
  `UNSAFE-YAML` (`yaml.load`/`unsafe_load` without `SafeLoader`) and `PICKLE-LOAD`
  (`pickle.loads`). Findings carry rule ID, severity, path and 1-based line.
- `to_cyclonedx(report, tool_version)`: CycloneDX-shaped AI-SBOM with `bomFormat`,
  `specVersion`, `metadata` and one component per declared/allowlisted import, each with
  `scope` (`required`/`optional`) and a `sec-portfolio:origin` property.
- CLI: `python -m sec_portfolio.codeaudit <file> [--declared ...] [--allowlist ...] [--json]
  [--sbom]`, exit `0` clean / `1` findings / `2` unreadable file.
- Tests: 31 cases in `tests/test_code_auditor.py` — one per rule, negative cases
  (`yaml.load` with `SafeLoader`, `subprocess` without `shell=True`, `yaml.safe_load`), alias
  resolution, normalisation, SBOM provenance and dedup, and CLI exit codes. Fixtures under
  `tests/fixtures/audit/` are inert (parsed, never imported or executed).

### Limits

- Offline by design: no PyPI or advisory lookup, so `hallucinated` means "not declared or
  allowlisted here", never "does not exist". Stated in the finding text and the package README.
- A distribution name that differs from its import name (`PyYAML` → `yaml`) is not resolved;
  the mismatch is documented and pinned by a test rather than silently special-cased.

## Unreleased — s04-mcp-guard (security-round remediation)

### Fixed

- `enum` membership was decided with Python equality, so `True in [1]` and `False in [0]`
  held and a boolean argument satisfied an integer `enum` (and an integer satisfied a
  boolean `enum`) even though `_matches_type` already treats booleans and integers as
  disjoint. Membership now uses an explicit boolean guard: a boolean only matches a boolean
  enum member. Legitimate matches (`1` in `[1, 2]`, `true` in `[true]`, `"a"` in `["a"]`)
  are unchanged. Denied as `SCHEMA_INVALID` with exactly one audit record.
- Tests: eight new cases (four bool/integer confusions denied, four typed matches allowed).
  `pytest -q tests/test_mcp_guard.py` is green (76 tests).

### Verified (security report scope note)

- The HIGH (decode-then-strip) and MEDIUM (relative `file:` remainder) findings in
  `docs/security/s04-mcp-guard.md` were already closed by `30cb38c`; the report predates it.
- The report's "unverifiable" claims were re-checked against the tree: `_deny`/`_audit` write
  one record per handled request, the audit open is `O_APPEND | O_NOFOLLOW` + `fchmod(0600)`,
  `_pydantic_detail` echoes only `loc` and `msg` (never `input_value`), and `handle` denies
  embedded-NUL / recursion-limit input instead of raising.

## Unreleased — s04-mcp-guard (validator remediation)

### Fixed

- `PRIV_ESCALATION` bypass through encoded and backslash spellings of a path. The
  workspace-boundary check now percent-decodes each path-looking argument (repeatedly,
  bounded at four rounds) and treats `\` as a separator before resolving, so
  `..\..\..\etc\passwd`, `%2e%2e/%2e%2e/etc/passwd`, `%2e%2e%2f%2e%2e%2fetc%2fpasswd` and
  `file://<root>/%2e%2e/%2e%2e/etc/passwd` are denied instead of reaching an allowed tool.
  Decoding only widens what a string names, so a contained path is never turned into an
  escape; contained spellings (`sub/%6eotes.txt`, `sub\dir\notes.txt`) still pass.
- Upstream internals no longer reach the agent: a transport exception detail carries only
  the exception type (never its message) and an upstream `error` object is replaced by a
  static detail, so a DSN or credential embedded in an upstream error is not reflected back.
- A pre-existing audit file is `fchmod`-ed to `0600` on every open. `O_CREAT`'s mode only
  applied on creation, so a world-readable audit file stayed world-readable.
- README corrected: percent-decoding depth is bounded, and `O_NOFOLLOW` covers the final
  path component only, so an ancestor-directory symlink is a documented limitation rather
  than an implied guarantee.
- Tests: 15 new cases (eight encoded/backslash traversal spellings, encoded traversal inside
  a `file:` URI, three contained-path controls, pre-existing audit mode, two reflection
  checks). `pytest -q tests/test_mcp_guard.py` is green.

## Unreleased — s04-mcp-guard (security remediation)

### Fixed

- `PRIV_ESCALATION` bypass through URI spelling: the workspace-boundary rule now normalises
  every RFC 8089 `file:` form (`file:/x`, `file:///x`, `file://localhost/x`, `file://host/x`,
  `file:///C:/...`) to the path it names before the containment check. Previously any value
  containing `://` was skipped entirely, so `file:///etc/passwd` reached an allowed fetch
  tool unexamined.
- Denied calls could escape `handle` and write zero audit records: an embedded NUL byte
  (`ValueError` from `resolve()`), or arguments nested beyond the interpreter recursion limit
  (`RecursionError` in `_walk`/`_validate`/canonical JSON), now deny `SCHEMA_INVALID` with
  exactly one record. `canonical_arg_hash` falls back to a fixed sentinel instead of raising.
  An unhashable upstream tool definition is `DESCRIPTION_DRIFT`.
- Credential rule widened from argument key names `secret|token|password|key` to also cover
  `passwd`, `credential`, `cookie`, `authorization`, `bearer`, `auth`, `x-auth`/`x_auth`.
- The CLI no longer defaults a missing identity to `"anonymous"`. An unnamed entry is the
  reserved identity `<unidentified>`, which `PolicyRegistry` refuses to register, so it is
  denied `TOOL_NOT_ALLOWED` even if an `anonymous` policy exists.
- Escalation error `detail` no longer echoes the offending argument value or the workspace
  root back to the agent.
- Audit log is opened `O_APPEND | O_NOFOLLOW` with mode `0600`: owner-only, and a symlink
  planted at the audit path is refused rather than followed.
- Tests: 28 remediation cases (file-URI spellings, NUL byte, deep nesting, credential keys,
  identity defaulting, detail reflection, audit permissions and symlink refusal).

## Unreleased — s04-mcp-guard

### Added

- `sec_portfolio.mcpguard`: deny-by-default JSON-RPC 2.0 proxy between an agent and an MCP
  server. `Policy(identity, allowed_tools, workspace_root, pinned)` plus a `PolicyRegistry`
  where an unknown identity is denied, never defaulted.
- `MCPGuard.handle(request, identity)` returns a JSON-RPC 2.0 response with `id` preserved;
  `tools/call` and `tools/list` are the only proxied methods.
- Argument enforcement: `ToolCallParams` (Pydantic, `extra="forbid"`) and a JSON Schema
  subset check (`type`, `enum`, `properties`, `required`, `additionalProperties`, `items`)
  with undeclared keys rejected unless the schema allows them.
- Privilege-escalation rules: a path argument resolving outside `workspace_root`, a shell
  interpreter or `command`-style argument key, and a `secret`/`token`/`password`/`key`
  argument for a tool without the `secrets:read` grant (declared as an allowlist entry).
- Description-hash pinning: the tool definition (name + description + input schema) is
  hashed canonically and compared against the pin on every call; drift, including an
  unpinned tool, is denied with `DESCRIPTION_DRIFT`. `tools/list` is filtered to allowed,
  pinned tools and refused entirely if an allowed tool drifted.
- Audit: exactly one appended JSONL record per handled request with `ts`, `identity`,
  `server`, `tool`, `decision`, `reason` (closed enum `SCHEMA_INVALID`, `TOOL_NOT_ALLOWED`,
  `PRIV_ESCALATION`, `DESCRIPTION_DRIFT`, `UPSTREAM_ERROR`) and `arg_hash`.
- CLI `python -m sec_portfolio.mcpguard --policy --tools --requests --audit` replays a
  JSONL request corpus through the policy; a call that passes every check is audited
  `UPSTREAM_ERROR` because the dry run attaches no live server.
- Synthetic fixtures `tests/fixtures/mcp/tools.json` and `requests.jsonl`; the escalation
  fixture is denied with exactly one `PRIV_ESCALATION` record.

## Unreleased — s01-log-triage

### Added

- `sec_portfolio.logtriage`: JSONL ingest with typed records and `LogParseError` naming the
  offending field.
- Deterministic C2 beacon detector: coefficient-of-variation over inter-arrival times, gated
  on `min_hits=6` / `max_cv=0.25`, emitting a composite score in `[0, 1]`.
- Optional model stage: one bounded batch of residual rare-process candidates, with
  unparseable model output recorded as `errors`.
- Deduplication and noise budget with an always-reported `suppressed` count.
- CLI `python -m sec_portfolio.logtriage --input PATH --out PATH` (`--noise-budget`,
  `--live`), exit 0 clean, 1 on report errors, 2 on unreadable input.
- Declared degraded mode (`provider_mode: unavailable`, `degraded: true`) when no provider
  is injected or the provider fails.
- Synthetic fixtures: `beacon_day.jsonl` (one planted 60 s beacon, every fire time within
  2 s of the grid and every inter-arrival within 60 +/- 2 s) and `benign_day.jsonl`
  (irregular traffic), regenerable via `tests/fixtures/make_fixtures.py`. The jitter bound
  is enforced by `test_fixture_beacon_jitter_stays_within_two_seconds`.
- Source size: the plan's 300-line ceiling is met by `core.py` (288 physical lines, 250
  non-blank); the counting convention ("the module" = `core.py`) is declared in the package
  README and enforced by `test_core_module_source_stays_under_300_lines`.
