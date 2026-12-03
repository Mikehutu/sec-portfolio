# authbroker (slice s07)

> **In Plain English (ELI5):** Instead of giving an AI agent a permanent master key that works forever, `authbroker` hands out temporary 5-minute keycards (signed JWTs) that only open specific doors (scopes). If an agent gets compromised, its keycard expires in minutes—or you can revoke it immediately.

A machine credential broker for a fixed client registry: trusted calling code names a
registered client, the broker mints a scoped HS256 JWT with a hard 300-second lifetime, and
the resource verifies that token before acting. Everything is stdlib
(`hmac`, `hashlib`, `base64`, `json`, `time`); no PyJWT, no IdP, no network.

This package does **not** authenticate clients — read "Does not authenticate the client"
below before deploying it.

Grant shape follows RFC 6749 §4.4, token handling follows RFC 8725, revocation follows
RFC 7009. Research notes and rejected alternatives: `docs/research/s07-auth-broker.md`.

## Contract

```python
Broker(clients: dict[str, set[str]], signing_key: bytes, audience: str, issuer: str,
       now: Callable[[], float] | None = None)

Broker.issue(client_id, requested_scope: Sequence[str], ttl_seconds: int = 300) -> str
Broker.verify(token: str, required_scope: Sequence[str]) -> Claims
Broker.revoke(jti: str) -> None
```

`Claims` is a frozen dataclass carrying `sub`, `scope` (a `frozenset[str]`), `jti`, `iat`,
`exp`, `aud`, `iss`. `TokenError(code)` carries a closed code from `CODES`; constructing it
with anything else raises `ValueError`.

| Code | Raised when |
|---|---|
| `MALFORMED` | wrong segment count, non-base64url segment (non-ASCII, `+`/`/`, padding, non-zero trailing bits), non-JSON member, duplicate member, missing or mistyped claim, an unsupported `crit` header member, `exp < iat`, or `iss` mismatch |
| `ALG_NOT_ALLOWED` | header `alg` is anything other than `HS256`, including `none` |
| `BAD_SIGNATURE` | HMAC-SHA256 over `header.payload` does not match, compared in constant time |
| `AUD_MISMATCH` | `aud` is not the configured audience |
| `EXPIRED` | `exp <= now` (RFC 7519: the token is invalid at the expiry instant) |
| `REVOKED` | the `jti` is in the broker's revocation set |
| `SCOPE_DENIED` | unknown client, a scope outside the client registry, or a required scope the token was not issued for |
| `TTL_EXCEEDED` | `ttl_seconds` outside `1..300` at issuance, a token whose `exp - iat` exceeds 300, or a token whose remaining lifetime `exp - now` exceeds 300 |

## Behaviour pinned by tests

- Least privilege runs twice: `issue` rejects any scope outside `clients[client_id]`, and
  `verify` rejects a `required_scope` the token was not issued for. Verification never
  widens a token.
- Verification order is: structure → `alg` pinning → signature → claim shape → `aud` →
  `iss` → lifetime cap → `exp` → revocation → scope. `alg` is checked before the
  signature so `alg: none` reports `ALG_NOT_ALLOWED`, not `BAD_SIGNATURE`.
- Segments are canonical base64url: unpadded, alphabet-limited to `A-Za-z0-9-_`, and the
  decoded bytes must re-encode to exactly the input. `+`/`/`, padding and non-zero trailing
  bits all decode to bytes that already have a base64url spelling, so accepting them would
  give two strings for one credential. Every segment is validated before the HMAC is
  computed, so untrusted input can never reach an `encode()` call and escape as
  `UnicodeEncodeError`.
- `revoke` is idempotent and an unknown `jti` is not an error, so revocation does not leak
  whether a token existed (RFC 7009).
- The CLI fails closed on revocation: `--revocations` is required for both `verify` and
  `revoke`, and concurrent `revoke` writers are serialised by an exclusive lock, so no
  revocation is silently lost. A group/world-readable key file is warned about, not ignored.
  Pinned by `test_cli_verify_without_revocations_flag_is_a_config_error`,
  `test_cli_revoke_without_revocations_flag_is_a_config_error`,
  `test_concurrent_revokes_do_not_lose_an_update` and
  `test_cli_warns_when_key_file_is_group_or_world_readable`.
- The clock is injectable (`now`), so expiry is deterministic in tests. Default is
  `time.time`.
- The signing key is caller-supplied and never hardcoded; the constructor refuses anything
  under 16 bytes and recommends 32 (RFC 8725 §3.3).

## Stated conventions (plan ambiguity resolved here)

- **`iss` mismatch is reported as `MALFORMED`.** The contract's code set is closed and has
  no issuer-specific code; a token minted for another issuer does not carry this broker's
  claims. Pinned by `test_wrong_issuer_rejected`.
- **A `crit` header member is rejected as `MALFORMED`.** RFC 8725 §3.1 requires a recipient
  to reject a token naming a critical extension it does not implement; this package
  implements none, so any `crit` fails closed instead of being ignored. Pinned by
  `test_unsupported_critical_header_rejected`.
- **The 300-second cap is enforced at verification too**, not only at issuance: a validly
  signed token claiming a longer window raises `TTL_EXCEEDED`. Pinned by
  `test_token_with_overlong_lifetime_rejected`.
- **The cap bounds effective validity, not just the declared window.** A token whose `iat`
  sits in the future keeps `exp - iat <= 300` while remaining valid for far longer than the
  cap in wall-clock time, so `exp - now` is bounded as well; such a token raises
  `TTL_EXCEEDED`. Pinned by `test_future_dated_iat_cannot_extend_effective_lifetime`.
- **Compact segments must be canonical base64url.** Padding, the standard alphabet's
  `+`/`/` and non-zero trailing bits each decode to bytes that already have a base64url
  spelling, which would make two strings for one credential; all three are `MALFORMED`.
  Pinned by `test_padded_base64_segment_rejected`,
  `test_standard_base64_alphabet_body_segment_rejected` and
  `test_non_canonical_signature_segment_rejected`.
- **Duplicate JSON members are rejected** rather than resolved by parser precedence.
  Pinned by `test_duplicate_claim_members_rejected`.
- **Untrusted input fails with `TokenError`, never `TypeError` or `UnicodeEncodeError`.**
  `issue` rejects a non-string `client_id` and any non-string, unhashable or non-iterable
  requested scope with `SCOPE_DENIED`; without those checks an unhashable element would
  crash while the request set is built and a non-iterable would crash in `list()`. `verify`
  rejects a non-ASCII segment as `MALFORMED` before the HMAC helper encodes it. `verify`'s
  `required_scope` is route configuration rather than client input, so a non-string or
  non-iterable value raises `ValueError` as a caller bug. `revoke` likewise refuses a
  non-string `jti` with `ValueError` instead of silently adding it to the revocation set —
  an unknown but well-formed `jti` is still accepted. Pinned by
  `test_unhashable_scope_at_issuance_denied`, `test_non_iterable_scope_at_issuance_denied`,
  `test_unhashable_client_id_denied`, `test_non_string_required_scope_is_a_programming_error`,
  `test_non_iterable_required_scope_is_a_programming_error`,
  `test_revoke_requires_a_string_jti` and `test_non_ascii_segment_is_malformed`.

## Does not authenticate the client

`issue(client_id, ...)` trusts the caller's assertion of `client_id`. There is no client
secret, no `client_secret` parameter and no credential check anywhere in this package, so
anything that can call `issue` can obtain a token for any client in the registry. RFC 6749
§4.4 expects the client to authenticate at the token endpoint; that step belongs to the
boundary the broker runs behind (an authenticated service, a private socket, an mTLS
terminator) and is deliberately out of scope for this slice. Do not expose `issue` to an
untrusted network, and do not treat a token as evidence that the client is who it says.

## CLI

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.authbroker \
    --clients clients.json --key-file key.hex \
    --audience aud-sec-portfolio --issuer iss-sec-portfolio \
    issue --client-id worker --scope logs:read --ttl 300
```

`clients.json` maps client ids to scope lists, e.g. `{"worker": ["logs:read"]}`. The key
file holds the hex signing key; without `--key-file` the key is read from
`AUTHBROKER_SIGNING_KEY`. Generate one with `openssl rand -hex 32`. If the key file is
readable by group or others, the CLI prints a warning naming the mode and suggesting
`chmod 600`; it still runs, because refusing would break a mount whose mode the operator
cannot change, but silence would hide a real exposure of the trust anchor.

Subcommands: `issue` prints the token; `verify` prints the claims as JSON, or the code to
stderr; `revoke` records the `jti` in `--revocations` (a JSON list) so a later `verify` in
a different process sees the revocation. Exit codes: 0 ok, 1 rejected token, 2 config error.

`--revocations` is **required** for `verify` and `revoke`; omitting it is a config error
(exit 2), never an empty revocation set. For `verify` that is the fail-open that would
re-enable every revoked `jti` after a typo or a deleted flag; for `revoke` it is a
revocation that would be discarded when the process exits, so reporting success would be a
lie. `verify` also requires the file to exist: a missing file is a config error (exit 2).
`revoke` creates the file when it is absent.

`revoke` is a read-modify-write under an exclusive `fcntl.flock` on `<resolved file>.lock`,
and installs the result with `os.replace` from a uniquely named `mkstemp` staging file. The
target is resolved once and used for the lock, the read and the write, so two spellings of
one file (`r.json` vs `../dir/r.json`, a symlink alias) share a single lock instead of each
taking its own and losing the other's revocation — and a revoke through a symlink alias
updates the real list rather than replacing the link with a regular file. The lock serialises
concurrent writers, so two `revoke` runs revoking different `jti` values both survive instead
of the last writer installing its snapshot and dropping the other's revocation; the unique
staging name keeps two writers from interleaving into one temp file; and `os.replace` keeps a
crash mid-write from truncating the live list.

Path resolution canonicalises `..` segments and symlinks. It cannot recognise two hard links
or two bind-mounted names for one file as the same file; hard links are unsupported anyway
because `os.replace` breaks the link on the first revoke, and a bind-mounted directory exposes
the same directory entries, so same-named revocation files under two mount paths already
share their lock file.

A revocation file that exists but does not parse (or cannot be read) is a config error for
both `verify` and `revoke` (exit 2, no traceback). `revoke` parses the shared list inside the
dispatch path rather than while loading the broker, so that failure is reported as the
configuration fault it is instead of surfacing as a rejected token (exit 1). Pinned by
`test_revoke_lock_identity_is_spelling_independent`,
`test_revoke_through_symlink_alias_updates_the_real_file` and
`test_cli_revoke_on_malformed_revocations_file_is_a_config_error`.

The CLI inherits the same limitation: `issue` mints a token for whatever `--client-id` it is
given. Anyone who can run the CLI against the key can mint any registered client's token.
`--token` is a bearer credential on the command line, so it is visible in `ps` and in shell
history for the token's lifetime; keep the lifetime short and prefer a wrapper that does not
echo the argument if that matters in your environment.

## What this does not prove

- No client authentication and no attested workload identity. There is no client secret in
  this package: `client_id` is asserted by the caller, as described above. SPIFFE/SPIRE
  exists for attested SVIDs, and this package is not that.
- No OAuth 2.0 conformance or interoperability with a real authorisation server.
- No protection against a compromised broker host: the signing key lives there.
- Revocation is a per-broker in-memory set (optionally a JSON file via the CLI); there is no
  distributed revocation propagation.
- No refresh tokens, authorisation-code flow, or JWKS publication.
