# authbroker (slice s07)

A machine OAuth2 client-credentials broker: a client authenticates with its registered
identity, the broker mints a scoped HS256 JWT with a hard 300-second lifetime, and the
resource verifies that token before acting. Everything is stdlib
(`hmac`, `hashlib`, `base64`, `json`, `time`); no PyJWT, no IdP, no network.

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
| `MALFORMED` | wrong segment count, non-base64url segment, non-JSON member, duplicate member, missing or mistyped claim, `exp < iat`, or `iss` mismatch |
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
- `revoke` is idempotent and an unknown `jti` is not an error, so revocation does not leak
  whether a token existed (RFC 7009).
- The clock is injectable (`now`), so expiry is deterministic in tests. Default is
  `time.time`.
- The signing key is caller-supplied and never hardcoded; the constructor refuses anything
  under 16 bytes and recommends 32 (RFC 8725 §3.3).

## Stated conventions (plan ambiguity resolved here)

- **`iss` mismatch is reported as `MALFORMED`.** The contract's code set is closed and has
  no issuer-specific code; a token minted for another issuer does not carry this broker's
  claims. Pinned by `test_wrong_issuer_rejected`.
- **The 300-second cap is enforced at verification too**, not only at issuance: a validly
  signed token claiming a longer window raises `TTL_EXCEEDED`. Pinned by
  `test_token_with_overlong_lifetime_rejected`.
- **The cap bounds effective validity, not just the declared window.** A token whose `iat`
  sits in the future keeps `exp - iat <= 300` while remaining valid for far longer than the
  cap in wall-clock time, so `exp - now` is bounded as well; such a token raises
  `TTL_EXCEEDED`. Pinned by `test_future_dated_iat_cannot_extend_effective_lifetime`.
- **Compact segments must be unpadded.** Padding a segment can decode to identical bytes,
  which would make two strings for one credential; padded input is `MALFORMED`. Pinned by
  `test_padded_base64_segment_rejected`.
- **Duplicate JSON members are rejected** rather than resolved by parser precedence.
  Pinned by `test_duplicate_claim_members_rejected`.
- **Untrusted input fails with `TokenError`, never `TypeError`.** `issue` rejects a
  non-string `client_id` and any non-string, unhashable or non-iterable requested scope with
  `SCOPE_DENIED`; without those checks an unhashable element would crash while the request
  set is built and a non-iterable would crash in `list()`. `verify`'s `required_scope` is
  route configuration rather than client input, so a non-string or non-iterable value raises
  `ValueError` as a caller bug. `revoke` likewise refuses a non-string `jti` with
  `ValueError` instead of silently adding it to the revocation set — an unknown but
  well-formed `jti` is still accepted. Pinned by
  `test_unhashable_scope_at_issuance_denied`, `test_non_iterable_scope_at_issuance_denied`,
  `test_unhashable_client_id_denied`, `test_non_string_required_scope_is_a_programming_error`,
  `test_non_iterable_required_scope_is_a_programming_error` and
  `test_revoke_requires_a_string_jti`.

## CLI

```bash
python -m sec_portfolio.authbroker \
    --clients clients.json --key-file key.hex \
    --audience aud-sec-portfolio --issuer iss-sec-portfolio \
    issue --client-id worker --scope logs:read --ttl 300
```

`clients.json` maps client ids to scope lists, e.g. `{"worker": ["logs:read"]}`. The key
file holds the hex signing key; without `--key-file` the key is read from
`AUTHBROKER_SIGNING_KEY`. Generate one with `openssl rand -hex 32`.

Subcommands: `issue` prints the token; `verify` prints the claims as JSON, or the code to
stderr; `revoke` records the `jti` in `--revocations` (a JSON list) so a later `verify` in
a different process sees the revocation. Exit codes: 0 ok, 1 rejected token, 2 config error.

## What this does not prove

- No OAuth 2.0 conformance or interoperability with a real authorisation server.
- No attested workload identity. The client credential is a shared secret; SPIFFE/SPIRE
  exists for attested SVIDs, and this package is not that.
- No protection against a compromised broker host: the signing key lives there.
- Revocation is a per-broker in-memory set (optionally a JSON file via the CLI); there is no
  distributed revocation propagation.
- No refresh tokens, authorisation-code flow, or JWKS publication.
