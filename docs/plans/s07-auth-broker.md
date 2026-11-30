# Slice Plan: s07-auth-broker

## Goal

Ship the `authbroker` package: a machine OAuth2 client-credentials broker that issues scoped
JWTs with a hard 300-second lifetime cap, enforces least privilege at issuance and at
verification, and rejects expired, revoked, wrong-audience and algorithm-confused tokens.

## Target files

- src/sec_portfolio/authbroker/__init__.py
- src/sec_portfolio/authbroker/README.md
- src/sec_portfolio/authbroker/__main__.py
- src/sec_portfolio/authbroker/tokens.py
- src/sec_portfolio/authbroker/broker.py
- tests/test_auth_broker.py

## Research basis

See docs/research/s07-auth-broker.md. The grant shape follows RFC 6749 §4.4; token handling
follows RFC 8725; revocation follows RFC 7009; SPIFFE is cited as the attested-identity system
this package is not.

## Contract

- `TokenError(code: str)` with closed codes: `EXPIRED`, `REVOKED`, `BAD_SIGNATURE`,
  `ALG_NOT_ALLOWED`, `AUD_MISMATCH`, `SCOPE_DENIED`, `TTL_EXCEEDED`, `MALFORMED`.
- `Broker(clients: dict[str, set[str]], signing_key: bytes, audience: str, issuer: str)`.
- `Broker.issue(client_id, requested_scope: Sequence[str], ttl_seconds: int = 300) -> str`
  returns a compact JWS. `ttl_seconds > 300` raises `TokenError("TTL_EXCEEDED")`.
- `Broker.verify(token: str, required_scope: Sequence[str]) -> Claims` raises `TokenError`
  with the matching code; `Claims` carries `sub`, `scope`, `jti`, `iat`, `exp`, `aud`, `iss`.
- `Broker.revoke(jti: str) -> None` is idempotent; an unknown `jti` is not an error.
- Signature is HMAC-SHA256 over `base64url(header).base64url(payload)`, compared in constant
  time. The header `alg` must equal `HS256`; `none` and any other algorithm are rejected.
- Clock is injectable (`now: Callable[[], float]`) so expiry is deterministic in tests.

## Success Criteria

- AC1: a valid token for a permitted scope verifies and returns the expected claims.
  Check: `pytest -q tests/test_auth_broker.py -k valid`
- AC2: an expired token raises `TokenError` with code `EXPIRED`.
  Check: `pytest -q tests/test_auth_broker.py -k expired`
- AC3: a revoked token raises `TokenError` with code `REVOKED`.
  Check: `pytest -q tests/test_auth_broker.py -k revoked`
- AC4: requesting a scope outside the client registry raises `SCOPE_DENIED`, and a token used
  for an unissued scope raises `SCOPE_DENIED` at verification.
  Check: `pytest -q tests/test_auth_broker.py -k scope`
- AC5: `ttl_seconds=301` raises `TTL_EXCEEDED`, and a token with `alg: none` raises
  `ALG_NOT_ALLOWED`.
  Check: `pytest -q tests/test_auth_broker.py -k ttl_or_alg`
- AC6: the full module suite passes.
  Check: `pytest -q tests/test_auth_broker.py`

## Constraints

- stdlib `hmac`, `hashlib`, `base64`, `json`, `time`; no PyJWT dependency.
- The signing key comes from the caller or the environment; never hardcoded in the module.
- Verification validates `iss`, `aud`, `exp` and `alg` by default; there is no "unsafe" mode.

## Out of scope

- Refresh tokens, authorisation-code flow, JWKS publication, real IdP interoperability,
  attested workload identity.
