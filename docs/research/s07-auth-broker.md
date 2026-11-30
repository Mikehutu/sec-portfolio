# Research — s07-auth-broker

## Question

What does a correct machine-to-machine credential flow look like, which JWT mistakes are
well documented, and how do we enforce least privilege and revocation without standing up an
identity provider?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| RFC 6749 §4.4 [1] | Defines the client-credentials grant for machine clients | The grant shape: client authenticates, receives an access token, no user context | Full authorisation-server implementation |
| RFC 8725 (BCP 225) [2] | JWT best current practices | Algorithm pinning, claim validation, short lifetimes, no `none` | The complete BCP checklist |
| RFC 7009 [3] | OAuth 2.0 token revocation | Revocation as an explicit endpoint and a server-side check | Refresh-token semantics, which machine clients here do not use |
| SPIFFE/SPIRE [4][5] | Workload identity with short-lived, attested SVIDs | The principle: identity is workload-scoped and credentials are short-lived | Node/workload attestation infrastructure |

## Technique notes

Client credentials, per RFC 6749 §4.4: the client authenticates to the token endpoint and
receives an access token; there is no resource owner [1]. Our broker issues a signed JWT with
claims `iss`, `sub` (client id), `aud`, `scope`, `iat`, `exp`, `jti`. Lifetime is capped at
300 seconds; a request for a longer lifetime is rejected rather than clamped silently.

JWT handling follows RFC 8725 [2]:

- The algorithm is pinned at verification; a token whose header names another algorithm, or
  `none`, is rejected.
- `aud` and `iss` are validated against configured values, not ignored.
- `exp` is required; a token without it is rejected.
- Signature comparison is constant-time.
- The signing key comes from the environment or a file path, never from the token.

Revocation follows RFC 7009's model [3]: the broker keeps a revocation set keyed by `jti` and
checks it on every verification. Revocation is explicit and idempotent; revoking an unknown
`jti` succeeds without leaking whether it existed.

Least privilege is enforced at issuance: a client registry maps `client_id` to an allowed
scope set, and a request for a scope outside that set is rejected with `SCOPE_DENIED`. The
verifier also re-checks the scope against the route's requirement, so a token cannot be used
for a capability it was not issued for even if it is otherwise valid.

The SPIFFE comparison matters for honesty [4][5]: SPIFFE solves the same problem with
attested workload identity and very short-lived SVIDs. Our broker is a software reference
implementation with a shared secret per client, not an attested identity system.

## Feasibility on our hardware

Pure Python with `hmac`, `hashlib`, `base64`, `json`, and a monotonic clock. No external IdP,
no network. Tests use a fixed clock and a fixed key so expiry and revocation are
deterministic. A small CLI exposes `issue`, `verify`, and `revoke`.

## Design decisions forced by the research

1. 300-second lifetime is a hard cap, and over-long requests fail loudly.
2. Algorithm pinning and `none` rejection are mandatory, not optional configuration.
3. `aud` and `iss` validation is on by default; the test covers a wrong-audience token.
4. Revocation is a server-side `jti` set checked at verification, with idempotent revoke.
5. Least privilege is enforced twice: at issuance against the client registry, and at
   verification against the route requirement.
6. The README says this is not an attested identity system and points at SPIFFE for that.

## Claims we can make

- The broker issues a scoped token with a 300-second lifetime and rejects a longer request.
- Verification rejects expired, revoked, wrong-audience and algorithm-confused tokens with
  distinct reason codes.
- Scope enforcement happens at issuance and at verification.

## Claims we cannot make

- OAuth 2.0 conformance or interoperability with a real authorisation server.
- Attested workload identity; the client secret is a shared secret, not a hardware-backed
  credential.
- Protection against a compromised broker host; the signing key lives on that host.

## Sources

1. RFC 6749, The OAuth 2.0 Authorization Framework, §4.4 —
   https://www.rfc-editor.org/rfc/rfc6749.html
2. RFC 8725, JSON Web Token Best Current Practices —
   https://www.rfc-editor.org/rfc/rfc8725.pdf
3. RFC 7009, OAuth 2.0 Token Revocation — https://www.rfc-editor.org/info/rfc7009/
4. SPIFFE, "SPIRE Concepts" — https://spiffe.io/docs/latest/spire-about/spire-concepts/
5. SPIFFE, "Working with SVIDs" — https://spiffe.io/docs/latest/deploying/svids/

Fetched: 1; search-result only: 4
