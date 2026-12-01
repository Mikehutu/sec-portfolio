"""Machine credential broker for sec-portfolio (slice s07).

Issues scoped HS256 JWTs for a client registry supplied by trusted calling code,
enforces least privilege at issuance and at verification, and rejects expired,
revoked, wrong-audience, wrong-issuer, algorithm-confused and non-canonical tokens.

There is no client authentication in this package: ``issue`` mints a token for a
``client_id`` the caller asserts. The caller is responsible for authenticating the
client and for running the broker behind that authenticated boundary; see
"Does not authenticate the client" in ``README.md``.

The signing key is supplied by the caller (or the CLI environment); nothing in this
package hardcodes a key. The CLI's ``verify`` and ``revoke`` require ``--revocations``:
an omitted flag is a config error, never an empty revocation set, because treating it as
empty would silently re-enable every revoked ``jti``. This is a software reference
implementation, not an attested workload-identity system — see SPIFFE/SPIRE for that.
"""

from __future__ import annotations

from .broker import MAX_TTL_SECONDS, Broker
from .tokens import CODES, Claims, TokenError

__all__ = ["Broker", "Claims", "CODES", "MAX_TTL_SECONDS", "TokenError"]
