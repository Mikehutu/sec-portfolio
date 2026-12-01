"""Machine credential broker for sec-portfolio (slice s07).

Issues scoped HS256 JWTs under an OAuth2 client-credentials grant, enforces least
privilege at issuance and at verification, and rejects expired, revoked,
wrong-audience and algorithm-confused tokens.

The signing key is supplied by the caller (or the CLI environment); nothing in this
package hardcodes a key. This is a software reference implementation, not an
attested workload-identity system — see SPIFFE/SPIRE for that.
"""

from __future__ import annotations

from .broker import MAX_TTL_SECONDS, Broker
from .tokens import CODES, Claims, TokenError

__all__ = ["Broker", "Claims", "CODES", "MAX_TTL_SECONDS", "TokenError"]
