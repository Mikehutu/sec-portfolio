"""The client-credentials broker: issuance, verification and revocation.

Grant shape follows RFC 6749 §4.4 (machine client, no resource owner); token
handling follows RFC 8725 (algorithm pinning, mandatory claim validation, short
lifetimes); revocation follows RFC 7009 (explicit, idempotent, server-side).
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence

from .tokens import (
    ALGORITHM,
    AUD_MISMATCH,
    EXPIRED,
    MALFORMED,
    REVOKED,
    SCOPE_DENIED,
    TTL_EXCEEDED,
    Claims,
    TokenError,
    decode,
    encode,
)

#: Hard cap on credential lifetime, in seconds. Longer requests fail loudly rather
#: than being silently clamped, and tokens claiming a longer window are rejected.
MAX_TTL_SECONDS = 300

#: HS256 keys shorter than this are refused. RFC 8725 §3.3 recommends a key at least
#: as long as the hash output (32 bytes); 16 is the enforced floor, 32 is advised.
MIN_SIGNING_KEY_BYTES = 16


class Broker:
    """Issues and verifies scoped machine credentials for a fixed client registry."""

    def __init__(
        self,
        clients: Mapping[str, Iterable[str]],
        signing_key: bytes,
        audience: str,
        issuer: str,
        now: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(signing_key, (bytes, bytearray)):
            raise ValueError("signing_key must be bytes")
        if len(signing_key) < MIN_SIGNING_KEY_BYTES:
            raise ValueError(f"signing_key must be at least {MIN_SIGNING_KEY_BYTES} bytes")
        if not isinstance(audience, str) or not audience:
            raise ValueError("audience must be a non-empty string")
        if not isinstance(issuer, str) or not issuer:
            raise ValueError("issuer must be a non-empty string")
        if not isinstance(clients, Mapping):
            raise ValueError("clients must be a mapping of client_id to scopes")

        self._signing_key = bytes(signing_key)
        self._audience = audience
        self._issuer = issuer
        self._clients = {client_id: frozenset(scopes) for client_id, scopes in clients.items()}
        self._revoked: set[str] = set()
        self._now: Callable[[], float] = time.time if now is None else now

    def issue(
        self,
        client_id: str,
        requested_scope: Sequence[str],
        ttl_seconds: int = MAX_TTL_SECONDS,
    ) -> str:
        """Mint a scoped token for ``client_id``.

        Raises ``SCOPE_DENIED`` for an unknown client or a scope outside its registry
        entry, and ``TTL_EXCEEDED`` for a lifetime outside ``1..MAX_TTL_SECONDS``.
        """
        if not isinstance(client_id, str):
            raise TokenError(SCOPE_DENIED, "client_id must be a string")
        allowed = self._clients.get(client_id)
        if allowed is None:
            raise TokenError(SCOPE_DENIED, f"unknown client {client_id!r}")

        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
            raise TokenError(TTL_EXCEEDED, "ttl_seconds must be an integer")
        if not 0 < ttl_seconds <= MAX_TTL_SECONDS:
            raise TokenError(TTL_EXCEEDED, f"ttl_seconds must be between 1 and {MAX_TTL_SECONDS}")

        # requested_scope is untrusted client input: validate it before building the
        # set, otherwise an unhashable element escapes as TypeError instead of a
        # TokenError and the closed-code contract leaks. A non-iterable request is
        # the same hazard one step earlier, in list().
        try:
            requested_items = list(requested_scope)
        except TypeError:
            raise TokenError(
                SCOPE_DENIED, "requested scope must be a sequence of strings"
            ) from None
        if any(not isinstance(item, str) for item in requested_items):
            raise TokenError(SCOPE_DENIED, "requested scope must be a sequence of strings")
        requested = frozenset(requested_items)
        denied = requested - allowed
        if denied:
            raise TokenError(
                SCOPE_DENIED,
                f"client {client_id!r} is not allowed {sorted(denied)}",
            )

        issued_at = int(self._now())
        payload = {
            "iss": self._issuer,
            "sub": client_id,
            "aud": self._audience,
            "scope": sorted(requested),
            "iat": issued_at,
            "exp": issued_at + ttl_seconds,
            "jti": uuid.uuid4().hex,
        }
        return encode({"alg": ALGORITHM, "typ": "JWT"}, payload, self._signing_key)

    def verify(self, token: str, required_scope: Sequence[str]) -> Claims:
        """Verify signature, algorithm, audience, issuer, lifetime, revocation, scope.

        Raises ``TokenError`` with the matching code. There is no unsafe mode: every
        check runs on every call. ``required_scope`` comes from route configuration,
        so a non-string entry is a caller bug and raises ``ValueError``.
        """
        try:
            required_items = list(required_scope)
        except TypeError:
            raise ValueError("required_scope must be a sequence of strings") from None
        if any(not isinstance(item, str) for item in required_items):
            raise ValueError("required_scope must be a sequence of strings")

        payload = decode(token, self._signing_key)

        if payload["aud"] != self._audience:
            raise TokenError(AUD_MISMATCH, f"audience {payload['aud']!r} is not accepted")
        # The closed code set has no issuer-specific code; a token minted for another
        # issuer does not carry this broker's claims, so it is reported MALFORMED.
        if payload["iss"] != self._issuer:
            raise TokenError(MALFORMED, f"issuer {payload['iss']!r} is not accepted")
        now = self._now()
        if payload["exp"] - payload["iat"] > MAX_TTL_SECONDS:
            raise TokenError(TTL_EXCEEDED, f"lifetime exceeds {MAX_TTL_SECONDS} seconds")
        # The cap is on effective validity, not only on the declared window. A token
        # whose iat sits in the future keeps exp - iat <= 300 while staying valid for
        # far longer than the cap in wall-clock time, so the remaining lifetime is
        # bounded against the clock too.
        if payload["exp"] - now > MAX_TTL_SECONDS:
            raise TokenError(TTL_EXCEEDED, f"remaining lifetime exceeds {MAX_TTL_SECONDS} seconds")
        if payload["exp"] <= now:
            raise TokenError(EXPIRED, "token has expired")
        if payload["jti"] in self._revoked:
            raise TokenError(REVOKED, "token has been revoked")

        granted = frozenset(payload["scope"])
        missing = frozenset(required_items) - granted
        if missing:
            raise TokenError(SCOPE_DENIED, f"token lacks scope {sorted(missing)}")

        return Claims(
            sub=payload["sub"],
            scope=granted,
            jti=payload["jti"],
            iat=payload["iat"],
            exp=payload["exp"],
            aud=payload["aud"],
            iss=payload["iss"],
        )

    def revoke(self, jti: str) -> None:
        """Revoke a token id. Idempotent; an unknown ``jti`` is not an error."""
        if not isinstance(jti, str):
            raise ValueError("jti must be a string")
        self._revoked.add(jti)
