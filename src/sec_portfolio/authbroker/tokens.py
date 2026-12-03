"""Compact JWS primitives: HS256 encoding, strict decoding, closed error codes.

Everything here is stdlib (``hmac``, ``hashlib``, ``base64``, ``json``). Only HS256 is
implemented and only HS256 is accepted; there is no "unsafe" verification mode.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

ALGORITHM = "HS256"

EXPIRED = "EXPIRED"
REVOKED = "REVOKED"
BAD_SIGNATURE = "BAD_SIGNATURE"
ALG_NOT_ALLOWED = "ALG_NOT_ALLOWED"
AUD_MISMATCH = "AUD_MISMATCH"
SCOPE_DENIED = "SCOPE_DENIED"
TTL_EXCEEDED = "TTL_EXCEEDED"
MALFORMED = "MALFORMED"

CODES = frozenset(
    {
        EXPIRED,
        REVOKED,
        BAD_SIGNATURE,
        ALG_NOT_ALLOWED,
        AUD_MISMATCH,
        SCOPE_DENIED,
        TTL_EXCEEDED,
        MALFORMED,
    }
)

#: Claims every accepted token must carry, in the order the contract lists them.
CLAIM_NAMES = ("sub", "scope", "jti", "iat", "exp", "aud", "iss")

_STRING_CLAIMS = ("sub", "jti", "aud", "iss")
_INTEGER_CLAIMS = ("iat", "exp")


class TokenError(Exception):
    """A credential was rejected.

    ``code`` is always a member of :data:`CODES`; an unknown code is a programming
    error and raises :class:`ValueError` instead.
    """

    def __init__(self, code: str, detail: str = "") -> None:
        if code not in CODES:
            raise ValueError(f"unknown token error code: {code!r}")
        super().__init__(code)
        self.code = code
        self.detail = detail

    def __str__(self) -> str:
        return self.code if not self.detail else f"{self.code}: {self.detail}"


@dataclass(frozen=True)
class Claims:
    """A verified token's claims. ``scope`` is a frozenset of granted scopes."""

    sub: str
    scope: frozenset[str]
    jti: str
    iat: int
    exp: int
    aud: str
    iss: str


def b64url_encode(raw: bytes) -> str:
    """Encode bytes as unpadded base64url (RFC 7515 compact serialisation)."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


#: The base64url alphabet. ``base64.b64decode(altchars=b"-_")`` *also* accepts the
#: standard alphabet's ``+`` and ``/``, so membership has to be checked here rather
#: than trusted from the decoder.
_B64URL_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _require_segment(segment: str) -> None:
    """Reject anything that is not a non-empty, unpadded base64url segment.

    This runs before any encoding step, so a non-ASCII segment is reported as
    ``MALFORMED`` rather than escaping as ``UnicodeEncodeError``.
    """
    if not isinstance(segment, str) or not segment:
        raise TokenError(MALFORMED, "not an unpadded base64url segment")
    if "=" in segment or not set(segment) <= _B64URL_ALPHABET:
        raise TokenError(MALFORMED, "segment is not base64url")


def b64url_decode(segment: str) -> bytes:
    """Decode one compact-JWS segment, strictly and canonically.

    Padding is rejected, ``+``/``/`` are rejected, and the decoded bytes must
    re-encode to exactly the input segment. Accepting any of those spellings would
    give two distinct strings for the same credential, and a segment whose trailing
    bits are non-zero is a third spelling of the same bytes.
    """
    _require_segment(segment)
    raw = segment.encode("ascii")
    try:
        decoded = base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise TokenError(MALFORMED, "segment is not base64url") from None
    if b64url_encode(decoded) != segment:
        raise TokenError(MALFORMED, "segment is not canonical base64url")
    return decoded


def _loads_object(raw: bytes) -> dict[str, Any]:
    """Decode a segment to a JSON object, rejecting duplicate keys.

    Duplicate members are a known JWT hazard because JSON parsers disagree on which
    value wins; a token carrying them is rejected rather than guessed at.
    """

    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise TokenError(MALFORMED, f"duplicate member {key!r}")
            out[key] = value
        return out

    try:
        data = json.loads(raw, object_pairs_hook=no_duplicates)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError):
        raise TokenError(MALFORMED, "segment is not JSON") from None
    if not isinstance(data, dict):
        raise TokenError(MALFORMED, "segment is not a JSON object")
    return data


def _mac(signing_input: str, signing_key: bytes) -> bytes:
    return hmac.new(signing_key, signing_input.encode("ascii"), hashlib.sha256).digest()


def encode(header: dict[str, Any], payload: dict[str, Any], signing_key: bytes) -> str:
    """Serialise a signed compact JWS."""
    head = b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    body = b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signature = _mac(f"{head}.{body}", signing_key)
    return f"{head}.{body}.{b64url_encode(signature)}"


def _require_claims(payload: dict[str, Any]) -> None:
    for name in _STRING_CLAIMS:
        if not isinstance(payload.get(name), str):
            raise TokenError(MALFORMED, f"claim {name!r} must be a string")
    for name in _INTEGER_CLAIMS:
        value = payload.get(name)
        if isinstance(value, bool) or not isinstance(value, int):
            raise TokenError(MALFORMED, f"claim {name!r} must be an integer")
    scope = payload.get("scope")
    if not isinstance(scope, list) or any(not isinstance(item, str) for item in scope):
        raise TokenError(MALFORMED, "claim 'scope' must be a list of strings")
    if payload["exp"] < payload["iat"]:
        raise TokenError(MALFORMED, "claim 'exp' precedes claim 'iat'")


def decode(token: str, signing_key: bytes) -> dict[str, Any]:
    """Verify the structure, algorithm and signature; return the payload.

    Order matters: the header is parsed and the algorithm pinned *before* the
    signature is checked, so ``alg: none`` is reported as ``ALG_NOT_ALLOWED`` rather
    than as a signature failure. Claim semantics (audience, expiry, scope) are the
    broker's job, not this function's.
    """
    if not isinstance(token, str):
        raise TokenError(MALFORMED, "token is not a string")
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError(MALFORMED, "compact JWS must have three segments")
    head_segment, body_segment, signature_segment = parts

    header = _loads_object(b64url_decode(head_segment))
    algorithm = header.get("alg")
    if algorithm != ALGORITHM:
        raise TokenError(ALG_NOT_ALLOWED, f"alg {algorithm!r} is not {ALGORITHM}")
    # RFC 8725 §3.1: a recipient must reject a token that names a critical extension it
    # does not implement. This package implements none, so any `crit` fails closed
    # rather than being silently ignored.
    if "crit" in header:
        raise TokenError(MALFORMED, "unsupported critical header member")

    # The body is only decoded *after* the signature is checked, but its bytes are
    # fed to the HMAC first, so the segment itself has to be validated here. Without
    # this, a non-ASCII body segment escaped as UnicodeEncodeError from the HMAC
    # helper instead of being reported as MALFORMED.
    _require_segment(body_segment)
    _require_segment(signature_segment)

    signature = b64url_decode(signature_segment)
    expected = _mac(f"{head_segment}.{body_segment}", signing_key)
    if not hmac.compare_digest(signature, expected):
        raise TokenError(BAD_SIGNATURE, "signature does not match")

    payload = _loads_object(b64url_decode(body_segment))
    _require_claims(payload)
    return payload
