"""Tests for the s07 machine credential broker (offline, fixed clock, fixed key)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from sec_portfolio.authbroker import CODES, Broker, Claims, TokenError
from sec_portfolio.authbroker.__main__ import _revoke_in_file
from sec_portfolio.authbroker.__main__ import main as cli_main

KEY = b"s07-test-signing-key-abcdefghijklmnop"[:32]
CLIENTS = {"worker": {"logs:read", "metrics:write"}, "reader": {"logs:read"}}


class Clock:
    """Deterministic, injectable clock: Broker only needs a ``now`` callable."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def make_broker(clock: Clock | None = None) -> Broker:
    return Broker(
        clients={k: set(v) for k, v in CLIENTS.items()},
        signing_key=KEY,
        audience="aud-sec-portfolio",
        issuer="iss-sec-portfolio",
        now=clock if clock is not None else Clock(),
    )


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def forge(header: dict[str, Any], payload: dict[str, Any], key: bytes = KEY) -> str:
    """Build a compact JWS by hand so tests can forge invalid tokens."""
    head = b64(json.dumps(header, separators=(",", ":")).encode())
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{head}.{body}".encode("ascii")
    sig = hmac.new(key, signing_input, hashlib.sha256).digest()
    return f"{head}.{body}.{b64(sig)}"


def payload_of(token: str) -> dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))


# ---------------------------------------------------------------- AC1: valid


def test_valid_token_verifies_with_expected_claims() -> None:
    clock = Clock()
    broker = make_broker(clock)
    token = broker.issue("worker", ["logs:read"])

    claims = broker.verify(token, ["logs:read"])

    assert isinstance(claims, Claims)
    assert claims.sub == "worker"
    assert claims.scope == frozenset({"logs:read"})
    assert claims.aud == "aud-sec-portfolio"
    assert claims.iss == "iss-sec-portfolio"
    assert isinstance(claims.jti, str) and claims.jti
    assert claims.exp - claims.iat == 300  # default hard cap
    assert claims.iat == int(clock())


def test_valid_token_verifies_for_subset_of_required_scope() -> None:
    broker = make_broker()
    token = broker.issue("worker", ["logs:read", "metrics:write"])

    claims = broker.verify(token, ["logs:read"])

    assert claims.scope == frozenset({"logs:read", "metrics:write"})


def test_valid_token_with_no_required_scope_verifies() -> None:
    broker = make_broker()
    assert broker.verify(broker.issue("reader", ["logs:read"]), []).sub == "reader"


def test_issued_token_is_compact_jws_with_pinned_header() -> None:
    token = make_broker().issue("reader", ["logs:read"])
    parts = token.split(".")
    assert len(parts) == 3 and all(parts)
    header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
    assert header == {"alg": "HS256", "typ": "JWT"}


# -------------------------------------------------------------- AC2: expired


def test_expired_token_rejected() -> None:
    clock = Clock()
    broker = make_broker(clock)
    token = broker.issue("reader", ["logs:read"])

    clock.advance(301)

    with pytest.raises(TokenError) as exc:
        broker.verify(token, ["logs:read"])
    assert exc.value.code == "EXPIRED"


def test_token_at_exact_expiry_is_expired() -> None:
    clock = Clock()
    broker = make_broker(clock)
    token = broker.issue("reader", ["logs:read"])

    clock.advance(300)  # exp <= now, RFC 7519 semantics

    with pytest.raises(TokenError) as exc:
        broker.verify(token, ["logs:read"])
    assert exc.value.code == "EXPIRED"


def test_short_lived_token_still_valid_before_expiry() -> None:
    clock = Clock()
    broker = make_broker(clock)
    token = broker.issue("reader", ["logs:read"], ttl_seconds=10)

    clock.advance(9)

    claims = broker.verify(token, ["logs:read"])
    assert claims.exp - claims.iat == 10


# -------------------------------------------------------------- AC3: revoked


def test_revoked_token_rejected() -> None:
    broker = make_broker()
    token = broker.issue("worker", ["logs:read"])
    claims = broker.verify(token, ["logs:read"])

    broker.revoke(claims.jti)

    with pytest.raises(TokenError) as exc:
        broker.verify(token, ["logs:read"])
    assert exc.value.code == "REVOKED"


def test_revoke_is_idempotent() -> None:
    broker = make_broker()
    jti = broker.verify(broker.issue("reader", ["logs:read"]), []).jti

    broker.revoke(jti)
    broker.revoke(jti)  # second revoke is not an error


def test_revoking_unknown_jti_is_not_an_error() -> None:
    broker = make_broker()
    broker.revoke("no-such-jti")


def test_revoke_requires_a_string_jti() -> None:
    broker = make_broker()

    # Unknown ids are accepted, but a non-string is a caller bug: silently adding
    # None to the revocation set would make the set untyped and unreviewable.
    with pytest.raises(ValueError):
        broker.revoke(None)  # type: ignore[arg-type]


def test_revocation_only_affects_the_revoked_token() -> None:
    broker = make_broker()
    first = broker.issue("reader", ["logs:read"])
    second = broker.issue("reader", ["logs:read"])

    broker.revoke(broker.verify(first, []).jti)

    assert broker.verify(second, ["logs:read"]).sub == "reader"


# ---------------------------------------------------------------- AC4: scope


def test_scope_denied_at_issuance() -> None:
    broker = make_broker()

    with pytest.raises(TokenError) as exc:
        broker.issue("reader", ["metrics:write"])
    assert exc.value.code == "SCOPE_DENIED"


def test_unknown_client_denied_at_issuance() -> None:
    broker = make_broker()

    with pytest.raises(TokenError) as exc:
        broker.issue("ghost", ["logs:read"])
    assert exc.value.code == "SCOPE_DENIED"


def test_scope_denied_at_verification() -> None:
    broker = make_broker()
    token = broker.issue("reader", ["logs:read"])

    with pytest.raises(TokenError) as exc:
        broker.verify(token, ["metrics:write"])
    assert exc.value.code == "SCOPE_DENIED"


def test_least_privilege_is_not_widened_by_verification() -> None:
    broker = make_broker()
    token = broker.issue("reader", ["logs:read"])

    with pytest.raises(TokenError) as exc:
        broker.verify(token, ["logs:read", "metrics:write"])
    assert exc.value.code == "SCOPE_DENIED"


def test_non_string_scope_at_issuance_denied() -> None:
    broker = make_broker()

    with pytest.raises(TokenError) as exc:
        broker.issue("reader", [123])  # type: ignore[list-item]
    assert exc.value.code == "SCOPE_DENIED"


def test_unhashable_scope_at_issuance_denied() -> None:
    broker = make_broker()

    # An unhashable scope would raise TypeError while building the request set;
    # untrusted input must surface as a TokenError with a closed code, not a crash.
    with pytest.raises(TokenError) as exc:
        broker.issue("reader", [["logs:read"]])  # type: ignore[list-item]
    assert exc.value.code == "SCOPE_DENIED"


def test_unhashable_client_id_denied() -> None:
    broker = make_broker()

    with pytest.raises(TokenError) as exc:
        broker.issue(["reader"], ["logs:read"])  # type: ignore[arg-type]
    assert exc.value.code == "SCOPE_DENIED"


def test_non_iterable_scope_at_issuance_denied() -> None:
    broker = make_broker()

    # requested_scope is untrusted client input. A non-iterable must surface as a
    # TokenError with a closed code, not as a TypeError from list().
    for bad in (5, None, object()):
        with pytest.raises(TokenError) as exc:
            broker.issue("reader", bad)  # type: ignore[arg-type]
        assert exc.value.code == "SCOPE_DENIED"


def test_non_string_required_scope_is_a_programming_error() -> None:
    broker = make_broker()
    token = broker.issue("reader", ["logs:read"])

    # required_scope comes from route configuration, not from the client; a bad
    # value is a caller bug and must fail loudly rather than be reported as a
    # token rejection.
    with pytest.raises(ValueError):
        broker.verify(token, [123])  # type: ignore[list-item]


def test_non_iterable_required_scope_is_a_programming_error() -> None:
    broker = make_broker()
    token = broker.issue("reader", ["logs:read"])

    for bad in (None, 5):
        with pytest.raises(ValueError):
            broker.verify(token, bad)  # type: ignore[arg-type]


# ---------------------------------------------------------- AC5: ttl / alg


def test_ttl_or_alg_ttl_above_cap_rejected() -> None:
    broker = make_broker()

    with pytest.raises(TokenError) as exc:
        broker.issue("reader", ["logs:read"], ttl_seconds=301)
    assert exc.value.code == "TTL_EXCEEDED"


def test_ttl_at_cap_accepted() -> None:
    broker = make_broker()
    claims = broker.verify(broker.issue("reader", ["logs:read"], ttl_seconds=300), [])
    assert claims.exp - claims.iat == 300


def test_non_positive_ttl_rejected() -> None:
    broker = make_broker()

    with pytest.raises(TokenError) as exc:
        broker.issue("reader", ["logs:read"], ttl_seconds=0)
    assert exc.value.code == "TTL_EXCEEDED"


def test_ttl_or_alg_alg_none_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    unsigned = forge({"alg": "none", "typ": "JWT"}, payload)
    unsigned = unsigned.rsplit(".", 1)[0] + "."  # alg none carries an empty signature

    with pytest.raises(TokenError) as exc:
        broker.verify(unsigned, ["logs:read"])
    assert exc.value.code == "ALG_NOT_ALLOWED"


def test_alg_hs512_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    confused = forge({"alg": "HS512", "typ": "JWT"}, payload)

    with pytest.raises(TokenError) as exc:
        broker.verify(confused, ["logs:read"])
    assert exc.value.code == "ALG_NOT_ALLOWED"


# ------------------------------------------------- signature / claim checks


def test_bad_signature_rejected() -> None:
    broker = make_broker()
    token = broker.issue("reader", ["logs:read"])
    head, body, sig = token.split(".")
    tampered = f"{head}.{body}.{b64(b'not-the-signature')}"

    with pytest.raises(TokenError) as exc:
        broker.verify(tampered, ["logs:read"])
    assert exc.value.code == "BAD_SIGNATURE"


def test_token_signed_with_another_key_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    foreign = forge({"alg": "HS256", "typ": "JWT"}, payload, key=b"x" * 32)

    with pytest.raises(TokenError) as exc:
        broker.verify(foreign, ["logs:read"])
    assert exc.value.code == "BAD_SIGNATURE"


def test_tampered_payload_rejected() -> None:
    broker = make_broker()
    head, body, sig = broker.issue("reader", ["logs:read"]).split(".")
    payload = json.loads(base64.urlsafe_b64decode(body + "=="))
    payload["scope"] = ["metrics:write"]
    tampered_body = b64(json.dumps(payload).encode())

    with pytest.raises(TokenError) as exc:
        broker.verify(f"{head}.{tampered_body}.{sig}", ["logs:read"])
    assert exc.value.code == "BAD_SIGNATURE"


def test_wrong_audience_rejected() -> None:
    other = Broker(
        clients={"reader": {"logs:read"}},
        signing_key=KEY,
        audience="aud-other",
        issuer="iss-sec-portfolio",
        now=Clock(),
    )
    token = other.issue("reader", ["logs:read"])

    with pytest.raises(TokenError) as exc:
        make_broker().verify(token, ["logs:read"])
    assert exc.value.code == "AUD_MISMATCH"


def test_wrong_issuer_rejected() -> None:
    other = Broker(
        clients={"reader": {"logs:read"}},
        signing_key=KEY,
        audience="aud-sec-portfolio",
        issuer="iss-other",
        now=Clock(),
    )
    token = other.issue("reader", ["logs:read"])

    with pytest.raises(TokenError) as exc:
        make_broker().verify(token, ["logs:read"])
    assert exc.value.code == "MALFORMED"


def test_missing_exp_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    del payload["exp"]
    token = forge({"alg": "HS256", "typ": "JWT"}, payload)

    with pytest.raises(TokenError) as exc:
        broker.verify(token, ["logs:read"])
    assert exc.value.code == "MALFORMED"


@pytest.mark.parametrize(
    "token",
    [
        "",
        "not-a-token",
        "a.b",
        "a.b.c.d",
        "!!.!!.!!",
        "eyJhbGciOiJIUzI1NiJ9.bm90LWpzb24",
    ],
)
def test_malformed_tokens_rejected(token: str) -> None:
    with pytest.raises(TokenError) as exc:
        make_broker().verify(token, ["logs:read"])
    assert exc.value.code == "MALFORMED"


def test_duplicate_claim_members_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    body_json = json.dumps(payload, separators=(",", ":"))[:-1] + ',"exp":0}'
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(body_json.encode())
    sig = b64(hmac.new(KEY, f"{head}.{body}".encode("ascii"), hashlib.sha256).digest())

    with pytest.raises(TokenError) as exc:
        broker.verify(f"{head}.{body}.{sig}", ["logs:read"])
    assert exc.value.code == "MALFORMED"


def test_token_with_overlong_lifetime_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    payload["exp"] = payload["iat"] + 301

    with pytest.raises(TokenError) as exc:
        broker.verify(forge({"alg": "HS256", "typ": "JWT"}, payload), ["logs:read"])
    assert exc.value.code == "TTL_EXCEEDED"


def test_future_dated_iat_cannot_extend_effective_lifetime() -> None:
    clock = Clock()
    broker = make_broker(clock)
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    # The declared window is still 300 s, but iat sits 10 000 s in the future, so
    # the token would stay valid for 10 300 s of wall-clock time. The cap is on
    # effective validity, not only on the declared window.
    payload["iat"] = int(clock()) + 10_000
    payload["exp"] = payload["iat"] + 300

    with pytest.raises(TokenError) as exc:
        broker.verify(forge({"alg": "HS256", "typ": "JWT"}, payload), ["logs:read"])
    assert exc.value.code == "TTL_EXCEEDED"


def test_exp_before_iat_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    payload["exp"] = payload["iat"] - 1

    with pytest.raises(TokenError) as exc:
        broker.verify(forge({"alg": "HS256", "typ": "JWT"}, payload), ["logs:read"])
    assert exc.value.code == "MALFORMED"


def test_padded_base64_segment_rejected() -> None:
    broker = make_broker()
    token = broker.issue("reader", ["logs:read"])
    head, body, sig = token.split(".")
    # A JWS compact segment is unpadded. Padding the signature decodes to the same
    # bytes, so accepting it would give two strings for one credential — a
    # canonicalisation hazard, not just a parse failure.
    with pytest.raises(TokenError) as exc:
        broker.verify(f"{head}.{body}.{sig}=", ["logs:read"])
    assert exc.value.code == "MALFORMED"


B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def standard_b64(raw: bytes) -> str:
    """Encode with the *standard* base64 alphabet, which uses ``+`` and ``/``."""
    return base64.b64encode(raw).rstrip(b"=").decode("ascii")


@pytest.mark.parametrize("position", [0, 1, 2])
def test_non_ascii_segment_is_malformed(position: int) -> None:
    broker = make_broker()
    parts = broker.issue("reader", ["logs:read"]).split(".")
    parts[position] = parts[position] + "\u00e9"

    # Untrusted input must surface as a TokenError with a closed code. Before the
    # fix, a non-ASCII body segment reached the HMAC helper's ascii encoding and
    # escaped as UnicodeEncodeError, because the body is only decoded after the
    # signature is checked.
    with pytest.raises(TokenError) as exc:
        broker.verify(".".join(parts), ["logs:read"])
    assert exc.value.code == "MALFORMED"


def test_standard_base64_alphabet_body_segment_rejected() -> None:
    # ``+``/``/`` are the standard base64 spelling of the same bytes as ``-``/``_``.
    # ``base64.b64decode(altchars=b"-_")`` accepts both, so a token whose body was
    # respelled with the standard alphabet decoded to identical bytes and verified,
    # giving two strings for one credential. The README promises MALFORMED for a
    # segment that is not base64url.
    payload = {
        "aud": "aud-sec-portfolio",
        "exp": 1_700_000_300,
        "iat": 1_700_000_000,
        "iss": "iss-sec-portfolio",
        "jti": "a>",  # chosen so the standard spelling contains '+'
        "scope": ["logs:read"],
        "sub": "reader",
    }
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = standard_b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    assert "+" in body or "/" in body, "fixture must actually differ from base64url"
    sig = b64(hmac.new(KEY, f"{head}.{body}".encode("ascii"), hashlib.sha256).digest())

    with pytest.raises(TokenError) as exc:
        make_broker().verify(f"{head}.{body}.{sig}", ["logs:read"])
    assert exc.value.code == "MALFORMED"


def test_non_canonical_signature_segment_rejected() -> None:
    broker = make_broker()
    head, body, sig = broker.issue("reader", ["logs:read"]).split(".")
    # The last character of a 43-character signature segment carries padding bits
    # that base64 ignores: flipping the lowest bit decodes to the same 32 bytes, so
    # the signature still matched while the token string differed. Same hazard as
    # padding, so the segment is MALFORMED.
    respelled = sig[:-1] + B64URL_ALPHABET[B64URL_ALPHABET.index(sig[-1]) ^ 1]
    assert respelled != sig

    with pytest.raises(TokenError) as exc:
        broker.verify(f"{head}.{body}.{respelled}", ["logs:read"])
    assert exc.value.code == "MALFORMED"


def test_unsupported_critical_header_rejected() -> None:
    broker = make_broker()
    payload = payload_of(broker.issue("reader", ["logs:read"]))
    # RFC 8725 §3.1: a recipient must reject a token naming a critical extension it
    # does not understand. This package understands none, so any `crit` fails closed
    # instead of being silently ignored.
    critical = forge({"alg": "HS256", "typ": "JWT", "crit": ["b64"]}, payload)

    with pytest.raises(TokenError) as exc:
        broker.verify(critical, ["logs:read"])
    assert exc.value.code == "MALFORMED"


# ------------------------------------------------------------- error codes


def test_error_codes_are_closed() -> None:
    assert CODES == {
        "EXPIRED",
        "REVOKED",
        "BAD_SIGNATURE",
        "ALG_NOT_ALLOWED",
        "AUD_MISMATCH",
        "SCOPE_DENIED",
        "TTL_EXCEEDED",
        "MALFORMED",
    }
    for code in CODES:
        assert TokenError(code).code == code


def test_unknown_error_code_rejected() -> None:
    with pytest.raises(ValueError):
        TokenError("NOT_A_CODE")


def test_broker_rejects_empty_signing_key() -> None:
    with pytest.raises(ValueError):
        Broker(clients={"reader": {"logs:read"}}, signing_key=bytes(0), audience="a", issuer="i")


def test_issuance_does_not_mutate_client_registry() -> None:
    registry = {"reader": {"logs:read"}}
    broker = Broker(clients=registry, signing_key=KEY, audience="a", issuer="i", now=Clock())
    broker.issue("reader", ["logs:read"])
    assert registry == {"reader": {"logs:read"}}


# ------------------------------------------------------------------- CLI


def test_cli_issue_verify_revoke_round_trip(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")
    revocations = tmp_path / "revoked.json"
    revocations.write_text("[]", encoding="utf-8")

    base = [
        "--clients",
        str(clients),
        "--key-file",
        str(key),
        "--audience",
        "aud-sec-portfolio",
        "--issuer",
        "iss-sec-portfolio",
        "--revocations",
        str(revocations),
    ]

    assert cli_main([*base, "issue", "--client-id", "reader", "--scope", "logs:read"]) == 0
    token = capsys.readouterr().out.strip()

    assert cli_main([*base, "verify", "--token", token, "--required-scope", "logs:read"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["sub"] == "reader"
    assert printed["scope"] == ["logs:read"]

    assert cli_main([*base, "revoke", "--jti", printed["jti"]]) == 0
    assert cli_main([*base, "verify", "--token", token, "--required-scope", "logs:read"]) == 1
    err = capsys.readouterr().err
    assert "REVOKED" in err


def test_cli_verify_reports_scope_denied(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")
    revocations = tmp_path / "revoked.json"
    revocations.write_text("[]", encoding="utf-8")

    base = [
        "--clients",
        str(clients),
        "--key-file",
        str(key),
        "--audience",
        "aud-sec-portfolio",
        "--issuer",
        "iss-sec-portfolio",
        "--revocations",
        str(revocations),
    ]
    assert cli_main([*base, "issue", "--client-id", "reader", "--scope", "logs:read"]) == 0
    token = capsys.readouterr().out.strip()

    assert cli_main([*base, "verify", "--token", token, "--required-scope", "metrics:write"]) == 1
    assert "SCOPE_DENIED" in capsys.readouterr().err


def test_cli_ttl_above_cap_exits_nonzero(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")

    rc = cli_main(
        [
            "--clients",
            str(clients),
            "--key-file",
            str(key),
            "--audience",
            "a",
            "--issuer",
            "i",
            "issue",
            "--client-id",
            "reader",
            "--scope",
            "logs:read",
            "--ttl",
            "301",
        ]
    )
    assert rc == 1
    assert "TTL_EXCEEDED" in capsys.readouterr().err


def test_cli_verify_missing_revocations_file_is_a_config_error(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")

    base = [
        "--clients",
        str(clients),
        "--key-file",
        str(key),
        "--audience",
        "aud-sec-portfolio",
        "--issuer",
        "iss-sec-portfolio",
        "--revocations",
        str(tmp_path / "missing.json"),
    ]
    assert cli_main([*base, "issue", "--client-id", "reader", "--scope", "logs:read"]) == 0
    token = capsys.readouterr().out.strip()

    # A missing revocation file used to yield an empty set, so every previously
    # revoked jti verified again with exit code 0 — a fail-open on a security
    # control after a typo or a deleted file. Verification now refuses to run.
    assert cli_main([*base, "verify", "--token", token]) == 2
    assert "config error" in capsys.readouterr().err


def test_cli_verify_without_revocations_flag_is_a_config_error(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")

    base = [
        "--clients",
        str(clients),
        "--key-file",
        str(key),
        "--audience",
        "aud-sec-portfolio",
        "--issuer",
        "iss-sec-portfolio",
    ]
    assert cli_main([*base, "issue", "--client-id", "reader", "--scope", "logs:read"]) == 0
    token = capsys.readouterr().out.strip()

    # Omitting the flag used to mean "empty revocation set", silently re-enabling
    # every revoked jti. verify now refuses to run without the shared file.
    assert cli_main([*base, "verify", "--token", token]) == 2
    assert "config error" in capsys.readouterr().err


def test_cli_revoke_without_revocations_flag_is_a_config_error(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")

    base = [
        "--clients",
        str(clients),
        "--key-file",
        str(key),
        "--audience",
        "aud-sec-portfolio",
        "--issuer",
        "iss-sec-portfolio",
    ]

    # A revocation that is not persisted must not report success: the process
    # would exit 0 and the next verify would accept the token.
    assert cli_main([*base, "revoke", "--jti", "jti-does-not-matter"]) == 2
    assert "config error" in capsys.readouterr().err


def test_cli_revoke_leaves_no_partial_file(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")
    revocations = tmp_path / "revoked.json"
    revocations.write_text("[]", encoding="utf-8")

    base = [
        "--clients",
        str(clients),
        "--key-file",
        str(key),
        "--audience",
        "aud-sec-portfolio",
        "--issuer",
        "iss-sec-portfolio",
        "--revocations",
        str(revocations),
    ]
    assert cli_main([*base, "revoke", "--jti", "abc"]) == 0

    assert json.loads(revocations.read_text(encoding="utf-8")) == ["abc"]
    # The set is rewritten through a sibling temp file and os.replace, so a crash
    # mid-write cannot truncate the live revocation list.
    assert [p.name for p in tmp_path.iterdir() if p.suffix == ".tmp"] == []


def test_concurrent_revokes_do_not_lose_an_update(tmp_path) -> None:
    path = tmp_path / "revoked.json"
    path.write_text("[]", encoding="utf-8")
    jtis = [f"jti-{index:02d}" for index in range(20)]

    # Two writers, each revoking its own batch. A read-modify-write without a lock
    # lets both read the same list and the last writer install its snapshot, so a
    # revocation is silently dropped and that credential verifies again. The lock
    # serialises the pair, so every jti must survive.
    barrier = threading.Barrier(2)
    errors: list[Exception] = []

    def worker(batch: list[str]) -> None:
        barrier.wait(timeout=5)
        try:
            for jti in batch:
                _revoke_in_file(str(path), jti)
        except Exception as exc:  # surfaced below; never swallowed
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(jtis[:10],)),
        threading.Thread(target=worker, args=(jtis[10:],)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert not any(thread.is_alive() for thread in threads), "revoke writer deadlocked"
    assert errors == []
    assert sorted(json.loads(path.read_text(encoding="utf-8"))) == sorted(jtis)


def test_cli_warns_when_key_file_is_group_or_world_readable(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")
    key.chmod(0o644)  # group/other readable: the signing key is the trust anchor

    rc = cli_main(
        [
            "--clients",
            str(clients),
            "--key-file",
            str(key),
            "--audience",
            "a",
            "--issuer",
            "i",
            "issue",
            "--client-id",
            "reader",
            "--scope",
            "logs:read",
        ]
    )

    assert rc == 0
    err = capsys.readouterr().err
    assert "warning" in err.lower()
    assert "chmod 600" in err


def test_cli_does_not_warn_when_key_file_is_owner_only(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")
    key.chmod(0o600)

    rc = cli_main(
        [
            "--clients",
            str(clients),
            "--key-file",
            str(key),
            "--audience",
            "a",
            "--issuer",
            "i",
            "issue",
            "--client-id",
            "reader",
            "--scope",
            "logs:read",
        ]
    )

    assert rc == 0
    assert "warning" not in capsys.readouterr().err.lower()


def test_revoke_lock_identity_is_spelling_independent(tmp_path) -> None:
    from sec_portfolio.authbroker.__main__ import _lock_path

    real = tmp_path / "revoked.json"
    real.write_text("[]", encoding="utf-8")
    (tmp_path / "sub").mkdir()

    # Two spellings of one revocation file. Keying the mutex on the literal
    # string gave each spelling its own lock file, so two `revoke` writers that
    # reached the same file through different names could still lose an update.
    # The lock must be derived from the resolved path instead.
    spelled = str(tmp_path / "sub" / ".." / "revoked.json")
    assert spelled != str(real)

    assert _lock_path(spelled) == _lock_path(str(real))
    assert _lock_path(spelled) == str(tmp_path / "revoked.json.lock")
    assert Path(_lock_path(spelled)).is_absolute()


def test_revoke_through_symlink_alias_updates_the_real_file(tmp_path) -> None:
    real = tmp_path / "revoked.json"
    real.write_text("[]", encoding="utf-8")
    alias = tmp_path / "alias.json"
    alias.symlink_to(real)

    # Resolving only the lock path is not enough: the read-modify-write wrote to
    # the literal path, so os.replace turned the symlink alias into a regular
    # file and the real revocation list stayed empty. The verifier reads the real
    # file, so the revocation was recorded nowhere.
    _revoke_in_file(str(alias), "jti-via-alias")

    assert json.loads(real.read_text(encoding="utf-8")) == ["jti-via-alias"]
    assert alias.is_symlink()


def test_cli_revoke_on_malformed_revocations_file_is_a_config_error(tmp_path, capsys) -> None:
    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")
    revocations = tmp_path / "revoked.json"
    revocations.write_text("{not a json list", encoding="utf-8")

    base = [
        "--clients",
        str(clients),
        "--key-file",
        str(key),
        "--audience",
        "aud-sec-portfolio",
        "--issuer",
        "iss-sec-portfolio",
        "--revocations",
        str(revocations),
    ]

    # The read-modify-write parses the shared list, and a malformed file raises
    # ValueError from inside the dispatch block. Only TokenError and OSError were
    # caught there, so the ValueError escaped as a traceback and `revoke` exited
    # 1 ("rejected token") instead of 2 ("config error"). Fails closed, but it
    # breaks the documented exit-code contract.
    assert cli_main([*base, "revoke", "--jti", "abc"]) == 2
    assert "config error" in capsys.readouterr().err


def test_huge_integer_in_header_is_malformed_not_value_error(tmp_path) -> None:
    from sec_portfolio.authbroker.tokens import MALFORMED, b64url_encode

    broker = make_broker()
    huge_header = b64url_encode(b'{"alg":"HS256","x":' + b"9" * 5000 + b"}")
    token = f"{huge_header}.e30.AAAA"
    with pytest.raises(TokenError) as exc_info:
        broker.verify(token, [])
    assert exc_info.value.code == MALFORMED

    clients = tmp_path / "clients.json"
    clients.write_text(json.dumps({"reader": ["logs:read"]}), encoding="utf-8")
    key = tmp_path / "key.hex"
    key.write_text(KEY.hex(), encoding="utf-8")
    revocations = tmp_path / "revoked.json"
    revocations.write_text("[]", encoding="utf-8")
    code = cli_main(
        [
            "--clients",
            str(clients),
            "--key-file",
            str(key),
            "--audience",
            "aud-sec-portfolio",
            "--issuer",
            "iss-sec-portfolio",
            "--revocations",
            str(revocations),
            "verify",
            "--token",
            token,
        ]
    )
    assert code == 1
