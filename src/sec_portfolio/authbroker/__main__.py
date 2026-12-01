"""CLI for the machine credential broker.

    python -m sec_portfolio.authbroker --clients clients.json --key-file key.hex \\
        --audience aud --issuer iss issue --client-id worker --scope logs:read

The signing key is read from ``--key-file`` (hex) or the ``AUTHBROKER_SIGNING_KEY``
environment variable; it is never embedded in the module or in the token.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .broker import MAX_TTL_SECONDS, Broker
from .tokens import Claims, TokenError

KEY_ENV_VAR = "AUTHBROKER_SIGNING_KEY"

EXIT_OK = 0
EXIT_TOKEN_ERROR = 1
EXIT_CONFIG_ERROR = 2


def _load_signing_key(key_file: str | None) -> bytes:
    if key_file is not None:
        raw = Path(key_file).read_text(encoding="ascii").strip()
    else:
        raw = os.environ.get(KEY_ENV_VAR, "").strip()
    if not raw:
        raise ValueError(f"no signing key: pass --key-file or set {KEY_ENV_VAR}")
    try:
        return bytes.fromhex(raw)
    except ValueError:
        raise ValueError("signing key must be hex") from None


def _load_clients(path: str) -> dict[str, set[str]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("clients file must be a JSON object")
    registry: dict[str, set[str]] = {}
    for client_id, scopes in data.items():
        if not isinstance(client_id, str) or not isinstance(scopes, list):
            raise ValueError("clients file maps client ids to scope lists")
        if any(not isinstance(scope, str) for scope in scopes):
            raise ValueError(f"client {client_id!r} has a non-string scope")
        registry[client_id] = set(scopes)
    return registry


def _load_revocations(path: str | None, *, allow_missing: bool) -> set[str]:
    """Load the shared revocation list.

    A missing file is only tolerated on the write path (`revoke`, which creates it).
    For `verify` it is a configuration error: treating an absent file as an empty set
    would silently re-enable every revoked `jti` after a typo or a deleted file.
    """
    if path is None:
        return set()
    file = Path(path)
    if not file.exists():
        if allow_missing:
            return set()
        raise ValueError(f"revocations file {path!r} does not exist")
    data = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(data, list) or any(not isinstance(item, str) for item in data):
        raise ValueError("revocations file must be a JSON list of jti strings")
    return set(data)


def _save_revocations(path: str, revoked: set[str]) -> None:
    """Replace the revocation list atomically.

    A whole-set rewrite in place truncates the live file if the process dies mid-write,
    losing every revocation; writing a sibling file and renaming it means a crash leaves
    the previous list intact.
    """
    target = Path(path)
    staging = target.with_name(f"{target.name}.tmp")
    staging.write_text(json.dumps(sorted(revoked)), encoding="utf-8")
    os.replace(staging, target)


def _claims_dict(claims: Claims) -> dict[str, Any]:
    return {
        "sub": claims.sub,
        "scope": sorted(claims.scope),
        "jti": claims.jti,
        "iat": claims.iat,
        "exp": claims.exp,
        "aud": claims.aud,
        "iss": claims.iss,
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.authbroker",
        description="Issue, verify and revoke scoped machine credentials.",
    )
    parser.add_argument("--clients", required=True, help="JSON object: client_id -> [scope]")
    parser.add_argument(
        "--key-file",
        default=None,
        help=f"file holding the hex signing key (default: ${KEY_ENV_VAR})",
    )
    parser.add_argument("--audience", required=True, help="expected audience claim")
    parser.add_argument("--issuer", required=True, help="expected issuer claim")
    parser.add_argument(
        "--revocations",
        default=None,
        help="JSON file of revoked jti values, shared between verify and revoke",
    )

    commands = parser.add_subparsers(dest="command", required=True)

    issue = commands.add_parser("issue", help="mint a token")
    issue.add_argument("--client-id", required=True)
    issue.add_argument("--scope", nargs="*", default=[])
    issue.add_argument("--ttl", type=int, default=MAX_TTL_SECONDS)

    verify = commands.add_parser("verify", help="verify a token and print its claims")
    verify.add_argument("--token", required=True)
    verify.add_argument("--required-scope", nargs="*", default=[])

    revoke = commands.add_parser("revoke", help="revoke a token id")
    revoke.add_argument("--jti", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        broker = Broker(
            clients=_load_clients(args.clients),
            signing_key=_load_signing_key(args.key_file),
            audience=args.audience,
            issuer=args.issuer,
        )
        revoked = _load_revocations(args.revocations, allow_missing=args.command != "verify")
    except (OSError, ValueError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    for jti in revoked:
        broker.revoke(jti)

    try:
        if args.command == "issue":
            print(broker.issue(args.client_id, args.scope, ttl_seconds=args.ttl))
        elif args.command == "verify":
            claims = broker.verify(args.token, args.required_scope)
            print(json.dumps(_claims_dict(claims), sort_keys=True))
        else:
            broker.revoke(args.jti)
            if args.revocations is not None:
                revoked.add(args.jti)
                _save_revocations(args.revocations, revoked)
    except TokenError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_TOKEN_ERROR
    except OSError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover - exercised via the module entry point
    raise SystemExit(main())
