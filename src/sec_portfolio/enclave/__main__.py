"""``python -m sec_portfolio.enclave``: seal, attest, and verify synthetic weights."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from .attest import MockAttestation
from .seal import KeyUnavailable, SealedBlob, SealStore, measurement

EXIT_OK, EXIT_ATTEST_FAIL, EXIT_USAGE = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.enclave",
        description=(
            "Reference software TEE sealing and mock attestation demo "
            "(no SGX/TEE hardware isolation on this host)."
        ),
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_seal = sub.add_parser("seal", help="seal weight bytes to a JSON blob")
    p_seal.add_argument("--weights", required=True, help="input weight bytes path")
    p_seal.add_argument("--out", required=True, help="output sealed blob JSON path")
    p_seal.add_argument("--model-name", default="demo-model", help="model name stored in config")
    p_seal.add_argument("--passphrase-env", default="ENCLAVE_PASSPHRASE")

    p_verify = sub.add_parser("verify", help="unseal and verify measurement against expected")
    p_verify.add_argument("--blob", required=True, help="sealed blob JSON path")
    p_verify.add_argument("--expected", required=True, help="expected SHA-256 measurement")
    p_verify.add_argument("--passphrase-env", default="ENCLAVE_PASSPHRASE")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    passphrase = os.environ.get(args.passphrase_env, "")
    if not passphrase:
        print(
            f"enclave: passphrase environment variable {args.passphrase_env!r} is unset",
            file=sys.stderr,
        )
        return EXIT_USAGE

    store = SealStore(passphrase)
    if args.cmd == "seal":
        try:
            weights = Path(args.weights).read_bytes()
        except OSError as exc:
            print(f"enclave: cannot read weights: {exc}", file=sys.stderr)
            return EXIT_USAGE
        config = {"model": args.model_name, "version": 1}
        blob = store.seal(weights, config)
        try:
            blob.write_to(Path(args.out))
        except OSError as exc:
            print(f"enclave: cannot write sealed blob: {exc}", file=sys.stderr)
            return EXIT_USAGE
        out = {
            "hardware_tee": False,
            "key_id": blob.key_id,
            "measurement": blob.measurement,
            "expected_check": measurement(weights, config),
            "out": str(args.out),
        }
        print(json.dumps(out, indent=2, sort_keys=True))
        return EXIT_OK

    try:
        blob = SealedBlob.read_from(Path(args.blob))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"enclave: cannot load blob: {exc}", file=sys.stderr)
        return EXIT_USAGE

    try:
        res = MockAttestation(store).verify(blob, args.expected)
    except KeyUnavailable as exc:
        print(f"enclave: {exc}", file=sys.stderr)
        return EXIT_ATTEST_FAIL

    print(
        json.dumps(
            {
                "hardware_tee": False,
                "status": res.status,
                "expected_measurement": res.expected_measurement,
                "actual_measurement": res.actual_measurement,
                "detail": res.detail,
            },
            indent=2,
            sort_keys=True,
        )
    )
    return EXIT_OK if res.status == "OK" else EXIT_ATTEST_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
