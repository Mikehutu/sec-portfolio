"""Offline tests for sec_portfolio.enclave (slice s09-enclave)."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from sec_portfolio.enclave import (
    KeyUnavailable,
    MockAttestation,
    PlaintextAccessDenied,
    PlaintextGuard,
    SealedBlob,
    SealStore,
    TEEProvider,
    UnsealedHandle,
    measurement,
)
from sec_portfolio.enclave.__main__ import EXIT_ATTEST_FAIL, EXIT_OK, EXIT_USAGE, main

SAMPLE_WEIGHTS = b"SYNTHETIC-MODEL-WEIGHTS-SECRET-VECTOR-0123456789ABCDEF" * 4
SAMPLE_CONFIG = {"model": "tiny-demo", "dtype": "fp16", "layers": 2}


class InMemoryAESProvider:
    """Second independent TEEProvider implementation to prove contract decoupling."""

    def __init__(self, key: bytes | None = None, key_id: str = "mem-aes-v1") -> None:
        self._key = os.urandom(32) if key is None else key
        self.key_id = key_id

    def seal(self, weights: bytes, config: Mapping[str, Any]) -> SealedBlob:
        digest = measurement(weights, config)
        nonce = os.urandom(12)
        aad = digest.encode("ascii")
        ct_and_tag = AESGCM(self._key).encrypt(nonce, weights, aad)
        return SealedBlob(
            nonce=nonce,
            ciphertext=ct_and_tag[:-16],
            tag=ct_and_tag[-16:],
            salt=b"",
            measurement=digest,
            key_id=self.key_id,
            config=dict(config),
        )

    def unseal(self, blob: SealedBlob) -> bytes:
        try:
            return AESGCM(self._key).decrypt(
                blob.nonce, blob.ciphertext + blob.tag, blob.measurement.encode("ascii")
            )
        except InvalidTag as exc:
            raise KeyUnavailable("in-memory provider authentication failed") from exc


def test_round_trip_seal_unseal_and_stable_measurement() -> None:
    store = SealStore("runtime-passphrase-1", iterations=20_000)
    m1 = measurement(SAMPLE_WEIGHTS, SAMPLE_CONFIG)
    m2 = measurement(SAMPLE_WEIGHTS, {"layers": 2, "model": "tiny-demo", "dtype": "fp16"})
    assert m1 == m2
    assert len(m1) == 64

    blob = store.seal(SAMPLE_WEIGHTS, SAMPLE_CONFIG)
    assert blob.measurement == m1
    assert len(blob.nonce) == 12
    assert len(blob.tag) == 16
    assert store.unseal(blob) == SAMPLE_WEIGHTS

    res = MockAttestation(store).verify(blob, expected_measurement=m1)
    assert res.status == "OK"
    assert res.actual_measurement == m1


def test_tampered_measurement_fails_with_attestation_failed() -> None:
    store = SealStore("runtime-passphrase-2", iterations=20_000)
    blob = store.seal(SAMPLE_WEIGHTS, SAMPLE_CONFIG)
    expected = blob.measurement

    # Flip one hex character in the stored measurement.
    flipped_char = "0" if expected[0] != "0" else "1"
    tampered = replace(blob, measurement=flipped_char + expected[1:])

    res = MockAttestation(store).verify(tampered, expected_measurement=expected)
    assert res.status == "ATTESTATION_FAILED"

    # Also verify a mismatched expected measurement is rejected even on an untampered blob.
    res_wrong_exp = MockAttestation(store).verify(
        blob, expected_measurement=flipped_char + expected[1:]
    )
    assert res_wrong_exp.status == "ATTESTATION_FAILED"


def test_no_plaintext_bytes_in_sealed_output_directory(tmp_path: Path) -> None:
    store = SealStore("runtime-passphrase-3", iterations=20_000)
    blob = store.seal(SAMPLE_WEIGHTS, SAMPLE_CONFIG)
    out_dir = tmp_path / "sealed"
    out_dir.mkdir()
    blob_path = blob.write_to(out_dir / "model.sealed.json")

    needle = b"SYNTHETIC-MODEL-WEIGHTS-SECRET-VECTOR"
    assert needle in SAMPLE_WEIGHTS

    files = list(out_dir.rglob("*"))
    assert blob_path in files
    for path in files:
        if path.is_file():
            raw = path.read_bytes()
            assert SAMPLE_WEIGHTS not in raw
            assert needle not in raw
            assert b"runtime-passphrase-3" not in raw

    reloaded = SealedBlob.read_from(blob_path)
    assert store.unseal(reloaded) == SAMPLE_WEIGHTS


def test_wrong_key_raises_key_unavailable_without_partial_data() -> None:
    sealer = SealStore("correct-passphrase", iterations=20_000)
    wrong = SealStore("wrong-passphrase", iterations=20_000)
    blob = sealer.seal(SAMPLE_WEIGHTS, SAMPLE_CONFIG)

    with pytest.raises(KeyUnavailable):
        wrong.unseal(blob)

    res = MockAttestation(wrong).verify(blob, expected_measurement=blob.measurement)
    assert res.status == "ATTESTATION_FAILED"
    assert res.actual_measurement is None


def test_plaintext_guard_requires_authentic_unsealed_handle() -> None:
    store = SealStore("guard-pass", iterations=20_000)
    blob = store.seal(SAMPLE_WEIGHTS, SAMPLE_CONFIG)
    guard = PlaintextGuard(store)

    with pytest.raises(PlaintextAccessDenied):
        guard.weights()
    with pytest.raises(PlaintextAccessDenied):
        guard.weights(UnsealedHandle(id(guard), object(), blob.measurement))

    handle = guard.unseal(blob)
    assert guard.weights(handle) == SAMPLE_WEIGHTS

    guard.release(handle)
    with pytest.raises(PlaintextAccessDenied):
        guard.weights(handle)


def test_provider_contract_with_second_in_memory_provider() -> None:
    provider = InMemoryAESProvider()
    assert isinstance(provider, TEEProvider)

    blob = provider.seal(SAMPLE_WEIGHTS, SAMPLE_CONFIG)
    verifier = MockAttestation(provider)
    ok = verifier.verify(blob, expected_measurement=blob.measurement)
    assert ok.status == "OK"

    guard = PlaintextGuard(provider)
    handle = guard.unseal(blob)
    assert guard.weights(handle) == SAMPLE_WEIGHTS


def test_cli_seal_and_verify_round_trip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    weights_path = tmp_path / "weights.bin"
    weights_path.write_bytes(SAMPLE_WEIGHTS)
    blob_path = tmp_path / "sealed.json"

    monkeypatch.delenv("ENCLAVE_PASSPHRASE", raising=False)
    assert main(["seal", "--weights", str(weights_path), "--out", str(blob_path)]) == EXIT_USAGE

    monkeypatch.setenv("ENCLAVE_PASSPHRASE", "cli-test-pass")
    rc_seal = main(["seal", "--weights", str(weights_path), "--out", str(blob_path)])
    assert rc_seal == EXIT_OK
    seal_out = json.loads(capsys.readouterr().out)
    assert seal_out["hardware_tee"] is False

    rc_ok = main(["verify", "--blob", str(blob_path), "--expected", seal_out["measurement"]])
    assert rc_ok == EXIT_OK
    assert json.loads(capsys.readouterr().out)["status"] == "OK"

    rc_bad = main(["verify", "--blob", str(blob_path), "--expected", "0" * 64])
    assert rc_bad == EXIT_ATTEST_FAIL


def test_tampered_non_ascii_key_id_bad_b64_and_tampered_config_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SealStore("strict-pass", iterations=20_000)
    blob = store.seal(SAMPLE_WEIGHTS, SAMPLE_CONFIG)

    non_ascii_blob = replace(blob, key_id="bad-\u00e9")
    with pytest.raises(KeyUnavailable):
        store.unseal(non_ascii_blob)
    assert MockAttestation(store).verify(non_ascii_blob, blob.measurement).status == (
        "ATTESTATION_FAILED"
    )

    tampered_cfg = replace(blob, config={**blob.config, "model": "tampered"})
    with pytest.raises(KeyUnavailable):
        store.unseal(tampered_cfg)

    bad_b64 = json.loads(blob.to_json())
    bad_b64["salt"] = "!!!not-base64!!!" + bad_b64["salt"]
    with pytest.raises(ValueError):
        SealedBlob.from_json(json.dumps(bad_b64))

    monkeypatch.setenv("ENCLAVE_PASSPHRASE", "strict-pass")
    arr_json = tmp_path / "arr.json"
    arr_json.write_text("[]", encoding="utf-8")
    assert main(["verify", "--blob", str(arr_json), "--expected", "0" * 64]) == EXIT_USAGE
    assert MockAttestation(store).verify(blob, "\u00e9").status == "ATTESTATION_FAILED"
    weights_file = tmp_path / "w.bin"
    weights_file.write_bytes(SAMPLE_WEIGHTS)
    assert (
        main(
            [
                "seal",
                "--weights",
                str(weights_file),
                "--out",
                str(tmp_path / "missing_dir" / "sealed.json"),
            ]
        )
        == EXIT_USAGE
    )
