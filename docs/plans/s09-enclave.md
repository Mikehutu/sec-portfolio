# Slice Plan: s09-enclave

## Goal

Ship the `enclave` package: a hardware-agnostic TEE provider contract with AES-GCM sealed
weights, SHA-256 measurement binding, a mock attestation verifier, and a plaintext-access guard.
The README states in the first paragraph that this host has no TEE and makes no SGX claim.

## Target files

- src/sec_portfolio/enclave/__init__.py
- src/sec_portfolio/enclave/README.md
- src/sec_portfolio/enclave/__main__.py
- src/sec_portfolio/enclave/seal.py
- src/sec_portfolio/enclave/attest.py
- tests/test_enclave.py

## Research basis

See docs/research/s09-enclave.md. The sealed-storage and measurement concepts come from SGX,
SEV-SNP and Arm CCA; the software contract exists because SGX was removed from consumer parts
and this host exposes no confidential-computing hardware.

## Contract

- `measurement(weights: bytes, config: Mapping[str, Any]) -> str` returns a SHA-256 hex digest
  over the weights and a canonical JSON encoding of the config.
- `SealStore(passphrase: str)` with `seal(weights, config) -> SealedBlob` and
  `unseal(blob) -> bytes`. `SealedBlob` carries `nonce` (12 bytes), `ciphertext`, `tag`,
  `salt`, `measurement`, `key_id`.
- AES-GCM with a PBKDF2-HMAC-SHA256 derived key (salt per blob); a wrong passphrase raises
  `KeyUnavailable`.
- `MockAttestation.verify(blob, expected_measurement) -> AttestationResult` returns
  `ATTESTATION_FAILED` on mismatch and `OK` on match; it recomputes the measurement, it does not
  trust the stored field.
- `PlaintextGuard` refuses `weights()` unless the caller holds a handle returned by
  `unseal`; the sealed output directory must contain zero plaintext weight bytes.

## Success Criteria

- AC1: seal then unseal returns the original bytes, and the measurement is stable across runs.
  Check: `pytest -q tests/test_enclave.py -k round_trip`
- AC2: flipping one byte of the stored measurement makes verification fail with
  `ATTESTATION_FAILED`.
  Check: `pytest -q tests/test_enclave.py -k tampered`
- AC3: scanning every file in the sealed output directory finds zero occurrences of the
  plaintext weight bytes.
  Check: `pytest -q tests/test_enclave.py -k no_plaintext`
- AC4: a wrong passphrase raises `KeyUnavailable` and does not return partial data.
  Check: `pytest -q tests/test_enclave.py -k wrong_key`
- AC5: the provider interface is exercised through a second in-memory provider implementation,
  proving the contract is not tied to one class.
  Check: `pytest -q tests/test_enclave.py -k provider_contract`
- AC6: the full module suite passes.
  Check: `pytest -q tests/test_enclave.py`

## Constraints

- `cryptography` for AES-GCM; no hardware calls, no network.
- No SGX or TEE claim anywhere in code or docs; the limitation is stated up front.
- The passphrase is supplied at runtime and never written to disk.

## Out of scope

- Hardware attestation, SEV-SNP/CCA integration, secure multi-party computation, remote
  attestation services.
