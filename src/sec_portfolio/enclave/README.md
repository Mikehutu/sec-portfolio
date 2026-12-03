# enclave — software TEE sealing & mock attestation contract

> **In Plain English (ELI5):** Confidential computing locks sensitive AI model weights inside an encrypted box and only unlocks them if the box's fingerprint (measurement) hasn't been tampered with. Since regular laptops lack special SGX/TEE chips, `enclave` implements the exact software contract (AES-GCM encryption, SHA-256 measurement binding, and mock attestation) honestly without pretending to be hardware.

**Honest hardware disclosure:** This host has **no** Trusted Execution Environment (no Intel
SGX, no AMD SEV-SNP, and no Arm CCA realms), and this package makes **no SGX or hardware
enclave claim**. It is a pure-software reference implementation of the sealing, measurement,
and attestation contract behind a hardware-agnostic `TEEProvider` protocol so a real hardware
provider can be swapped in without rewriting callers.

## Run

```bash
ENCLAVE_PASSPHRASE=demo-pass PYTHONPATH=src .venv/bin/python -m sec_portfolio.enclave \
    seal --weights weights.bin --out sealed.json
ENCLAVE_PASSPHRASE=demo-pass PYTHONPATH=src .venv/bin/python -m sec_portfolio.enclave \
    verify --blob sealed.json --expected <measurement>
```

Passphrases are read from an environment variable at runtime and never written to disk.

## Contract

- `measurement(weights: bytes, config: Mapping[str, Any]) -> str` — SHA-256 hex digest over
  length-prefixed weights and canonical JSON config.
- `TEEProvider` (Protocol) — `seal(weights, config) -> SealedBlob` and `unseal(blob) -> bytes`.
- `SealStore(passphrase)` — AES-GCM (96-bit nonce, 128-bit tag, measurement bound as AAD) with
  PBKDF2-HMAC-SHA256 key derivation using a fresh per-blob salt. Wrong passphrases or tampered
  blobs raise `KeyUnavailable`.
- `MockAttestation(provider).verify(blob, expected_measurement) -> AttestationResult` —
  unseals and recomputes the measurement from plaintext bytes (never trusting the stored field)
  and returns `OK` or `ATTESTATION_FAILED`.
- `PlaintextGuard(provider)` — refuses `weights()` unless given an authentic `UnsealedHandle`
  minted by `unseal()`.

## What this proves

- Sealing and unsealing round-trip exact weight bytes with stable SHA-256 measurements.
- Flipping any byte of the stored measurement or ciphertext fails with `ATTESTATION_FAILED` /
  `KeyUnavailable`.
- Sealed files written to disk contain zero occurrences of plaintext weight bytes.
- Wrong passphrases fail closed with `KeyUnavailable` and never return partial data.
- A second independent `TEEProvider` implementation passes the same attestation and guard
  contract.

## What this does not prove

- **Hardware-backed isolation.** Process memory is readable by the host OS and operator.
- **Vendor-rooted remote attestation.** `MockAttestation` checks digest consistency only; it
  does not verify an AMD SEV-SNP or Arm CCA hardware signature chain.
- **Secure multi-party computation (SMPC) or side-channel resistance.** Out of scope.

## Tests

```bash
.venv/bin/pytest -q tests/test_enclave.py
```
