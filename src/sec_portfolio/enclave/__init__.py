"""Hardware-agnostic TEE sealing contract, mock attestation, and plaintext guard."""

from .attest import (
    AttestationResult,
    AttestationStatus,
    MockAttestation,
    PlaintextAccessDenied,
    PlaintextGuard,
    UnsealedHandle,
)
from .seal import KeyUnavailable, SealedBlob, SealStore, TEEProvider, measurement

__all__ = [
    "AttestationResult",
    "AttestationStatus",
    "KeyUnavailable",
    "MockAttestation",
    "PlaintextAccessDenied",
    "PlaintextGuard",
    "SealStore",
    "SealedBlob",
    "TEEProvider",
    "UnsealedHandle",
    "measurement",
]
