"""Mock attestation verifier and in-process plaintext weight guard.

In a real deployment, attestation verifies a hardware-signed report against a vendor
root of trust (SEV-SNP, Arm CCA). Here ``MockAttestation`` recomputes the SHA-256
measurement over unsealed bytes and compares against the expected digest.
"""

from __future__ import annotations

import hmac
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from .seal import KeyUnavailable, SealedBlob, TEEProvider, measurement

AttestationStatus = Literal["OK", "ATTESTATION_FAILED"]


class PlaintextAccessDenied(PermissionError):
    """Raised when a caller requests plaintext weights without a valid unsealed handle."""


@dataclass(frozen=True)
class AttestationResult:
    """Outcome of verifying a :class:`SealedBlob` against an expected measurement."""

    status: AttestationStatus
    expected_measurement: str
    actual_measurement: str | None
    detail: str


class MockAttestation:
    """Recomputes measurement from unsealed bytes; never trusts ``blob.measurement``."""

    def __init__(self, provider: TEEProvider) -> None:
        self._provider = provider

    def verify(
        self,
        blob: SealedBlob,
        expected_measurement: str,
        *,
        config: Mapping[str, Any] | None = None,
    ) -> AttestationResult:
        try:
            plaintext = self._provider.unseal(blob)
        except KeyUnavailable as exc:
            return AttestationResult(
                status="ATTESTATION_FAILED",
                expected_measurement=expected_measurement,
                actual_measurement=None,
                detail=f"unseal failed: {exc}",
            )

        cfg = blob.config if config is None else config
        actual = measurement(plaintext, cfg)
        expected_str = expected_measurement if isinstance(expected_measurement, str) else ""
        stored_str = blob.measurement if isinstance(blob.measurement, str) else ""
        matches_expected = hmac.compare_digest(actual.encode("utf-8"), expected_str.encode("utf-8"))
        matches_stored = hmac.compare_digest(actual.encode("utf-8"), stored_str.encode("utf-8"))
        if matches_expected and matches_stored:
            return AttestationResult(
                status="OK",
                expected_measurement=expected_measurement,
                actual_measurement=actual,
                detail="recomputed measurement matches expected and stored digest",
            )
        return AttestationResult(
            status="ATTESTATION_FAILED",
            expected_measurement=expected_measurement,
            actual_measurement=actual,
            detail="measurement mismatch",
        )


class UnsealedHandle:
    """Opaque token minted by :meth:`PlaintextGuard.unseal`."""

    __slots__ = ("_guard_id", "_token", "measurement")

    def __init__(self, guard_id: int, token: object, digest: str) -> None:
        self._guard_id = guard_id
        self._token = token
        self.measurement = digest


class PlaintextGuard:
    """Enforces that plaintext weights are only accessible via an unsealed handle."""

    def __init__(self, provider: TEEProvider) -> None:
        self._provider = provider
        self._store: dict[object, bytes] = {}

    def unseal(self, blob: SealedBlob) -> UnsealedHandle:
        plaintext = self._provider.unseal(blob)
        token = object()
        self._store[token] = plaintext
        return UnsealedHandle(id(self), token, blob.measurement)

    def weights(self, handle: UnsealedHandle | None = None) -> bytes:
        if not isinstance(handle, UnsealedHandle):
            raise PlaintextAccessDenied("weights require an UnsealedHandle from unseal()")
        if handle._guard_id != id(self) or handle._token not in self._store:
            raise PlaintextAccessDenied("unrecognised or revoked UnsealedHandle")
        return self._store[handle._token]

    def release(self, handle: UnsealedHandle) -> None:
        if isinstance(handle, UnsealedHandle) and handle._guard_id == id(self):
            self._store.pop(handle._token, None)
