"""Hardware-agnostic TEE sealing contract with AES-GCM and PBKDF2-HMAC-SHA256.

This host has no SGX, SEV-SNP, or Arm CCA hardware. This module implements the
software sealing contract and measurement binding; it makes no hardware-isolation
claim.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

NONCE_BYTES = 12
TAG_BYTES = 16
SALT_BYTES = 16
KEY_BYTES = 32
DEFAULT_PBKDF2_ITERATIONS = 100_000


class KeyUnavailable(RuntimeError):
    """Raised when the sealing key is wrong, missing, or authentication fails."""


def canonical_config_bytes(config: Mapping[str, Any]) -> bytes:
    """Return deterministic canonical UTF-8 JSON bytes for ``config``."""
    return json.dumps(
        dict(config), sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def measurement(weights: bytes, config: Mapping[str, Any]) -> str:
    """Compute a SHA-256 hex digest over ``weights`` and canonical ``config`` JSON."""
    if not isinstance(weights, (bytes, bytearray)):
        raise TypeError("weights must be bytes")
    cfg_bytes = canonical_config_bytes(config)
    hasher = hashlib.sha256()
    hasher.update(len(weights).to_bytes(8, "big"))
    hasher.update(weights)
    hasher.update(len(cfg_bytes).to_bytes(8, "big"))
    hasher.update(cfg_bytes)
    return hasher.hexdigest()


@dataclass(frozen=True)
class SealedBlob:
    """AES-GCM sealed weight artefact with measurement metadata."""

    nonce: bytes
    ciphertext: bytes
    tag: bytes
    salt: bytes
    measurement: str
    key_id: str
    config: dict[str, Any]

    def __post_init__(self) -> None:
        if len(self.nonce) != NONCE_BYTES:
            raise ValueError(f"nonce must be {NONCE_BYTES} bytes")
        if len(self.tag) != TAG_BYTES:
            raise ValueError(f"tag must be {TAG_BYTES} bytes")

    def to_json(self) -> str:
        payload = {
            "key_id": self.key_id,
            "measurement": self.measurement,
            "nonce": base64.b64encode(self.nonce).decode("ascii"),
            "salt": base64.b64encode(self.salt).decode("ascii"),
            "tag": base64.b64encode(self.tag).decode("ascii"),
            "ciphertext": base64.b64encode(self.ciphertext).decode("ascii"),
            "config": self.config,
        }
        return json.dumps(payload, sort_keys=True, indent=2)

    @classmethod
    def from_json(cls, raw: str) -> SealedBlob:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("sealed blob JSON must be an object")

        def _b64(field: str) -> bytes:
            val = data.get(field)
            if not isinstance(val, str):
                raise ValueError(f"sealed blob field {field!r} must be a base64 string")
            try:
                return base64.b64decode(val.encode("ascii"), validate=True)
            except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
                raise ValueError(f"sealed blob field {field!r} is not valid base64") from exc

        for field in ("measurement", "key_id"):
            if not isinstance(data.get(field), str) or not data[field]:
                raise ValueError(f"sealed blob field {field!r} must be a non-empty string")
        cfg = data.get("config", {})
        if not isinstance(cfg, dict):
            raise ValueError("sealed blob field 'config' must be a JSON object")

        return cls(
            nonce=_b64("nonce"),
            ciphertext=_b64("ciphertext"),
            tag=_b64("tag"),
            salt=_b64("salt"),
            measurement=data["measurement"],
            key_id=data["key_id"],
            config=dict(cfg),
        )

    def write_to(self, path: Path) -> Path:
        path.write_text(self.to_json() + "\n", encoding="utf-8")
        return path

    @classmethod
    def read_from(cls, path: Path) -> SealedBlob:
        return cls.from_json(path.read_text(encoding="utf-8"))


@runtime_checkable
class TEEProvider(Protocol):
    """Hardware-agnostic sealing provider contract."""

    key_id: str

    def seal(self, weights: bytes, config: Mapping[str, Any]) -> SealedBlob: ...

    def unseal(self, blob: SealedBlob) -> bytes: ...


class SealStore:
    """Reference software :class:`TEEProvider` backed by AES-GCM and PBKDF2-HMAC-SHA256.

    The passphrase is kept in memory only and is never written to disk or included in
    ``repr(store)``.
    """

    def __init__(
        self,
        passphrase: str,
        *,
        key_id: str = "software-pbkdf2-aesgcm-v1",
        iterations: int = DEFAULT_PBKDF2_ITERATIONS,
    ) -> None:
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("passphrase must be a non-empty string")
        if not isinstance(key_id, str) or not key_id or not key_id.isascii():
            raise ValueError("key_id must be a non-empty ASCII string")
        if iterations < 10_000:
            raise ValueError("iterations must be at least 10,000")
        self._passphrase_bytes = passphrase.encode("utf-8")
        self.key_id = key_id
        self._iterations = iterations

    def __repr__(self) -> str:
        return f"SealStore(key_id={self.key_id!r}, iterations={self._iterations})"

    def _derive_key(self, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_BYTES,
            salt=salt,
            iterations=self._iterations,
        )
        return kdf.derive(self._passphrase_bytes)

    def seal(self, weights: bytes, config: Mapping[str, Any]) -> SealedBlob:
        if not isinstance(weights, (bytes, bytearray)):
            raise TypeError("weights must be bytes")
        raw_weights = bytes(weights)
        cfg_copy = json.loads(canonical_config_bytes(config).decode("utf-8"))
        digest = measurement(raw_weights, cfg_copy)
        salt = os.urandom(SALT_BYTES)
        nonce = os.urandom(NONCE_BYTES)
        key = self._derive_key(salt)
        aad = f"{self.key_id}:{digest}".encode("ascii")
        ct_and_tag = AESGCM(key).encrypt(nonce, raw_weights, aad)
        return SealedBlob(
            nonce=nonce,
            ciphertext=ct_and_tag[:-TAG_BYTES],
            tag=ct_and_tag[-TAG_BYTES:],
            salt=salt,
            measurement=digest,
            key_id=self.key_id,
            config=cfg_copy,
        )

    def unseal(self, blob: SealedBlob) -> bytes:
        try:
            aad = f"{blob.key_id}:{blob.measurement}".encode("ascii")
            key = self._derive_key(blob.salt)
            plaintext = AESGCM(key).decrypt(blob.nonce, blob.ciphertext + blob.tag, aad)
        except (InvalidTag, UnicodeEncodeError, ValueError, TypeError) as exc:
            raise KeyUnavailable(
                "unable to unseal blob: wrong passphrase or tampered data"
            ) from exc
        actual = measurement(plaintext, blob.config)
        if not hmac.compare_digest(actual, blob.measurement):
            raise KeyUnavailable("unable to unseal blob: config/measurement mismatch")
        return plaintext
