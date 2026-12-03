"""Synthetic-only credential exposure matcher using k-anonymity hash bucketing.

Refuses any corpus record lacking ``synthetic: true`` or carrying a plaintext secret.
Contains zero reset, rotation, or account-disable code paths by design.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

_HEX5_RE = re.compile(r"^[0-9a-f]{5}$")
_HEX59_RE = re.compile(r"^[0-9a-f]{59}$")
_FORBIDDEN_PLAINTEXT_FIELDS = frozenset(
    {
        "secret",
        "password",
        "plaintext",
        "cleartext",
        "raw_secret",
        "token",
        "api_key",
        "credential",
        "passwd",
    }
)


class NonSyntheticCorpus(ValueError):
    """Raised when a corpus record lacks ``synthetic: true`` or carries a plaintext secret."""


@dataclass(frozen=True)
class CorpusRecord:
    """One k-anonymity hashed record from a synthetic-only breach corpus."""

    id: str
    synthetic: bool
    hash_prefix: str
    hash_suffix: str
    source: str
    first_seen: str


@dataclass(frozen=True)
class IamKey:
    """Local IAM inventory entry (metadata only; no secret material stored)."""

    key_id: str
    principal: str
    created_at: str
    last_used_at: str | None = None


@dataclass(frozen=True)
class ExposureMatch:
    """Notification-only match between a local IAM key and a synthetic corpus record."""

    key_id: str
    principal: str
    record_id: str
    source: str
    first_seen: str
    hash_prefix: str
    created_at: str
    last_used_at: str | None


@dataclass(frozen=True)
class ExposureReport:
    """Notification-only exposure summary with zero executed actions."""

    matches: list[ExposureMatch]
    checked: int
    corpus_source: str
    recommended_actions: list[str]
    executed_actions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "checked": self.checked,
            "corpus_source": self.corpus_source,
            "matches": [
                {
                    "key_id": m.key_id,
                    "principal": m.principal,
                    "record_id": m.record_id,
                    "source": m.source,
                    "first_seen": m.first_seen,
                    "hash_prefix": m.hash_prefix,
                    "created_at": m.created_at,
                    "last_used_at": m.last_used_at,
                }
                for m in self.matches
            ],
            "recommended_actions": list(self.recommended_actions),
            "executed_actions": list(self.executed_actions),
        }


def hash_secret(secret: str) -> tuple[str, str]:
    """Return ``(prefix_5_hex, suffix_59_hex)`` of the lowercase SHA-256 digest."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("secret must be a non-empty string")
    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    return digest[:5], digest[5:]


def load_corpus(path: Path) -> list[CorpusRecord]:
    """Load a synthetic-only corpus JSON file.

    Raises :class:`NonSyntheticCorpus` if any record does not declare ``synthetic: true``
    or contains any plaintext secret field.
    """
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise NonSyntheticCorpus("corpus JSON must be a list of records")

    records: list[CorpusRecord] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise NonSyntheticCorpus(f"record {idx} is not a JSON object")
        if item.get("synthetic") is not True:
            raise NonSyntheticCorpus(
                f"record {idx} ({item.get('id', 'unknown')!r}) lacks synthetic: true"
            )
        lowered_keys = {str(k).lower() for k in item}
        forbidden = lowered_keys & _FORBIDDEN_PLAINTEXT_FIELDS
        if forbidden:
            raise NonSyntheticCorpus(
                f"record {idx} carries forbidden plaintext field(s): {sorted(forbidden)}"
            )

        prefix = str(item.get("hash_prefix", "")).lower()
        suffix = str(item.get("hash_suffix", "")).lower()
        if not _HEX5_RE.match(prefix) or not _HEX59_RE.match(suffix):
            raise ValueError(f"record {idx} has malformed SHA-256 prefix/suffix")

        record_id = item.get("id")
        source = item.get("source")
        first_seen = item.get("first_seen")
        if (
            not isinstance(record_id, str)
            or not record_id.strip()
            or not isinstance(source, str)
            or not source.strip()
            or not isinstance(first_seen, str)
            or not first_seen.strip()
        ):
            raise ValueError(f"record {idx} missing required string id/source/first_seen fields")

        records.append(
            CorpusRecord(
                id=record_id.strip(),
                synthetic=True,
                hash_prefix=prefix,
                hash_suffix=suffix,
                source=source.strip(),
                first_seen=first_seen.strip(),
            )
        )
    return records


def match(
    inventory: Sequence[IamKey],
    corpus: Sequence[CorpusRecord],
    candidates: Sequence[str],
) -> ExposureReport:
    """Match ``candidates`` paired with ``inventory`` against ``corpus`` via k-anonymity buckets."""
    if len(inventory) != len(candidates):
        raise ValueError("inventory and candidates must have the same length")

    buckets: dict[str, list[CorpusRecord]] = defaultdict(list)
    sources: set[str] = set()
    for record in corpus:
        if record.synthetic is not True:
            raise NonSyntheticCorpus(f"corpus record {record.id!r} is not marked synthetic")
        buckets[record.hash_prefix.lower()].append(record)
        sources.add(record.source)

    matches: list[ExposureMatch] = []
    recommendations: list[str] = []

    for iam_key, candidate in zip(inventory, candidates, strict=True):
        prefix, suffix = hash_secret(candidate)
        bucket = buckets.get(prefix, [])
        for record in bucket:
            if hmac.compare_digest(suffix, record.hash_suffix.lower()):
                matches.append(
                    ExposureMatch(
                        key_id=iam_key.key_id,
                        principal=iam_key.principal,
                        record_id=record.id,
                        source=record.source,
                        first_seen=record.first_seen,
                        hash_prefix=prefix,
                        created_at=iam_key.created_at,
                        last_used_at=iam_key.last_used_at,
                    )
                )
                recommendations.append(
                    f"Notify owner of {iam_key.principal} ({iam_key.key_id}) to review "
                    f"last-used activity and issue a replacement key manually."
                )

    corpus_source = ", ".join(sorted(sources)) if sources else "empty-synthetic-corpus"
    return ExposureReport(
        matches=matches,
        checked=len(candidates),
        corpus_source=corpus_source,
        recommended_actions=recommendations,
        executed_actions=(),
    )
