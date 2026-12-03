"""Offline advisory database and ecosystem-aware version comparison."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from packaging.version import InvalidVersion, Version

_PEP503_RE = re.compile(r"[-_.]+")
_SEMVER_RE = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


class AdvisoryParseError(ValueError):
    """Raised when an advisory database JSON file is malformed or missing required fields."""


@dataclass(frozen=True)
class Advisory:
    """One offline OSV/GHSA-shaped security advisory record."""

    id: str
    aliases: tuple[str, ...]
    ecosystem: str
    package: str
    introduced: str
    fixed: str
    cvss_vector: str
    cvss_score: float
    published: str
    summary: str


def normalize_package_name(package: str, ecosystem: str) -> str:
    eco = ecosystem.strip().lower()
    if eco == "pypi":
        return _PEP503_RE.sub("-", package.strip()).lower()
    return package.strip().lower()


def _parse_semver(raw: str) -> tuple[int, int, int, tuple[tuple[int, int | str], ...], int]:
    """Parse SemVer 2.0.0 into a comparable tuple (release sorts after prerelease)."""
    text = raw.strip()
    if text == "0":
        return (0, 0, 0, (), 0)
    match = _SEMVER_RE.match(text)
    if not match:
        raise ValueError(f"invalid npm semver string: {raw!r}")
    major = int(match.group("major"))
    minor = int(match.group("minor"))
    patch = int(match.group("patch"))
    pre_raw = match.group("pre")
    if pre_raw is None:
        return (major, minor, patch, (), 1)
    parts: list[tuple[int, int | str]] = []
    for ident in pre_raw.split("."):
        if ident.isdigit():
            parts.append((0, int(ident)))
        else:
            parts.append((1, ident))
    return (major, minor, patch, tuple(parts), 0)


def compare_versions(left: str, right: str, ecosystem: str) -> int:
    """Compare two version strings according to ``ecosystem`` semantics.

    Returns ``-1`` if ``left < right``, ``0`` if equal, ``1`` if ``left > right``.
    """
    eco = ecosystem.strip().lower()
    if eco == "npm":
        l_major, l_minor, l_patch, l_pre, l_is_rel = _parse_semver(left)
        r_major, r_minor, r_patch, r_pre, r_is_rel = _parse_semver(right)
        l_core = (l_major, l_minor, l_patch, l_is_rel)
        r_core = (r_major, r_minor, r_patch, r_is_rel)
        if l_core != r_core:
            return -1 if l_core < r_core else 1
        if l_pre == r_pre:
            return 0
        return -1 if l_pre < r_pre else 1

    if eco == "pypi":
        try:
            vl = Version(left.strip())
            vr = Version(right.strip())
        except InvalidVersion as exc:
            raise ValueError(f"invalid PyPI version in comparison ({left!r}, {right!r})") from exc
        if vl < vr:
            return -1
        if vl > vr:
            return 1
        return 0
    raise ValueError(f"unsupported ecosystem {ecosystem!r}; expected 'PyPI' or 'npm'")


def is_version_affected(pinned: str, advisory: Advisory) -> bool:
    """Return True when ``introduced <= pinned < fixed``; equal to ``fixed`` is clean."""
    if compare_versions(pinned, advisory.fixed, advisory.ecosystem) >= 0:
        return False
    intro = advisory.introduced.strip()
    if not intro or intro == "0":
        return True
    return compare_versions(pinned, intro, advisory.ecosystem) >= 0


class AdvisoryDB:
    """In-memory offline advisory database loaded from committed JSON."""

    def __init__(self, advisories: Sequence[Advisory]) -> None:
        self._advisories: tuple[Advisory, ...] = tuple(advisories)

    @property
    def advisories(self) -> tuple[Advisory, ...]:
        return self._advisories

    def for_package(self, package: str, ecosystem: str | None = None) -> list[Advisory]:
        results: list[Advisory] = []
        for adv in self._advisories:
            if ecosystem is not None and adv.ecosystem.lower() != ecosystem.lower():
                continue
            if normalize_package_name(package, adv.ecosystem) == normalize_package_name(
                adv.package, adv.ecosystem
            ):
                results.append(adv)
        return results

    @classmethod
    def load(cls, path: Path) -> AdvisoryDB:
        """Load advisories from ``path``; missing ``id``, ``package``, or ``fixed`` fails closed."""
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AdvisoryParseError(f"cannot parse advisory database {path}: {exc}") from exc

        if not isinstance(raw, list):
            raise AdvisoryParseError("advisory database JSON must be a list of objects")

        advisories: list[Advisory] = []
        for idx, item in enumerate(raw):
            if not isinstance(item, dict):
                raise AdvisoryParseError(f"record {idx} is not a JSON object")
            for required in ("id", "package", "fixed"):
                val = item.get(required)
                if not isinstance(val, str) or not val.strip():
                    raise AdvisoryParseError(
                        f"record {idx} missing required non-empty field {required!r}"
                    )

            aliases_raw = item.get("aliases", [])
            if not isinstance(aliases_raw, list) or not all(
                isinstance(a, str) for a in aliases_raw
            ):
                raise AdvisoryParseError(f"record {idx} aliases must be a list of strings")

            score_raw = item.get("cvss_score", 0.0)
            if isinstance(score_raw, bool) or not isinstance(score_raw, (int, float)):
                raise AdvisoryParseError(f"record {idx} cvss_score must be numeric")

            advisories.append(
                Advisory(
                    id=item["id"].strip(),
                    aliases=tuple(a.strip() for a in aliases_raw),
                    ecosystem=str(item.get("ecosystem", "PyPI")).strip(),
                    package=item["package"].strip(),
                    introduced=str(item.get("introduced", "0")).strip(),
                    fixed=item["fixed"].strip(),
                    cvss_vector=str(item.get("cvss_vector", "")).strip(),
                    cvss_score=float(score_raw),
                    published=str(item.get("published", "")).strip(),
                    summary=str(item.get("summary", "")).strip(),
                )
            )
        return cls(advisories)
