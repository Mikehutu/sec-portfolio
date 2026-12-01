"""CycloneDX-shaped AI-SBOM rendering of an :class:`AuditReport`.

Only imports that carry a trust decision become components: ``declared`` maps to
``scope: required``, ``allowlisted`` maps to ``scope: optional``. An undeclared
import is a finding, not a component, because there is no decision to record.
Field names follow CycloneDX; the payload is deliberately a subset.

Contract and limits: src/sec_portfolio/codeaudit/README.md.
"""

from __future__ import annotations

from datetime import UTC, datetime

from .astscan import ALLOWLISTED, DECLARED, AuditReport

SPEC_VERSION = "1.6"
TOOL_NAME = "codeaudit"
ORIGIN_PROPERTY = "sec-portfolio:origin"

_SCOPES = {DECLARED: "required", ALLOWLISTED: "optional"}


def to_cyclonedx(
    report: AuditReport,
    tool_version: str,
    *,
    timestamp: str | None = None,
) -> dict:
    """Render ``report`` as a CycloneDX-shaped SBOM dictionary.

    ``timestamp`` overrides the generation time so a caller can produce a
    reproducible document; it defaults to the current UTC time.
    """
    generated = timestamp or datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

    return {
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "metadata": {
            "timestamp": generated,
            "tools": [
                {
                    "vendor": "sec-portfolio",
                    "name": TOOL_NAME,
                    "version": tool_version,
                }
            ],
        },
        "components": _components(report),
    }


def _components(report: AuditReport) -> list[dict]:
    components: list[dict] = []
    seen: set[str] = set()

    for record in report.imports:
        scope = _SCOPES.get(record.classification)
        if scope is None or record.module in seen:
            continue
        seen.add(record.module)
        components.append(
            {
                "type": "library",
                "name": record.module,
                # Resolution is offline, so no installed version is known.
                "version": "unknown",
                "scope": scope,
                "properties": [{"name": ORIGIN_PROPERTY, "value": record.classification}],
            }
        )
    return components
