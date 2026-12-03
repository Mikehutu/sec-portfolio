"""Pinned-version framework audit and ISO/IEC 29147 embargo state machine."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from .advisories import AdvisoryDB, is_version_affected

VALID_STATES: tuple[str, ...] = ("embargoed", "notified", "fixed", "published")
PUBLISHABLE_STATES: frozenset[str] = frozenset({"fixed", "published"})


class EmbargoError(PermissionError):
    """Raised when publication is attempted while an advisory is still under embargo."""


@dataclass(frozen=True)
class Finding:
    """One pinned dependency matched against a known local advisory."""

    package: str
    pinned_version: str
    ecosystem: str
    advisory_id: str
    aliases: tuple[str, ...]
    cvss_vector: str
    cvss_score: float
    fixed_version: str
    summary: str
    remediation: str


@dataclass(frozen=True)
class AuditReport:
    """Offline framework audit outcome with coordinated-disclosure publication guard."""

    findings: list[Finding]
    checked: int
    clean: bool
    disclosure_window_days: int = 90

    def publish(self, state: str) -> str:
        """Render a disclosure-ready report text; refuses publication unless fixed or published."""
        if not isinstance(state, str) or state not in VALID_STATES:
            raise ValueError(f"invalid disclosure state {state!r}; expected one of {VALID_STATES}")
        if state not in PUBLISHABLE_STATES:
            raise EmbargoError(
                f"cannot publish report in state {state!r}; "
                "wait until state is 'fixed' or 'published'"
            )

        lines = [
            "Framework Advisory Audit & Coordinated Disclosure Report",
            f"Disclosure state: {state}",
            f"Coordination window: {self.disclosure_window_days} days (ISO/IEC 29147)",
            f"Pinned dependencies checked: {self.checked}",
            f"Findings: {len(self.findings)}",
        ]
        if not self.findings:
            lines.append("Status: No known advisories matched the pinned versions.")
            return "\n".join(lines) + "\n"

        lines.append("")
        for finding in self.findings:
            alias_text = ", ".join(finding.aliases) if finding.aliases else "none"
            lines.extend(
                [
                    f"- Advisory: {finding.advisory_id} (aliases: {alias_text})",
                    f"  Package: {finding.ecosystem}:{finding.package} == {finding.pinned_version}",
                    f"  Severity: CVSS {finding.cvss_score:.1f} ({finding.cvss_vector})",
                    f"  Summary: {finding.summary}",
                    f"  Remediation: {finding.remediation}",
                ]
            )
        return "\n".join(lines) + "\n"

    def to_dict(self) -> dict[str, object]:
        return {
            "checked": self.checked,
            "clean": self.clean,
            "disclosure_window_days": self.disclosure_window_days,
            "findings": [
                {
                    "package": f.package,
                    "pinned_version": f.pinned_version,
                    "ecosystem": f.ecosystem,
                    "advisory_id": f.advisory_id,
                    "aliases": list(f.aliases),
                    "cvss_vector": f.cvss_vector,
                    "cvss_score": f.cvss_score,
                    "fixed_version": f.fixed_version,
                    "summary": f.summary,
                    "remediation": f.remediation,
                }
                for f in self.findings
            ],
        }


def _split_pin_key(raw_key: str) -> tuple[str | None, str]:
    if ":" in raw_key:
        eco, pkg = raw_key.split(":", 1)
        return eco.strip(), pkg.strip()
    return None, raw_key.strip()


def audit(pins: Mapping[str, str], db: AdvisoryDB) -> AuditReport:
    """Audit pinned package versions against an offline :class:`AdvisoryDB`."""
    findings: list[Finding] = []
    for raw_key, pinned_version in sorted(pins.items()):
        ecosystem, package = _split_pin_key(raw_key)
        for adv in db.for_package(package, ecosystem=ecosystem):
            if is_version_affected(pinned_version, adv):
                findings.append(
                    Finding(
                        package=package,
                        pinned_version=pinned_version,
                        ecosystem=adv.ecosystem,
                        advisory_id=adv.id,
                        aliases=adv.aliases,
                        cvss_vector=adv.cvss_vector,
                        cvss_score=adv.cvss_score,
                        fixed_version=adv.fixed,
                        summary=adv.summary,
                        remediation=f"Upgrade {package} to >= {adv.fixed}.",
                    )
                )

    findings.sort(key=lambda item: (item.advisory_id, item.package))
    return AuditReport(findings=findings, checked=len(pins), clean=len(findings) == 0)
