"""Notification-only text renderer for credential-exposure reports."""

from __future__ import annotations

from .matcher import ExposureReport


def render(report: ExposureReport) -> str:
    """Render an :class:`ExposureReport` as a notification-only human-readable summary."""
    lines = [
        "Credential Exposure Notification (Synthetic Corpus / Notification-Only)",
        f"Corpus source: {report.corpus_source}",
        f"Keys checked: {report.checked}",
        f"Matches found: {len(report.matches)}",
        f"Automated actions taken: {len(report.executed_actions)}",
    ]
    if not report.matches:
        lines.append("Status: No synthetic corpus matches observed.")
        return "\n".join(lines) + "\n"

    lines.append("")
    lines.append("Matched IAM Keys:")
    for item in report.matches:
        last_used = item.last_used_at or "never"
        lines.append(
            f"- key_id={item.key_id} principal={item.principal} "
            f"record={item.record_id} source={item.source} "
            f"first_seen={item.first_seen} prefix={item.hash_prefix} "
            f"created_at={item.created_at} last_used_at={last_used}"
        )

    lines.append("")
    lines.append("Recommended Manual Follow-Up (No Automated Changes Performed):")
    for rec in report.recommended_actions:
        lines.append(f"- {rec}")

    return "\n".join(lines) + "\n"
