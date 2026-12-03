"""Offline tests for sec_portfolio.frameworkaudit (slice s12-framework-audit)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sec_portfolio.frameworkaudit import (
    AdvisoryDB,
    AdvisoryParseError,
    EmbargoError,
    audit,
    compare_versions,
)
from sec_portfolio.frameworkaudit.__main__ import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "advisories"
ADVISORIES_PATH = FIXTURE_DIR / "advisories.json"
MANIFEST_PATH = FIXTURE_DIR / "pinned_manifest.json"


def test_two_advisories_mapped_from_fixture_manifest() -> None:
    db = AdvisoryDB.load(ADVISORIES_PATH)
    pins = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    report = audit(pins, db)
    assert report.checked == 3
    assert report.clean is False
    assert len(report.findings) == 2
    assert [f.advisory_id for f in report.findings] == [
        "GHSA-demo-0001-aaaa",
        "GHSA-demo-0002-bbbb",
    ]
    assert report.findings[0].aliases == ("CVE-2026-0001",)
    assert report.findings[0].cvss_score == pytest.approx(8.7)
    assert report.findings[1].fixed_version == "1.2.0"


def test_fixed_version_is_not_affected_for_pypi_and_npm() -> None:
    db = AdvisoryDB.load(ADVISORIES_PATH)
    pins = {
        "demo_llm_framework": "0.4.2",
        "demo-vector-bridge": "1.2.0",
        "npm:demo-agent-sdk": "2.1.0",
    }
    report = audit(pins, db)
    assert report.clean is True
    assert report.findings == []

    # Prerelease below 2.1.0 in npm semver is affected.
    npm_pre = audit({"npm:demo-agent-sdk": "2.1.0-rc.1"}, db)
    assert len(npm_pre.findings) == 1
    assert npm_pre.findings[0].advisory_id == "GHSA-demo-0003-cccc"
    assert compare_versions("2.1.0-alpha.2", "2.1.0-alpha.10", "npm") == -1
    assert compare_versions("2.1.0-rc.1", "2.1.0", "npm") == -1


def test_embargo_blocks_publication_until_fixed_or_published() -> None:
    db = AdvisoryDB.load(ADVISORIES_PATH)
    pins = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    report = audit(pins, db)

    with pytest.raises(EmbargoError):
        report.publish("embargoed")
    with pytest.raises(EmbargoError):
        report.publish("notified")
    with pytest.raises(ValueError):
        report.publish("invalid-state")

    fixed_text = report.publish("fixed")
    assert "GHSA-demo-0001-aaaa" in fixed_text
    assert "GHSA-demo-0002-bbbb" in fixed_text
    assert "Disclosure state: fixed" in fixed_text

    published_text = report.publish("published")
    assert "Disclosure state: published" in published_text


def test_no_exploit_markers_in_published_report_or_fixtures() -> None:
    db = AdvisoryDB.load(ADVISORIES_PATH)
    pins = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    report = audit(pins, db)
    text = report.publish("fixed").lower()
    fixture_text = ADVISORIES_PATH.read_text(encoding="utf-8").lower()

    for marker in ("payload", "exploit", "shellcode", "poc"):
        assert marker not in text, f"unexpected marker {marker!r} in report"
        assert marker not in fixture_text, f"unexpected marker {marker!r} in fixture"


def test_advisory_db_rejects_missing_required_fields(tmp_path: Path) -> None:
    for missing in ("id", "package", "fixed"):
        record = {
            "id": "GHSA-1",
            "package": "demo-pkg",
            "fixed": "1.0.0",
        }
        del record[missing]
        bad_path = tmp_path / f"missing_{missing}.json"
        bad_path.write_text(json.dumps([record]), encoding="utf-8")
        with pytest.raises(AdvisoryParseError):
            AdvisoryDB.load(bad_path)


def test_cli_exit_codes_and_embargo_enforcement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_findings = main(
        ["--pins", str(MANIFEST_PATH), "--advisories", str(ADVISORIES_PATH), "--state", "fixed"]
    )
    assert rc_findings == EXIT_FINDINGS
    assert "GHSA-demo-0001-aaaa" in capsys.readouterr().out

    rc_embargo = main(
        ["--pins", str(MANIFEST_PATH), "--advisories", str(ADVISORIES_PATH), "--state", "embargoed"]
    )
    assert rc_embargo == EXIT_ERROR

    clean_pins = tmp_path / "clean.json"
    clean_pins.write_text('{"demo-llm-framework": "0.5.0"}', encoding="utf-8")
    rc_clean = main(
        [
            "--pins",
            str(clean_pins),
            "--advisories",
            str(ADVISORIES_PATH),
            "--state",
            "fixed",
            "--json",
        ]
    )
    assert rc_clean == EXIT_CLEAN
    assert json.loads(capsys.readouterr().out)["clean"] is True
