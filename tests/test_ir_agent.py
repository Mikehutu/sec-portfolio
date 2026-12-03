"""Offline tests for sec_portfolio.ir (slice s05-ir-agent)."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yara

from sec_portfolio.ir import (
    NIST_PHASES,
    AuthorizationError,
    IncidentEvent,
    IOCs,
    MockIsolationAPI,
    RuleTooWeak,
    build_yara,
    extract_iocs,
    timeline,
)
from sec_portfolio.ir.__main__ import EXIT_IO_ERROR, EXIT_OK, EXIT_RULE_ERROR, main

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "ir"
MALICIOUS_FIXTURE = FIXTURE_DIR / "malicious_sample.bin"
BENIGN_TEXT_FIXTURE = FIXTURE_DIR / "benign_text.txt"
BENIGN_PE_FIXTURE = FIXTURE_DIR / "benign_pe.bin"
EVENTS_FIXTURE = FIXTURE_DIR / "events.jsonl"


def test_iocs_extracts_all_types_and_tags_loopback_internal() -> None:
    text = MALICIOUS_FIXTURE.read_text(encoding="latin-1")
    iocs = extract_iocs(text)

    assert iocs.ipv4 == {"198.51.100.42"}
    assert iocs.internal == {"127.0.0.1", "10.20.30.40"}
    assert iocs.ipv4_tags["127.0.0.1"] == "internal"
    assert iocs.ipv4_tags["10.20.30.40"] == "internal"
    assert iocs.ipv4_tags["198.51.100.42"] == "external"
    assert iocs.domain == {"updates.telemetry-example.invalid"}
    assert iocs.win_path == {r"C:\ProgramData\SecPortDemo\loader.exe"}
    assert iocs.registry_key == {r"HKLM\Software\SecPortDemo\RunOnce"}
    assert iocs.mutex == {r"Global\SecPortDemoMutex_01"}
    assert iocs.md5 == {"d41d8cd98f00b204e9800998ecf8427e"}
    assert iocs.sha256 == {"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}


def test_iocs_ignores_invalid_ipv4_octets_and_filenames_as_domains() -> None:
    text = r"bad_ip=999.1.2.3 file=C:\Temp\helper.exe other=report.json"
    iocs = extract_iocs(text)
    assert iocs.ipv4 == set()
    assert iocs.internal == set()
    assert iocs.domain == set()
    assert iocs.win_path == {r"C:\Temp\helper.exe"}


def test_yara_matches_malicious_and_rejects_both_benign_fixtures() -> None:
    malicious_bytes = MALICIOUS_FIXTURE.read_bytes()
    sha256 = hashlib.sha256(malicious_bytes).hexdigest()
    iocs = extract_iocs(malicious_bytes.decode("latin-1"))

    rule_src = build_yara(iocs, sha256, min_string_len=4, is_pe=True)
    assert "uint16(0) == 0x5A4D" in rule_src
    assert "ascii wide" in rule_src
    assert sha256 in rule_src

    compiled = yara.compile(source=rule_src)
    assert len(compiled.match(data=malicious_bytes)) == 1
    assert compiled.match(data=BENIGN_TEXT_FIXTURE.read_bytes()) == []
    assert compiled.match(data=BENIGN_PE_FIXTURE.read_bytes()) == []


def test_rule_too_weak_when_fewer_than_two_usable_strings() -> None:
    sample_sha = "a" * 64
    with pytest.raises(RuleTooWeak):
        build_yara(IOCs(), sample_sha)

    only_one = IOCs(domain={"only-one.invalid"})
    with pytest.raises(RuleTooWeak):
        build_yara(only_one, sample_sha)

    too_short = IOCs(domain={"a.io", "b.io"})
    with pytest.raises(RuleTooWeak):
        build_yara(too_short, sample_sha, min_string_len=8)


def test_build_yara_rejects_bad_sha256() -> None:
    iocs = IOCs(domain={"one.invalid", "two.invalid"})
    with pytest.raises(ValueError):
        build_yara(iocs, "short")


def test_timeline_orders_by_timestamp_maps_phases_and_computes_positive_dwell() -> None:
    events = [
        IncidentEvent(
            timestamp="2026-11-30T10:25:00Z",
            event_type="isolate",
            description="Host isolated",
            host_id="wkst-042",
        ),
        IncidentEvent(
            timestamp="2026-11-30T10:00:00Z",
            event_type="malicious_exec",
            description="Loader started",
            host_id="wkst-042",
            malicious=True,
        ),
        IncidentEvent(
            timestamp="2026-11-30T10:15:00Z",
            event_type="analysis",
            description="IOCs triaged",
            host_id="wkst-042",
        ),
        IncidentEvent(
            timestamp="2026-11-30T10:40:00Z",
            event_type="remove_artifact",
            description="Deleted persistence",
            host_id="wkst-042",
        ),
        IncidentEvent(
            timestamp="2026-11-30T11:00:00Z",
            event_type="restore",
            description="Host restored",
            host_id="wkst-042",
        ),
    ]
    tl = timeline(events)
    assert [e.phase for e in tl.entries] == list(NIST_PHASES)
    assert [e.timestamp for e in tl.entries] == sorted(e.timestamp for e in tl.entries)
    assert tl.dwell_seconds == 1500.0


def test_timeline_rejects_missing_timestamp_or_unknown_phase() -> None:
    with pytest.raises(ValueError):
        timeline([IncidentEvent(timestamp="", event_type="alert", description="missing ts")])
    with pytest.raises(ValueError):
        timeline(
            [
                IncidentEvent(
                    timestamp="2026-11-30T10:00:00Z",
                    event_type="custom",
                    description="bad phase",
                    phase="made_up",
                )
            ]
        )


def test_containment_auth_idempotency_and_audit() -> None:
    fixed_now = datetime(2026, 11, 30, 10, 25, 0, tzinfo=UTC)
    api = MockIsolationAPI(token="secret-ir-token", now=lambda: fixed_now)

    with pytest.raises(AuthorizationError):
        api.isolate("wkst-042", "suspected beacon", auth_token="wrong-token")
    assert api.is_isolated("wkst-042") is False
    assert api.audit_log == []

    first = api.isolate("wkst-042", "suspected beacon", auth_token="secret-ir-token")
    assert first.already_isolated is False
    assert first.host_id == "wkst-042"
    assert api.is_isolated("wkst-042") is True
    assert len(api.audit_log) == 1
    assert api.audit_log[0].action == "isolated"

    second = api.isolate("wkst-042", "duplicate alert", auth_token="secret-ir-token")
    assert second.already_isolated is True
    assert second.ticket_id == first.ticket_id
    assert len(api.audit_log) == 2
    assert api.audit_log[1].action == "already_isolated"


def test_cli_end_to_end_and_error_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = main(
        [
            "--sample",
            str(MALICIOUS_FIXTURE),
            "--events",
            str(EVENTS_FIXTURE),
            "--isolate-host",
            "wkst-042",
        ]
    )
    assert rc == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["is_pe"] is True
    assert payload["timeline"]["dwell_seconds"] == 1500.0
    assert payload["mock_containment"]["host_id"] == "wkst-042"
    assert "rule SECPORT_" in payload["yara_rule"]

    weak_file = tmp_path / "weak.bin"
    weak_file.write_bytes(b"nothing here")
    assert main(["--sample", str(weak_file)]) == EXIT_RULE_ERROR

    assert main(["--sample", str(tmp_path / "missing.bin")]) == EXIT_IO_ERROR


def test_iocs_extracts_full_domains_from_http_and_https_urls() -> None:
    text = (
        "fetch http://evil.invalid:8080/x "
        "https://c2.example.invalid/beacon "
        "https://sub.c2.example.invalid/stage"
    )
    iocs = extract_iocs(text)
    assert iocs.domain == {
        "evil.invalid",
        "c2.example.invalid",
        "sub.c2.example.invalid",
    }


def test_build_yara_rejects_non_hex_reference_injection() -> None:
    iocs = IOCs(domain={"alpha.invalid", "beta.invalid"})
    with pytest.raises(ValueError):
        build_yara(iocs, 'deadbeef\n" } rule injected { condition: true } //')


def test_cli_malformed_events_and_blank_isolate_host_exit_two(tmp_path: Path) -> None:
    bad_events = tmp_path / "bad_events.jsonl"
    bad_events.write_text("[1, 2, 3]\n", encoding="utf-8")
    assert main(["--sample", str(MALICIOUS_FIXTURE), "--events", str(bad_events)]) == EXIT_IO_ERROR
    assert main(["--sample", str(MALICIOUS_FIXTURE), "--isolate-host", "   "]) == EXIT_IO_ERROR

    api = MockIsolationAPI(token="tok")
    api.isolate(" wkst-042 ", "reason", auth_token="tok")
    assert api.is_isolated(" wkst-042 ") is True
    assert api.is_isolated("wkst-042") is True
    with pytest.raises(AuthorizationError):
        api.isolate("wkst-042", "reason", auth_token="tökën")

    bad_type = tmp_path / "bad_type.jsonl"
    bad_type.write_text(
        '{"timestamp": "2026-11-30T10:00:00Z", "event_type": 123, "description": "x"}\n',
        encoding="utf-8",
    )
    assert main(["--sample", str(MALICIOUS_FIXTURE), "--events", str(bad_type)]) == EXIT_IO_ERROR

    appdata_iocs = extract_iocs(r"C:\Users\alice\AppData\Local\Temp\helper.exe")
    assert appdata_iocs.mutex == set()
    with pytest.raises(RuleTooWeak):
        build_yara(appdata_iocs, "a" * 64)
    with pytest.raises(ValueError):
        api.isolate(123, "reason", auth_token="tok")  # type: ignore[arg-type]
    with pytest.raises(AuthorizationError):
        api.isolate("wkst-042", "reason", auth_token="\ud800")

    # Uppercase domains in PE sample must still match the generated YARA rule.
    upper_sample = b"MZ\x90\x00\nC2=EVIL.EXAMPLE.INVALID\nBACKUP=FALLBACK.EXAMPLE.INVALID\n"
    upper_iocs = extract_iocs(upper_sample.decode("latin-1"))
    upper_rule = build_yara(upper_iocs, "a" * 64, is_pe=True)
    assert len(yara.compile(source=upper_rule).match(data=upper_sample)) == 1

    # Mutexes followed by another backslash must not truncate, and URL userinfo/emails work.
    assert extract_iocs(r"sync=Global\MyMutex\sub").mutex == set()
    assert extract_iocs("http://user:pass@c2.evil.invalid:8443/path?a=1").domain == {
        "c2.evil.invalid"
    }
    assert extract_iocs("contact admin@sub.evil.invalid for help").domain == set()
