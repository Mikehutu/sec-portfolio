"""Offline tests for sec_portfolio.credmon (slice s11-credmon)."""

from __future__ import annotations

import hashlib
import inspect
import json
from pathlib import Path

import pytest

import sec_portfolio.credmon as credmon_pkg
from sec_portfolio.credmon import (
    CorpusRecord,
    IamKey,
    NonSyntheticCorpus,
    hash_secret,
    load_corpus,
    match,
    render,
)
from sec_portfolio.credmon import __main__ as credmon_cli
from sec_portfolio.credmon import matcher as credmon_matcher
from sec_portfolio.credmon import report as credmon_report
from sec_portfolio.credmon.__main__ import EXIT_ERROR, EXIT_MATCHES, main

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "creds"
CORPUS_PATH = FIXTURE_DIR / "synthetic_corpus.json"
INVENTORY_PATH = FIXTURE_DIR / "iam_inventory.json"
CANDIDATES_PATH = FIXTURE_DIR / "candidates.json"

PLANTED_CANDIDATE = "SYNTHETIC-TEST-CREDENTIAL-DO-NOT-USE-001"


def test_hashing_splits_five_char_prefix_and_constant_time_comparison() -> None:
    prefix, suffix = hash_secret(PLANTED_CANDIDATE)
    expected = hashlib.sha256(PLANTED_CANDIDATE.encode("utf-8")).hexdigest()
    assert len(prefix) == 5
    assert len(suffix) == 59
    assert prefix + suffix == expected
    assert "hmac.compare_digest" in inspect.getsource(credmon_matcher.match)


def test_one_match_on_committed_synthetic_fixtures() -> None:
    corpus = load_corpus(CORPUS_PATH)
    inventory = [IamKey(**item) for item in json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))]
    candidates = json.loads(CANDIDATES_PATH.read_text(encoding="utf-8"))

    report = match(inventory, corpus, candidates)
    assert report.checked == 3
    assert len(report.matches) == 1
    assert report.matches[0].key_id == "SYNTHETIC-KEY-001"
    assert report.matches[0].principal == "svc-build-bot"
    assert report.matches[0].record_id == "SYN-BREACH-001"

    rendered = render(report)
    assert "SYNTHETIC-KEY-001" in rendered
    assert "svc-build-bot" in rendered
    # Plaintext candidate must never appear in the rendered notification report.
    assert PLANTED_CANDIDATE not in rendered


def test_no_actions_and_no_reset_rotate_or_disable_callables() -> None:
    corpus = load_corpus(CORPUS_PATH)
    inventory = [IamKey(**item) for item in json.loads(INVENTORY_PATH.read_text(encoding="utf-8"))]
    candidates = json.loads(CANDIDATES_PATH.read_text(encoding="utf-8"))

    report = match(inventory, corpus, candidates)
    assert report.executed_actions == ()

    forbidden_tokens = ("reset", "rotate", "disable")
    for mod in (credmon_pkg, credmon_matcher, credmon_report, credmon_cli):
        for name, obj in vars(mod).items():
            if callable(obj):
                lowered = name.lower()
                for token in forbidden_tokens:
                    assert token not in lowered, f"forbidden callable {mod.__name__}.{name}"


def test_synthetic_only_enforced_by_loader_and_matcher(tmp_path: Path) -> None:
    prefix, suffix = hash_secret("SYNTHETIC-ANY")

    # Missing synthetic flag.
    missing_flag = tmp_path / "missing.json"
    missing_flag.write_text(
        json.dumps(
            [
                {
                    "id": "BAD-1",
                    "hash_prefix": prefix,
                    "hash_suffix": suffix,
                    "source": "unknown",
                    "first_seen": "2026-11-01T00:00:00Z",
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(NonSyntheticCorpus):
        load_corpus(missing_flag)

    # synthetic: false.
    false_flag = tmp_path / "false.json"
    false_flag.write_text(
        json.dumps(
            [
                {
                    "id": "BAD-2",
                    "synthetic": False,
                    "hash_prefix": prefix,
                    "hash_suffix": suffix,
                    "source": "unknown",
                    "first_seen": "2026-11-01T00:00:00Z",
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(NonSyntheticCorpus):
        load_corpus(false_flag)

    # Plaintext secret field present.
    plaintext_field = tmp_path / "plaintext.json"
    plaintext_field.write_text(
        json.dumps(
            [
                {
                    "id": "BAD-3",
                    "synthetic": True,
                    "secret": "should-never-exist",
                    "hash_prefix": prefix,
                    "hash_suffix": suffix,
                    "source": "synthetic",
                    "first_seen": "2026-11-01T00:00:00Z",
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(NonSyntheticCorpus):
        load_corpus(plaintext_field)

    # Direct matcher check also refuses synthetic=False records.
    bad_rec = CorpusRecord(
        id="BAD-4",
        synthetic=False,
        hash_prefix=prefix,
        hash_suffix=suffix,
        source="x",
        first_seen="2026-11-01T00:00:00Z",
    )
    with pytest.raises(NonSyntheticCorpus):
        match([IamKey("K1", "u", "2026-01-01")], [bad_rec], ["SYNTHETIC-ANY"])


def test_cli_runs_on_synthetic_fixtures_and_rejects_bad_corpus(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = main(
        [
            "--corpus",
            str(CORPUS_PATH),
            "--inventory",
            str(INVENTORY_PATH),
            "--candidates",
            str(CANDIDATES_PATH),
            "--json",
        ]
    )
    assert rc == EXIT_MATCHES
    out = json.loads(capsys.readouterr().out)
    assert len(out["matches"]) == 1
    assert out["executed_actions"] == []

    bad = tmp_path / "bad.json"
    bad.write_text('[{"id": "x", "synthetic": false}]', encoding="utf-8")
    assert (
        main(
            [
                "--corpus",
                str(bad),
                "--inventory",
                str(INVENTORY_PATH),
                "--candidates",
                str(CANDIDATES_PATH),
            ]
        )
        == EXIT_ERROR
    )
