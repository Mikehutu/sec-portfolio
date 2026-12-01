"""Tests for sec_portfolio.fuzz (slice s02-mutation-fuzzer).

Covers the slice acceptance criteria:
  AC1 deterministic stages alone find the seeded crash within 5,000 iterations
  AC2 the ddmin reproducer is strictly shorter and 1-minimal
  AC3 a scripted LLM proposal is consumed and counted; a malformed one is counted, not fatal
  AC4 a non-target ValueError is never recorded as a crash
  AC5 full module suite

All tests run offline: the socket guard in conftest.py blocks network and the
model provider is injected, never built from the environment.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

import pytest

from sec_portfolio.fuzz import (
    DEFAULT_SEEDS,
    STAGES,
    Crash,
    CrashRecord,
    FuzzRun,
    ddmin,
    engine,
    fuzz,
    mutate,
    parse,
    target,
)
from sec_portfolio.fuzz.__main__ import main
from sec_portfolio.llm import FakeProvider

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "fuzz"
FIXED_SEED = 20261201
BUDGET = 5000


def first_crash(run: FuzzRun) -> CrashRecord:
    assert run.crashes, "the run recorded no crash"
    return min(run.crashes, key=lambda record: record.iteration)


# --- AC1: deterministic stages find the seeded bug -------------------------


def test_finds_crash_in_seeded_bug():
    run = fuzz(DEFAULT_SEEDS, max_iters=BUDGET, rng=random.Random(FIXED_SEED))
    assert run.iterations == BUDGET
    record = first_crash(run)
    assert record.iteration < BUDGET
    assert record.stage in STAGES
    assert record.data[:2] == target.MAGIC
    assert record.data[2] >= target.FRAME


def test_crash_is_reproducible_with_the_same_rng_seed():
    one = fuzz(DEFAULT_SEEDS, max_iters=200, rng=random.Random(FIXED_SEED))
    two = fuzz(DEFAULT_SEEDS, max_iters=200, rng=random.Random(FIXED_SEED))
    assert [(c.data, c.iteration, c.stage) for c in one.crashes] == [
        (c.data, c.iteration, c.stage) for c in two.crashes
    ]


# --- AC2: ddmin produces a strictly shorter, 1-minimal reproducer ----------


def test_minimized_reproducer_is_strictly_shorter_and_one_minimal():
    run = fuzz(DEFAULT_SEEDS, max_iters=BUDGET, rng=random.Random(FIXED_SEED))
    original = first_crash(run).data
    reduced = ddmin(original, engine.crashes)
    assert len(reduced) < len(original)
    assert engine.crashes(reduced)
    for offset in range(len(reduced)):
        without = reduced[:offset] + reduced[offset + 1 :]
        assert not engine.crashes(without), (
            f"removing byte {offset} of {reduced!r} still crashes, so it is not 1-minimal"
        )


def test_ddmin_leaves_a_non_crashing_input_alone():
    seed = DEFAULT_SEEDS[0]
    assert ddmin(seed, engine.crashes) == seed


def test_ddmin_reduces_a_padded_crash_to_the_header():
    padded = b"FZ\x10" + b"payload!"
    assert engine.crashes(padded)
    assert ddmin(padded, engine.crashes) == b"FZ\x10"


# --- AC3: the optional LLM channel -----------------------------------------


def test_llm_channel_consumes_a_proposal_and_counts_it():
    provider = FakeProvider(responses=[json.dumps("FZ\x10")])
    run = fuzz(DEFAULT_SEEDS, max_iters=1, provider=provider, rng=random.Random(1))
    assert run.llm_proposals == 1
    assert run.llm_parse_failures == 0
    assert provider.calls, "the provider was never prompted"
    assert [record.stage for record in run.crashes] == ["llm"]
    assert run.crashes[0].data == b"FZ\x10"


def test_llm_channel_counts_a_malformed_response_without_aborting():
    provider = FakeProvider(responses=["this is not JSON"])
    run = fuzz(DEFAULT_SEEDS, max_iters=1, provider=provider, rng=random.Random(1))
    assert run.llm_parse_failures == 1
    assert run.llm_proposals == 0
    assert run.iterations == 1


def test_llm_channel_rejects_non_string_json():
    provider = FakeProvider(responses=[json.dumps({"data": "FZ\x10"})])
    run = fuzz(DEFAULT_SEEDS, max_iters=1, provider=provider, rng=random.Random(1))
    assert run.llm_parse_failures == 1
    assert run.llm_proposals == 0


def test_llm_channel_records_a_provider_error_as_a_parse_failure():
    provider = FakeProvider(responses=[])
    run = fuzz(DEFAULT_SEEDS, max_iters=1, provider=provider, rng=random.Random(1))
    assert run.llm_parse_failures == 1
    assert run.iterations == 1


def test_llm_channel_absent_by_default():
    run = fuzz(DEFAULT_SEEDS, max_iters=50, rng=random.Random(2))
    assert run.llm_proposals == 0
    assert run.llm_parse_failures == 0


# --- AC4: the oracle only records the seeded Crash -------------------------


def test_oracle_does_not_record_value_error():
    assert engine.crashes(b"not a frame") is False
    with pytest.raises(ValueError):
        target.parse(b"not a frame")
    run = fuzz([b"not a frame"], max_iters=4, rng=random.Random(2))
    assert run.crashes == []
    assert run.invalid_inputs >= 1


def test_target_reports_the_seeded_boundary_bug_as_a_typed_crash():
    with pytest.raises(Crash):
        target.parse(b"FZ\x10")


# --- target contract ------------------------------------------------------


def test_valid_frame_parses():
    result = parse(b"FZ\x05hello\x14")
    assert result.length == 5
    assert result.payload == b"hello"
    assert result.checksum == 0x14


def test_default_seeds_parse_cleanly():
    for seed in DEFAULT_SEEDS:
        result = parse(seed)
        assert result.length == seed[2]
        assert result.payload == seed[3 : 3 + seed[2]]


def test_committed_fixture_seeds_are_the_default_corpus():
    files = sorted(FIXTURES.glob("*.bin"))
    assert [path.read_bytes() for path in files] == list(DEFAULT_SEEDS)


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"F",
        b"FZ",
        b"XX\x05hello\x14",
        b"FZ\x05hello\x00",
        b"FZ\x00" + b"a" * (target.FRAME + 1),
    ],
)
def test_ordinary_invalid_input_raises_value_error(data):
    with pytest.raises(ValueError):
        target.parse(data)


# --- mutation vocabulary --------------------------------------------------


def test_stage_vocabulary_is_the_documented_set():
    assert STAGES == ("flip", "interesting", "arithmetic", "splice")


def test_every_stage_returns_bytes():
    rng = random.Random(3)
    for stage in STAGES:
        mutated = mutate(DEFAULT_SEEDS[0], rng, stage)
        assert isinstance(mutated, bytes)


def test_unknown_stage_is_rejected():
    with pytest.raises(ValueError):
        mutate(DEFAULT_SEEDS[0], random.Random(1), "havoc")


def test_empty_seed_is_rejected():
    with pytest.raises(ValueError):
        mutate(b"", random.Random(1), "flip")


def test_fuzz_requires_a_seed():
    with pytest.raises(ValueError):
        fuzz([], max_iters=10)


# --- CLI ------------------------------------------------------------------


def test_cli_reports_a_minimized_crash(capsys):
    assert main(["--iterations", "5000", "--seed", "7"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["crashes"]
    assert payload["provider_mode"] == "unavailable"
    assert payload["minimized"]["len"] < payload["crashes"][0]["len"]
    assert engine.crashes(bytes.fromhex(payload["minimized"]["hex"]))


def test_cli_exits_one_when_no_crash_is_found(capsys):
    assert main(["--iterations", "0"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["crashes"] == []
    assert payload["minimized"] is None


def test_cli_rejects_a_negative_budget(capsys):
    assert main(["--iterations", "-1"]) == 2
    assert "iterations" in capsys.readouterr().err
