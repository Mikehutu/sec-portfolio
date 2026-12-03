"""Black-box mutation engine, crash oracle and ``ddmin`` minimiser.

There is no coverage feedback here: the stage list is documented, not driven by an edge map.
``flip``, ``interesting``, ``arithmetic`` and ``splice`` follow the AFL/AFL++ mutation
vocabulary; ``llm`` is an optional extra source that proposes inputs from a model. The
deterministic stages alone must find the bundled target's seeded bug, so the test suite never
depends on model quality.
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from ..llm import Provider
from .target import FRAME, Crash, parse

STAGES = ("flip", "interesting", "arithmetic", "splice")
SEED_STAGE = "seed"
LLM_STAGE = "llm"

# AFL/AFL++ deterministic-stage vocabulary: boundary values per write width.
INTERESTING = {
    1: (
        0,
        1,
        2,
        3,
        4,
        7,
        8,
        9,
        10,
        15,
        16,
        23,
        24,
        31,
        32,
        33,
        63,
        64,
        65,
        127,
        128,
        129,
        191,
        192,
        254,
        255,
    ),
    2: (0, 1, 0x7FFF, 0x8000, 0xFFFF),
    4: (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF),
}

# AFL arithmetic stage: small +/- deltas applied to a byte.
ARITHMETIC_DELTAS = tuple(range(-35, 0)) + tuple(range(1, 36))

# The committed corpus in tests/fixtures/fuzz/: valid frames, none of which crashes.
DEFAULT_SEEDS = (b"FZ\x05hello\x14", b"FZ\x03abc\x26", b"FZ\x00\x00")

LLM_PROMPT = (
    "You are a black-box fuzzing assistant for a synthetic frame decoder. "
    "Reply with exactly one JSON string and nothing else. Each character of that string is "
    "one byte of the input (latin-1), so the string can encode any byte. "
    "The decoder accepts b'FZ' + a one-byte declared length + payload + checksum. "
    "Propose a minimal input that stresses the declared-length boundary."
)


@dataclass
class CrashRecord:
    """One crashing input. Identical inputs are recorded once, at their first iteration."""

    data: bytes
    iteration: int
    stage: str


@dataclass
class FuzzRun:
    """Outcome of one :func:`fuzz` run."""

    crashes: list[CrashRecord] = field(default_factory=list)
    iterations: int = 0
    llm_proposals: int = 0
    llm_parse_failures: int = 0
    invalid_inputs: int = 0


def crashes(data: bytes) -> bool:
    """Crash oracle: true only for the target's typed :class:`Crash`."""
    try:
        parse(data)
    except Crash:
        return True
    except ValueError:
        return False
    return False


def mutate(seed: bytes, rng: random.Random, stage: str) -> bytes:
    """Apply one mutation stage to ``seed`` and return the mutated bytes."""
    if stage not in STAGES:
        raise ValueError(f"unknown stage {stage!r}; expected one of {STAGES}")
    if not seed:
        raise ValueError("cannot mutate an empty seed")
    data = bytearray(seed)
    if stage == "flip":
        offset = rng.randrange(len(data))
        data[offset] ^= 1 << rng.randrange(8)
    elif stage == "interesting":
        width = rng.choice([w for w in (1, 2, 4) if w <= len(data)])
        offset = rng.randrange(len(data) - width + 1)
        value = rng.choice(INTERESTING[width])
        data[offset : offset + width] = value.to_bytes(width, "little")
    elif stage == "arithmetic":
        offset = rng.randrange(len(data))
        delta = rng.choice(ARITHMETIC_DELTAS)
        data[offset] = (data[offset] + delta) & 0xFF
    else:  # splice: copy one chunk of the seed into another position
        start = rng.randrange(len(data))
        end = rng.randrange(start + 1, len(data) + 1)
        chunk = bytes(data[start:end])
        insert_at = rng.randrange(len(data) + 1)
        data[insert_at:insert_at] = chunk
    return bytes(data)


def fuzz(
    seeds: Sequence[bytes],
    max_iters: int,
    provider: Provider | None = None,
    rng: random.Random | None = None,
) -> FuzzRun:
    """Run the black-box mutator over ``seeds`` for ``max_iters`` iterations.

    ``iterations`` counts loop iterations: the seeds are executed first (stage ``seed``), then
    one mutation per iteration, cycling through :data:`STAGES` for equal energy. With a
    ``provider`` attached, each iteration also executes one parsed proposal (stage ``llm``); a
    malformed or failing response is counted in ``llm_parse_failures`` and dropped, never
    retried. A ``ValueError`` from the target is ordinary invalid input, not a crash.
    """
    if not seeds:
        raise ValueError("at least one seed is required")
    if any(not seed for seed in seeds):
        raise ValueError("seeds must be non-empty bytes")
    if max_iters < 0:
        raise ValueError("max_iters must be non-negative")
    rng = random.Random() if rng is None else rng
    run = FuzzRun(iterations=max_iters)
    seen: set[bytes] = set()
    for iteration in range(max_iters):
        if iteration < len(seeds):
            candidates = [(seeds[iteration], SEED_STAGE)]
        else:
            stage = STAGES[(iteration - len(seeds)) % len(STAGES)]
            candidates = [(mutate(seeds[iteration % len(seeds)], rng, stage), stage)]
        if provider is not None:
            proposal = _llm_proposal(provider, run)
            if proposal is not None:
                candidates.append((proposal, LLM_STAGE))
        for data, stage in candidates:
            _execute(data, iteration, stage, run, seen)
    return run


def _execute(data: bytes, iteration: int, stage: str, run: FuzzRun, seen: set[bytes]) -> None:
    try:
        parse(data)
    except Crash:
        if data not in seen:
            seen.add(data)
            run.crashes.append(CrashRecord(data=data, iteration=iteration, stage=stage))
    except ValueError:
        run.invalid_inputs += 1


def _llm_proposal(provider: Provider, run: FuzzRun) -> bytes | None:
    messages = [
        {"role": "system", "content": LLM_PROMPT},
        {"role": "user", "content": f"Boundary: declared length >= {FRAME} bytes."},
    ]
    try:
        reply = provider.complete(messages, temperature=0.0)
    except Exception:  # noqa: BLE001 - provider boundary must degrade cleanly
        run.llm_parse_failures += 1
        return None
    if not isinstance(reply, str):
        run.llm_parse_failures += 1
        return None
    try:
        value = json.loads(reply)
    except json.JSONDecodeError:
        run.llm_parse_failures += 1
        return None
    if not isinstance(value, str):
        run.llm_parse_failures += 1
        return None
    try:
        proposal = value.encode("latin-1")
    except UnicodeEncodeError:
        run.llm_parse_failures += 1
        return None
    run.llm_proposals += 1
    return proposal


def ddmin(data: bytes, still_crashes: Callable[[bytes], bool]) -> bytes:
    """Reduce ``data`` to a 1-minimal crashing input (Zeller's ``ddmin``).

    The caller must pass an input the oracle accepts; a non-crashing input is returned
    unchanged. The result is 1-minimal: removing any single remaining byte stops the crash.
    """
    if not still_crashes(data):
        return data
    granularity = 2
    while len(data) >= 2:
        reduced = False
        for start, end in _chunk_bounds(len(data), granularity):
            candidate = data[:start] + data[end:]
            if candidate and still_crashes(candidate):
                data = candidate
                granularity = max(granularity - 1, 2)
                reduced = True
                break
        if reduced:
            continue
        if granularity >= len(data):
            break
        granularity = min(granularity * 2, len(data))
    return _drop_single_bytes(data, still_crashes)


def _chunk_bounds(length: int, granularity: int) -> list[tuple[int, int]]:
    """Split ``[0, length)`` into ``granularity`` contiguous, near-equal chunks."""
    granularity = min(granularity, length)
    base, extra = divmod(length, granularity)
    bounds = []
    start = 0
    for index in range(granularity):
        size = base + (1 if index < extra else 0)
        bounds.append((start, start + size))
        start += size
    return bounds


def _drop_single_bytes(data: bytes, still_crashes: Callable[[bytes], bool]) -> bytes:
    """Enforce the 1-minimal postcondition: no single byte can be removed."""
    changed = True
    while changed and len(data) > 1:
        changed = False
        for offset in range(len(data)):
            candidate = data[:offset] + data[offset + 1 :]
            if still_crashes(candidate):
                data = candidate
                changed = True
                break
    if len(data) == 1 and still_crashes(b""):
        return b""
    return data
