"""Regenerate the committed seed corpus for the fuzz slice, deterministically.

The seeds are valid frames for the synthetic target in ``sec_portfolio.fuzz.target``:
magic ``FZ``, a declared length, that many payload bytes and a trailing checksum
(``sum(payload) & 0xFF``). None of them triggers the seeded boundary bug; they are the
starting corpus the mutator grows from.

    python3 tests/fixtures/fuzz/make_seeds.py
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def frame(payload: bytes) -> bytes:
    return b"FZ" + bytes([len(payload)]) + payload + bytes([sum(payload) & 0xFF])


SEEDS = (frame(b"hello"), frame(b"abc"), frame(b""))


def main() -> int:
    for index, seed in enumerate(SEEDS):
        (HERE / f"seed_{index:02d}.bin").write_bytes(seed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
