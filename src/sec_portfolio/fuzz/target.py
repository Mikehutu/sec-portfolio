"""Synthetic frame decoder: the bundled target of the black-box mutation fuzzer.

The frame layout is::

    b"FZ" | declared length (1 byte) | payload (declared length bytes) | checksum (1 byte)

A short body is zero-padded to ``FRAME`` bytes, which is how a fixed-size frame reader
tolerates a truncated tail. The one seeded boundary bug: the body length is bounded but the
*declared* length is never bounded, so any declared length at or above ``FRAME`` reads the
checksum one past the padded buffer. That read is reported as :class:`Crash`; every ordinary
malformed frame is a :class:`ValueError`.
"""

from __future__ import annotations

from dataclasses import dataclass

MAGIC = b"FZ"
FRAME = 16


class Crash(Exception):
    """The seeded boundary bug fired. The crash oracle records this and nothing else."""


@dataclass(frozen=True)
class Result:
    """A frame that parsed and verified."""

    length: int
    payload: bytes
    checksum: int


def parse(data: bytes) -> Result:
    """Parse one frame.

    Raises :class:`Crash` on the seeded boundary bug (``declared length >= FRAME``) and
    :class:`ValueError` on any ordinary malformed frame.
    """
    if len(data) < 3:
        raise ValueError("frame shorter than the 3-byte header")
    if data[:2] != MAGIC:
        raise ValueError("bad magic")
    length = data[2]
    body = data[3:]
    if len(body) > FRAME:
        raise ValueError(f"frame body exceeds {FRAME} bytes")
    padded = body + b"\x00" * (FRAME - len(body))
    payload = padded[:length]
    try:
        checksum = padded[length]
    except IndexError as exc:
        raise Crash(
            f"checksum read at offset {length} is past the {FRAME}-byte frame: "
            "the declared length is unbounded"
        ) from exc
    if checksum != (sum(payload) & 0xFF):
        raise ValueError("checksum mismatch")
    return Result(length=length, payload=payload, checksum=checksum)
