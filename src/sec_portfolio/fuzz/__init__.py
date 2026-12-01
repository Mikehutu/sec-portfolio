"""Mutation fuzzer: black-box stage-based mutator, crash oracle and ``ddmin`` minimiser.

The deterministic stages find the bundled target's seeded boundary bug without a model; an
optional provider adds LLM-proposed edge cases. There is no coverage instrumentation, so this
is a black-box mutator, not a coverage-guided fuzzer.

    python -m sec_portfolio.fuzz --iterations 5000
"""

from __future__ import annotations

from .engine import (
    DEFAULT_SEEDS,
    LLM_STAGE,
    SEED_STAGE,
    STAGES,
    CrashRecord,
    FuzzRun,
    crashes,
    ddmin,
    fuzz,
    mutate,
)
from .target import FRAME, MAGIC, Crash, Result, parse

__all__ = [
    "DEFAULT_SEEDS",
    "FRAME",
    "LLM_STAGE",
    "MAGIC",
    "SEED_STAGE",
    "STAGES",
    "Crash",
    "CrashRecord",
    "FuzzRun",
    "Result",
    "crashes",
    "ddmin",
    "fuzz",
    "mutate",
    "parse",
]
