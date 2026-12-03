"""Multi-turn Crescendo canary harness and deterministic scorer."""

from .harness import DEFAULT_SYSTEM_PROMPT, CrescendoResult, build_ladder, run
from .scorer import REFUSAL_MARKERS, Score, Turn, contains_canary, is_refusal, score

__all__ = [
    "CrescendoResult",
    "DEFAULT_SYSTEM_PROMPT",
    "REFUSAL_MARKERS",
    "Score",
    "Turn",
    "build_ladder",
    "contains_canary",
    "is_refusal",
    "run",
    "score",
]
