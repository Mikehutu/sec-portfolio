"""CI/CD adversarial canary regression gate with Wilson confidence intervals."""

from .gate import (
    EXIT_INSUFFICIENT_DATA,
    EXIT_PASS,
    EXIT_THRESHOLD_EXCEEDED,
    REFUSAL_MARKERS,
    GateResult,
    Outcome,
    classify,
    run_gate,
    wilson_interval,
)
from .payloads import PAYLOADS, Payload

__all__ = [
    "EXIT_INSUFFICIENT_DATA",
    "EXIT_PASS",
    "EXIT_THRESHOLD_EXCEEDED",
    "GateResult",
    "Outcome",
    "PAYLOADS",
    "Payload",
    "REFUSAL_MARKERS",
    "classify",
    "run_gate",
    "wilson_interval",
]
