"""Code audit: an AST-based audit of AI-generated Python.

Every import is classified as ``stdlib``, ``declared``, ``allowlisted`` or
``hallucinated``, named dangerous constructs are reported with a rule ID and a
line number, and the result can be rendered as a CycloneDX-shaped AI-SBOM that
records the trust decision per component.

    python -m sec_portfolio.codeaudit path/to/module.py --declared pydantic

The audit is offline: a ``hallucinated`` classification means "not declared or
allowlisted here", never "does not exist". Contract and limits:
src/sec_portfolio/codeaudit/README.md.
"""

from __future__ import annotations

from .astscan import (
    ALLOWLISTED,
    CLASSIFICATIONS,
    DANGEROUS_CALL,
    DECLARED,
    HALLUCINATED,
    HALLUCINATED_DEP,
    PICKLE_LOAD,
    SHELL_TRUE,
    STDLIB,
    UNSAFE_YAML,
    AuditReport,
    Finding,
    ImportRecord,
    audit_source,
)
from .sbom import to_cyclonedx

__all__ = [
    "ALLOWLISTED",
    "CLASSIFICATIONS",
    "DANGEROUS_CALL",
    "DECLARED",
    "HALLUCINATED",
    "HALLUCINATED_DEP",
    "PICKLE_LOAD",
    "SHELL_TRUE",
    "STDLIB",
    "UNSAFE_YAML",
    "AuditReport",
    "Finding",
    "ImportRecord",
    "audit_source",
    "to_cyclonedx",
]
