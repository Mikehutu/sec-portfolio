"""MCP guard: a deny-by-default JSON-RPC 2.0 proxy in front of an MCP server.

The proxy owns the policy decision, not the tool execution: it validates the tool
allowlist, the argument schema, the description hash pin and the escalation rules
before it forwards anything, and it appends exactly one audit record per call.

Workspace containment is decided on the path a value *names*, not on its literal
characters: percent-encoded spellings are decoded (bounded) and ``\\`` is treated
as a separator, so an encoded or backslash traversal cannot slip past the rule.

    python -m sec_portfolio.mcpguard --policy policy.json --tools tools.json \\
        --requests requests.jsonl --audit audit.jsonl

Contract, reason codes and limits: src/sec_portfolio/mcpguard/README.md.
"""

from __future__ import annotations

from .policy import (
    ALLOW,
    DENY,
    SECRETS_GRANT,
    UNIDENTIFIED,
    Policy,
    PolicyDenied,
    PolicyRegistry,
    ReasonCode,
    canonical_arg_hash,
    canonical_tool_hash,
    check_escalation,
    validate_arguments,
)
from .proxy import FileTransport, MCPGuard, ToolCallParams

__all__ = [
    "ALLOW",
    "DENY",
    "SECRETS_GRANT",
    "UNIDENTIFIED",
    "FileTransport",
    "MCPGuard",
    "Policy",
    "PolicyDenied",
    "PolicyRegistry",
    "ReasonCode",
    "ToolCallParams",
    "canonical_arg_hash",
    "canonical_tool_hash",
    "check_escalation",
    "validate_arguments",
]
