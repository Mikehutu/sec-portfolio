# Slice Plan: s04-mcp-guard

## Goal

Ship the `mcpguard` package: a deny-by-default JSON-RPC proxy between an agent and an MCP
server that enforces tool allowlists, Pydantic argument schemas, description-hash pinning, and
privilege-escalation rules, writing one audit record per call.

## Target files

- src/sec_portfolio/mcpguard/__init__.py
- src/sec_portfolio/mcpguard/README.md
- src/sec_portfolio/mcpguard/__main__.py
- src/sec_portfolio/mcpguard/policy.py
- src/sec_portfolio/mcpguard/proxy.py
- tests/test_mcp_guard.py
- tests/fixtures/mcp/

## Research basis

See docs/research/s04-mcp-guard.md. Attack classes and controls come from the Invariant tool
poisoning disclosure, the MCP-Scan guardrails proxy, the MCP JSON-RPC specification, the OWASP
MCP cheat sheet, and Microsoft's rug-pull write-up.

## Contract

- `Policy(identity: str, allowed_tools: set[str], workspace_root: Path, pinned: dict[str, str])`.
- `PolicyRegistry` maps identity to `Policy`; an unknown identity is denied, never defaulted.
- `MCPGuard(registry, audit_path)` exposes `handle(request: dict, identity: str) -> dict`,
  returning a JSON-RPC 2.0 response with `id` preserved.
- `ToolCallParams` is a Pydantic model with `name: str`, `arguments: dict`, `extra="forbid"`.
- Reason codes are a closed enum: `SCHEMA_INVALID`, `TOOL_NOT_ALLOWED`, `PRIV_ESCALATION`,
  `DESCRIPTION_DRIFT`, `UPSTREAM_ERROR`.
- Escalation rules: an argument path resolving outside `workspace_root`; a shell tool name in
  the arguments; an argument key matching `secret|token|password|key` for a tool not granted
  `secrets:read`.
- Audit: one JSONL record per call with `ts`, `identity`, `server`, `tool`, `decision`,
  `reason`, `arg_hash`.
- `tools/list` responses are filtered to allowed tools and their pinned descriptions.

## Success Criteria

- AC1: a call with an undeclared argument is denied with `SCHEMA_INVALID`.
  Check: `pytest -q tests/test_mcp_guard.py -k schema`
- AC2: a call whose path argument escapes the workspace is denied, and the audit log contains
  exactly one record with `decision=DENY` and `reason=PRIV_ESCALATION`.
  Check: `pytest -q tests/test_mcp_guard.py -k escalation`
- AC3: a tool whose description hash changed is denied with `DESCRIPTION_DRIFT`.
  Check: `pytest -q tests/test_mcp_guard.py -k drift`
- AC4: an allowed call is forwarded and audited with `decision=ALLOW`.
  Check: `pytest -q tests/test_mcp_guard.py -k allowed`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_mcp_guard.py`

## Constraints

- No network, no spawned MCP server. The upstream is a fake transport in the test.
- Pydantic only; no MCP SDK dependency.
- Deny by default: a missing allowlist entry is `TOOL_NOT_ALLOWED`, not a pass.
- Audit records are appended, never rewritten.

## Out of scope

- Full MCP transport support, OAuth for MCP servers, semantic prompt-injection detection inside
  descriptions beyond hash pinning and summary filtering.
