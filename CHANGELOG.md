# Changelog

## Unreleased — s04-mcp-guard (security remediation)

### Fixed

- `PRIV_ESCALATION` bypass through URI spelling: the workspace-boundary rule now normalises
  every RFC 8089 `file:` form (`file:/x`, `file:///x`, `file://localhost/x`, `file://host/x`,
  `file:///C:/...`) to the path it names before the containment check. Previously any value
  containing `://` was skipped entirely, so `file:///etc/passwd` reached an allowed fetch
  tool unexamined.
- Denied calls could escape `handle` and write zero audit records: an embedded NUL byte
  (`ValueError` from `resolve()`), or arguments nested beyond the interpreter recursion limit
  (`RecursionError` in `_walk`/`_validate`/canonical JSON), now deny `SCHEMA_INVALID` with
  exactly one record. `canonical_arg_hash` falls back to a fixed sentinel instead of raising.
  An unhashable upstream tool definition is `DESCRIPTION_DRIFT`.
- Credential rule widened from argument key names `secret|token|password|key` to also cover
  `passwd`, `credential`, `cookie`, `authorization`, `bearer`, `auth`, `x-auth`/`x_auth`.
- The CLI no longer defaults a missing identity to `"anonymous"`. An unnamed entry is the
  reserved identity `<unidentified>`, which `PolicyRegistry` refuses to register, so it is
  denied `TOOL_NOT_ALLOWED` even if an `anonymous` policy exists.
- Escalation error `detail` no longer echoes the offending argument value or the workspace
  root back to the agent.
- Audit log is opened `O_APPEND | O_NOFOLLOW` with mode `0600`: owner-only, and a symlink
  planted at the audit path is refused rather than followed.
- Tests: 28 remediation cases (file-URI spellings, NUL byte, deep nesting, credential keys,
  identity defaulting, detail reflection, audit permissions and symlink refusal).

## Unreleased — s04-mcp-guard

### Added

- `sec_portfolio.mcpguard`: deny-by-default JSON-RPC 2.0 proxy between an agent and an MCP
  server. `Policy(identity, allowed_tools, workspace_root, pinned)` plus a `PolicyRegistry`
  where an unknown identity is denied, never defaulted.
- `MCPGuard.handle(request, identity)` returns a JSON-RPC 2.0 response with `id` preserved;
  `tools/call` and `tools/list` are the only proxied methods.
- Argument enforcement: `ToolCallParams` (Pydantic, `extra="forbid"`) and a JSON Schema
  subset check (`type`, `enum`, `properties`, `required`, `additionalProperties`, `items`)
  with undeclared keys rejected unless the schema allows them.
- Privilege-escalation rules: a path argument resolving outside `workspace_root`, a shell
  interpreter or `command`-style argument key, and a `secret`/`token`/`password`/`key`
  argument for a tool without the `secrets:read` grant (declared as an allowlist entry).
- Description-hash pinning: the tool definition (name + description + input schema) is
  hashed canonically and compared against the pin on every call; drift, including an
  unpinned tool, is denied with `DESCRIPTION_DRIFT`. `tools/list` is filtered to allowed,
  pinned tools and refused entirely if an allowed tool drifted.
- Audit: exactly one appended JSONL record per handled request with `ts`, `identity`,
  `server`, `tool`, `decision`, `reason` (closed enum `SCHEMA_INVALID`, `TOOL_NOT_ALLOWED`,
  `PRIV_ESCALATION`, `DESCRIPTION_DRIFT`, `UPSTREAM_ERROR`) and `arg_hash`.
- CLI `python -m sec_portfolio.mcpguard --policy --tools --requests --audit` replays a
  JSONL request corpus through the policy; a call that passes every check is audited
  `UPSTREAM_ERROR` because the dry run attaches no live server.
- Synthetic fixtures `tests/fixtures/mcp/tools.json` and `requests.jsonl`; the escalation
  fixture is denied with exactly one `PRIV_ESCALATION` record.

## Unreleased — s01-log-triage

### Added

- `sec_portfolio.logtriage`: JSONL ingest with typed records and `LogParseError` naming the
  offending field.
- Deterministic C2 beacon detector: coefficient-of-variation over inter-arrival times, gated
  on `min_hits=6` / `max_cv=0.25`, emitting a composite score in `[0, 1]`.
- Optional model stage: one bounded batch of residual rare-process candidates, with
  unparseable model output recorded as `errors`.
- Deduplication and noise budget with an always-reported `suppressed` count.
- CLI `python -m sec_portfolio.logtriage --input PATH --out PATH` (`--noise-budget`,
  `--live`), exit 0 clean, 1 on report errors, 2 on unreadable input.
- Declared degraded mode (`provider_mode: unavailable`, `degraded: true`) when no provider
  is injected or the provider fails.
- Synthetic fixtures: `beacon_day.jsonl` (one planted 60 s beacon, every fire time within
  2 s of the grid and every inter-arrival within 60 +/- 2 s) and `benign_day.jsonl`
  (irregular traffic), regenerable via `tests/fixtures/make_fixtures.py`. The jitter bound
  is enforced by `test_fixture_beacon_jitter_stays_within_two_seconds`.
- Source size: the plan's 300-line ceiling is met by `core.py` (288 physical lines, 250
  non-blank); the counting convention ("the module" = `core.py`) is declared in the package
  README and enforced by `test_core_module_source_stays_under_300_lines`.
