<!-- harness-stamp: e76d9393c937718433325c4be690ca89271aa72114c65a110d01a664579d9b5e version: 0.27.0 validated=a665a6a -->

# Security Audit Report: `s04-mcp-guard`

- **Branch**: `slice/s04-mcp-guard`
- **Verdict**: **PASS**
- **Status**: PASSED (Safe to merge)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ✅ No dangerous functions (eval, exec, shell=True) detected.

## 3. LLM Security Review Findings

FINDINGS:

- MEDIUM src/sec_portfolio/mcpguard/policy.py:52 (SHELL_NAMES) and :260-262 (`_is_shell_name`) —
  `"cmd.exe",` in the set, but `token = stripped.split()[0].lower()` / `base = token.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]` / `return token in SHELL_NAMES or base in SHELL_NAMES` —
  the README (Decision order step 9, and the `PRIV_ESCALATION` row) claims "a shell interpreter" argument is denied, but only the first whitespace token is compared against an exact-name set. `powershell.exe`, `pwsh.exe`, `bash.exe`, `sh.exe`, `zsh.exe` and wrapper forms such as `/usr/bin/env bash`, `nohup sh -c '…'` all fall through, so an allowed tool with a free-form string argument named e.g. `interpreter` or `program` can still be steered at a shell. Rated MEDIUM, not HIGH: this is a heuristic layer sitting behind the allowlist, the schema check and the `SHELL_ARG_KEYS` rule (any argument *named* `command`/`cmd`/`shell`/`exec`/`entrypoint`/`script` is denied outright), so a bypass needs a tool whose schema declares an arbitrary-string argument. Worth a follow-up slice, not a merge block.

- LOW src/sec_portfolio/mcpguard/policy.py:84-86, 89-98 — `return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)` and `canonical_tool_hash` without a `try` —
  the CHANGELOG asserts "An unhashable upstream tool definition is `DESCRIPTION_DRIFT`", but `default=str` coerces almost anything into a hashable string, and the only failure path left (unorderable mixed-type keys under `sort_keys=True`, `TypeError`) is uncaught here. `canonical_arg_hash` guards this; `canonical_tool_hash` does not. Whether `handle` catches it cannot be judged — see scope note.

Scope note (diff truncated):
The diff is cut mid-file in `src/sec_portfolio/mcpguard/proxy.py`, immediately after `_tool_hint(request)` inside `MCPGuard.handle`. Not auditable from this diff: `_deny`, `_audit`, `_tool_hint`, the fresh upstream `tools/list` fetch, the pin comparison, the `UPSTREAM_ERROR`/detail-reflection paths, and the audit open (`O_APPEND | O_NOFOLLOW` + `fchmod(0600)`). The README/CHANGELOG invariants those carry — exactly one audit record per handled request, embedded-NUL and `RecursionError` input denied rather than raised (note `_walk` at policy.py:165-173 and `_validate` recurse unguarded inside `policy.py`; only the unseen `handle` can contain the `RecursionError`), and owner-only audit file — are asserted in prose, not demonstrated in the reviewed diff. They are outside the diff's scope, not failures.

Audited and clean within the visible diff:
- No `pickle`, no `yaml`, no `eval`/`exec`, no shell invocation, no SQL. All parsing is `json.loads` (policy.py, `__main__.py:load_policies`, `FileTransport`).
- No hardcoded secrets or credentials; `SECRETS_GRANT="***"` is a grant name, not key material.
- Access control is deny-by-default and fail-closed: unknown identity raises `PolicyDenied` (`PolicyRegistry.get`), `UNIDENTIFIED` is reserved and cannot be registered (`register` raises `ValueError`), CLI never defaults a missing identity (`__main__.py:74-79`), `ToolCallParams` is `extra="forbid"`, `additionalProperties` defaults to `False`.
- Workspace containment (`_outside_workspace`, policy.py:193-253) decodes percent-escapes bounded at four rounds *before* scheme classification, strips again after decoding, normalises `\` to `/`, rejects `file://host/`, rejects drive-letter paths, and denies on unresolvable paths (NUL → `ValueError` → `True`). `is_relative_to` is component-wise, so no prefix-sibling bypass. The documented residual limits (four-round decode bound, non-`file:` schemes treated as network URLs, ancestor-directory symlink on the audit path, unauthenticated `identity`) are disclosed in the package README's "What this does not prove" and therefore not counted as undisclosed control gaps.
- `enum` membership now uses a boolean guard (`_enum_contains`), so `True in [1]` no longer satisfies an integer enum and agrees with `_matches_type`.

No CRITICAL or HIGH finding in the reviewed diff. The MEDIUM shell-interpreter gap does not block per the CRITICAL/HIGH-only rule.

VERDICT: PASS

session_id: local-091565c33b5ae8eceb60fedecf801cc5fc70ede7ef00bc0488705879c1c742cb

