<!-- harness-stamp: 06101b0d3f54391dd6c05ed6db07325c6d8059ce8eaacb6df94dbc1ede1caf07 version: 0.27.0 validated=7fe934c -->

# Security Audit Report: `s04-mcp-guard`

- **Branch**: `slice/s04-mcp-guard`
- **Verdict**: **FAIL**
- **Status**: FAILED (Merge blocked)
- **Cause**: explicit VERDICT: FAIL (the security model found a CRITICAL/HIGH risk; read the findings, not this label)

## 1. Static Secret Scan
- ✅ Zero hardcoded secrets, credentials, or private keys detected.

## 2. Static Code Safety Patterns
- ✅ No dangerous functions (eval, exec, shell=True) detected.

## 3. LLM Security Review Findings

Audited strictly from the diff in the prompt (per skill: no repo exploration, no test run, no edits). Line numbers are the new-file numbering in the hunk headers. The diff was truncated mid `tests/test_mcp_guard.py`, so that file's tail was not reviewed.

FINDINGS:

- HIGH src/sec_portfolio/mcpguard/policy.py:158-159, 172-176 — `if "://" in value:  # a URL is not a filesystem path` → `return False`, and `candidate = Path(value).expanduser()` … `candidate = root / candidate` — the workspace-boundary rule is bypassable with URI-shaped arguments. `file:///etc/passwd` contains `://`, so `_looks_like_path` returns False and the value is never checked at all; `file:/etc/passwd` (valid RFC 8089 form, no `//`) contains `/`, so it *is* classified as a path, `Path("file:/etc/passwd").is_absolute()` is False, it is joined under the workspace root and resolves *inside* it, so `_inside` returns True. Either way the call is forwarded verbatim to the upstream. The pinned fixture ships `http.fetch` with a free-form `url` string, so an allowed fetch tool plus `file:///etc/passwd` or `file:/etc/passwd` reads a host file outside `workspace_root` — exactly what escalation rule 1 (`PRIV_ESCALATION`) exists to stop. This is the primary control of the package and it is defeated by scheme spelling; no fixture or test covers it.

- MEDIUM src/sec_portfolio/mcpguard/proxy.py:228 — `except PolicyDenied as denied:` — only `PolicyDenied` is caught around `validate_arguments(spec.get("inputSchema"), call.arguments)` and `check_escalation(...)`. `candidate.resolve()` (policy.py:175) raises `ValueError` on an embedded NUL byte in a path-like argument, and the recursive `_walk`/`_validate` raise `RecursionError` on deeply nested arguments. Those escape `handle`, kill the guard process and write zero audit records — violating the stated "exactly one appended JSONL record per handled request" invariant and giving the constrained agent a crash/audit-evasion primitive. Same narrow catch at proxy.py:308 (`_tools_list`).

- MEDIUM src/sec_portfolio/mcpguard/policy.py:215-218 — `if SECRET_KEY_RE.search(key):` — the credential rule inspects argument *key names* only (`secret|token|password|key`). A secret carried under `Authorization`, `Cookie`, `x-auth` or `credentials` passes without the `secrets:read` grant, so the rule is bypassable by renaming the field.

- MEDIUM src/sec_portfolio/mcpguard/__main__.py:75 — `identity = entry.get("identity", "anonymous") if isinstance(entry, dict) else "anonymous"` — the CLI *defaults* the identity, contradicting `PolicyRegistry`'s documented "unknown identity is denied, never defaulted" (policy.py:121). If an operator registers an `anonymous` policy, every corpus line lacking `identity` silently inherits it.

- MEDIUM src/sec_portfolio/mcpguard/proxy.py:94 — `def handle(self, request: Any, identity: str)` — identity is a caller-supplied string with no authentication binding; an agent that can name its own identity selects the most permissive policy. Out of scope for this slice (auth broker is s07) and not a defect to fix here, but it must not be wired to a live transport without that binding.

- LOW src/sec_portfolio/mcpguard/policy.py:201 — `f"argument {key!r} resolves outside the workspace: {value!r}"` — attacker-controlled values and the configured `workspace_root` are echoed back in the JSON-RPC error `data.detail` (proxy.py:394), disclosing policy internals and reflecting input to the agent.

- LOW src/sec_portfolio/mcpguard/proxy.py:416 — `with self.audit_path.open("a", encoding="utf-8") as handle:` — the audit log is opened with umask-default permissions, no `O_NOFOLLOW`/`O_EXCL`; identities and tool names are world-readable on a permissive umask and the path can be a pre-planted symlink.

Categories with no findings in this diff: command/code/template/prompt injection — there is no `subprocess`, `os.system`, `eval`, `exec` or shell invocation anywhere; `SHELL_NAMES`/`SHELL_ARG_KEYS` are deny rules only. Insecure deserialisation — only `json.loads`; no `pickle`, no `yaml`. Hardcoded secrets — none; `tests/fixtures/mcp/tools.json` declares property names (`token`) but no credential values, and no keys/identifiers appear in source.

VERDICT: FAIL

session_id: local-49e6e25df2cd43b432907685fbf845c6afa1214dfe3ea09d9fa1a4424e1009eb


Verdict FAIL: explicit VERDICT: FAIL (the security model found a CRITICAL/HIGH risk; read the findings, not this label)

