<!-- harness-stamp: e76d9393c937718433325c4be690ca89271aa72114c65a110d01a664579d9b5e version: 0.27.0 validated=f4652f2 -->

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

FINDINGS:

- HIGH src/sec_portfolio/mcpguard/policy.py:203-211 (`_outside_workspace`) — `text = value.strip()` … `text = _decode_percent(text)` — whitespace/control characters *introduced by* percent-decoding are never stripped or re-classified: `strip()` runs before `unquote()`, so `%20/etc/passwd` decodes to `" /etc/passwd"` and `%09file:///etc/passwd` to `"\tfile:///etc/passwd"`. Both then miss `_SCHEME_RE` (line 214 requires a leading letter) and the absolute-path test at line 234 (`path.startswith(("/", "~", "."))` is False because of the leading space/tab, but `"/" in path` keeps evaluation going), so `candidate = root / Path(" /etc/passwd")` resolves *inside* the workspace and the call is audited `ALLOW`. A tool that does the equally plausible `unquote(arg).strip()` then opens `/etc/passwd`. This is the same class of gap the code comment at 206-210 claims to have closed (`%66ile:///etc/passwd`), and it contradicts the README's "normalises every `file:` URI spelling, percent-encoded path … before the containment check" — a security control the code does not enforce for decoded leading whitespace.

- MEDIUM src/sec_portfolio/mcpguard/policy.py:226 (`_outside_workspace`) — `path = remainder or "/"` — a `file:` URI with no authority and no leading slash (`file:etc/passwd`) yields the relative remainder `"etc/passwd"`, which is joined to `root` and therefore judged contained, while a tool resolving that URI against its process CWD names a path outside the workspace. The scheme branch skips the bare-token guard at line 234, so this form is silently treated as contained rather than unresolvable.

- LOW src/sec_portfolio/mcpguard/policy.py (`_validate`) — `if isinstance(enum, list) and value not in enum:` — `True in [1]` is true in Python, so a boolean argument passes an integer `enum: [1]`, while `_matches_type` correctly rejects bool-for-integer. Inconsistent type discipline inside the schema check.

SCOPE NOTE: the diff is truncated mid-`_tools_call` (`validate_arguments(spec.get(`). Outside the visible diff and therefore unverifiable here: the rest of `proxy.py` (`_fetch_listing`, `_tools_list`, `_deny`, `_audit`, `_pydantic_detail`, `_tool_hint`), and all of `tests/test_mcp_guard.py` and the fixtures. Consequences for claims made in CHANGELOG/README that this diff cannot substantiate:
  - the "exactly one audit record per handled request" invariant depends on `_deny`/`_audit`, which are not shown;
  - the `O_APPEND | O_NOFOLLOW` + `fchmod(0600)` audit hardening is asserted in prose only — `os` is imported in `proxy.py` but no audit-open call is visible;
  - `_pydantic_detail(exc)` is passed straight into the `SCHEMA_INVALID` `detail`. Pydantic's `ValidationError` string includes `input_value=…`; if that helper echoes it, credential-shaped argument values are reflected to the agent, contradicting the no-reflection claim. Worth an explicit check before merge.
  - `RecursionError`/NUL-byte handling is claimed in the README but the guard in `handle` is not visible.
Also: `identity` is caller-supplied and unauthenticated (documented in "What this does not prove"), and non-`file:` schemes return `False` at line 217 (also documented) — recorded as documented limitations, not findings. No hardcoded secrets, no shell/`subprocess` execution, and no pickle/yaml deserialisation appear anywhere in the visible diff.

VERDICT: FAIL

session_id: local-65bb148bbeaf250871377039226d52440b2f5a9d308d255dec5dd0bd29b6e766


Verdict FAIL: explicit VERDICT: FAIL (the security model found a CRITICAL/HIGH risk; read the findings, not this label)

