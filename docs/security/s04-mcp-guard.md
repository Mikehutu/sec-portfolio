<!-- harness-stamp: 06101b0d3f54391dd6c05ed6db07325c6d8059ce8eaacb6df94dbc1ede1caf07 version: 0.27.0 validated=2f4b906 -->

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

Audited only what the prompt contains. No repo exploration, no test run, no edits (per sdd-factory-security discipline). Note: the pasted diff is truncated at proxy.py:468 (`_pydantic_detail` body is cut off), so that function could not be audited; the verdict below rests on the visible content.

FINDINGS:

- HIGH src/sec_portfolio/mcpguard/policy.py:203 — `elif text.startswith(("/", "~", ".")) or "/" in text or "\\" in text:` combined with `candidate = Path(path).expanduser()` / `resolved = candidate.resolve()` at policy.py:209-211 — a Windows-separator traversal such as `..\..\..\etc\passwd` is detected as "a path" by the `"\\" in text` branch but then resolved with POSIX semantics, so it becomes the single relative filename `<root>/..\..\..\etc\passwd`, `is_relative_to(root)` is True, and the call is ALLOWED. The guard's own containment rule ("a path argument resolving outside workspace_root") is bypassed for any upstream tool that interprets backslash as a separator — a case the module explicitly anticipates elsewhere (`_DRIVE_PATH_RE` at policy.py:60/188, `file:///C:/...` at policy.py:207-208, and `_is_shell_name`'s backslash handling at policy.py:224). This also violates the package's stated fail-closed rule that an unprovable path is treated as outside.

- MEDIUM src/sec_portfolio/mcpguard/proxy.py:302 — `f"upstream transport raised {type(exc).__name__}: {exc}",` (also proxy.py:322 `f"upstream error: {response['error']!r}"[:300]` and proxy.py:391) — this string reaches the agent verbatim via proxy.py:426 `"data": {"reason": reason.value, "detail": detail},`. Raw transport exception text routinely carries internal filesystem paths, hostnames and DSNs/URLs (often with embedded credentials). The s04 remediation deliberately stopped reflecting escalation detail to the agent; upstream detail still reflects, so the same leak channel survives on the error path.

- MEDIUM src/sec_portfolio/mcpguard/policy.py:194-216 — file-URI containment is checked on the undecoded string: `file:///srv/workspace/%2e%2e/%2e%2e/etc/passwd` resolves as the literal name `/srv/workspace/%2e%2e/%2e%2e/etc/passwd`, passes `is_relative_to(root)`, and is allowed. A downstream tool that percent-decodes the URI reads outside the workspace. The URI normalisation claim in the changelog/README is therefore not complete.

- MEDIUM src/sec_portfolio/mcpguard/proxy.py:95 — `def handle(self, request: Any, identity: str) -> dict[str, Any]:` — the policy selector is an unauthenticated caller-supplied string; any agent that can name `agent-a` gets `agent-a`'s allowlist and pins. This is an access-control weakness, though it is honestly declared in the README ("Do not put this in front of a live transport without an authentication broker"), so it is a documented limitation rather than an undisclosed one.

- MEDIUM src/sec_portfolio/mcpguard/proxy.py:447-452 — `self.audit_path.parent.mkdir(parents=True, exist_ok=True)` followed by `os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)` — O_NOFOLLOW protects only the final component; a symlink planted at any ancestor directory is followed during mkdir/open, so the audit write is still redirectable when the caller controls a path component. Additionally `getattr(os, "O_NOFOLLOW", 0)` silently degrades to no symlink protection on platforms that lack the flag, and mode `0o600` applies only at creation (a pre-existing world-readable audit file keeps its mode).

- LOW src/sec_portfolio/mcpguard/policy.py:237, 243, 248, 256 — `f"argument {key!r} resolves outside the workspace"` / `f"argument {key!r} asks for shell execution"` / `f"argument {key!r} names a shell interpreter"` / `f"argument {key!r} requests credential material and ..."` — the offending argument key name is still echoed to the agent (the value and workspace root are correctly withheld), disclosing the argument namespace of the tool schema.

- LOW src/sec_portfolio/mcpguard/proxy.py:358-359 — `"description": spec.get("description", ""),` and `"inputSchema": spec.get("inputSchema", {}),` are served to the agent after hash pinning only; a description that hashes identically to the approved pin can still carry injected instructions. Declared in the README's "What this does not prove", so informational.

Checked and clean within the visible diff: no hardcoded secrets, keys or credentials; no pickle/yaml/`eval`/`exec`; no shell invocation (all subprocess-free; `os.open` takes a `Path`, not a string command); no SQL or template construction; `ToolCallParams` is `extra="forbid"`; JSONL audit writes use `json.dumps` so newline injection into the log is escaped; the NUL-byte and deep-nesting paths are caught (proxy.py:254-266) and `canonical_arg_hash` falls back to a sentinel (policy.py:111-112), preserving the one-record-per-request invariant; `UNIDENTIFIED` cannot be registered (policy.py:147-148) and the CLI does not default identity.

VERDICT: FAIL

session_id: local-d5bfb2bf5855f164b195f8a8cf7e33b9a434c6c467d13a765735d6a104ea3089


Verdict FAIL: explicit VERDICT: FAIL (the security model found a CRITICAL/HIGH risk; read the findings, not this label)

