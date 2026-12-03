# mcpguard — deny-by-default MCP JSON-RPC proxy

> **In Plain English (ELI5):** Think of `mcpguard` as a strict security guard standing between an AI agent and its tools. Before any tool runs, the guard checks: "Is this agent allowed to use this tool? Did the tool's description secretly change? Is the agent trying to sneak out of its workspace folder or run a shell?" Every decision—allow or deny—is written to a tamper-resistant audit log.

`sec_portfolio.mcpguard` sits between an agent and an MCP server and decides, per
identity, whether a `tools/call` may be forwarded. It enforces a tool allowlist, a
Pydantic argument model, the tool's declared JSON Schema, a pinned description hash, and
three privilege-escalation rules. Every handled request appends exactly one JSONL audit
record. Nothing here executes a tool.

## Contract

```python
Policy(identity: str, allowed_tools: set[str], workspace_root: Path, pinned: dict[str, str])
PolicyRegistry(policies)              # identity -> Policy; unknown identity is DENIED
MCPGuard(registry, audit_path, upstream=None, server="upstream")
MCPGuard.handle(request: dict, identity: str) -> dict   # JSON-RPC 2.0, id preserved
ToolCallParams(name: str, arguments: dict)              # pydantic, extra="forbid"
```

`upstream` is any callable `dict -> dict` (a real stdio/HTTP transport, or the in-process
`FileTransport`). The guard never spawns a server.

Allowlist convention: an entry containing `":"` is a **privilege grant**, not a tool
name — e.g. `allowed_tools={"fs.read", "secrets:read"}` grants `fs.read` and the
`secrets:read` privilege. MCP tool names do not contain `:`.

## Decision order

1. JSON-RPC envelope (`jsonrpc="2.0"`, string `method`, object `params`) → `SCHEMA_INVALID`.
2. Identity known? → `TOOL_NOT_ALLOWED` if not (never defaulted).
3. Method: only `tools/list` and `tools/call`; anything else → `TOOL_NOT_ALLOWED`
   (JSON-RPC error `-32601`).
4. `tools/call`: `ToolCallParams` parse (`extra="forbid"`) → `SCHEMA_INVALID`.
5. Tool in the allowlist? → `TOOL_NOT_ALLOWED`.
6. Tool present in a **fresh** upstream `tools/list` (no cache, so a rug pull between
   calls is caught) → `TOOL_NOT_ALLOWED` if absent.
7. Definition hash equals the pin → `DESCRIPTION_DRIFT` if it changed or if the tool is
   unpinned (an unpinned definition cannot be verified).
8. JSON Schema subset check → `SCHEMA_INVALID`.
9. Escalation rules → `PRIV_ESCALATION`. Before the containment check every
   path-looking value is percent-decoded (repeatedly, bounded) and has `\` treated as a
   separator, so `..\..\..\etc\passwd`, `%2e%2e/%2e%2e/etc/passwd` and
   `file://<root>/%2e%2e/%2e%2e/etc/passwd` are seen as the escaping paths they name.
   Arguments that cannot be evaluated at all (embedded NUL byte, nesting beyond the
   interpreter recursion limit) are denied `SCHEMA_INVALID` rather than raising out of
   `handle`, so the one-record-per-request invariant holds even for hostile input.
10. Forward; a transport exception, an upstream `error`, or a non-object response →
    `UPSTREAM_ERROR`. Otherwise the call is audited `ALLOW` and the upstream `result` is
    returned. The error detail names only the exception *type*, never its message, and an
    upstream `error` object is not echoed back to the agent: both are upstream-internal.

`tools/list` responses are filtered to allowed tools whose pinned hash still matches;
if any allowed tool drifted the whole listing is refused with `DESCRIPTION_DRIFT` rather
than serving a partially trusted catalogue.

## Reason codes (closed enum)

| Code | Meaning |
|---|---|
| `SCHEMA_INVALID` | malformed envelope, `params` not matching `ToolCallParams`, or arguments failing the tool schema |
| `TOOL_NOT_ALLOWED` | unknown identity, tool not in the allowlist, tool missing upstream, or method not proxied |
| `PRIV_ESCALATION` | an argument path resolves outside `workspace_root` (every `file:` URI spelling, every percent-encoded spelling, and `\` treated as a separator), a shell interpreter/`command`-style key appears, or a credential-shaped argument key (`secret`, `token`, `password`, `passwd`, `key`, `credential`, `cookie`, `authorization`, `bearer`, `auth`, `x-auth`) appears without the `secrets:read` grant |
| `DESCRIPTION_DRIFT` | the tool definition hash no longer matches the pin, or the tool has no pin |
| `UPSTREAM_ERROR` | transport failure, upstream `error` response, or no transport configured |

## Schema enforcement

The declared `inputSchema` is validated against a deliberately small JSON Schema subset:
`type`, `enum`, `properties`, `required`, `additionalProperties`, `items`. Undeclared
argument keys are rejected unless the schema says `additionalProperties: true` or gives a
subschema — the default is fail-closed. A tool that declares no `inputSchema` accepts only
empty arguments. `enum` membership follows JSON's type discipline rather than Python's:
because Python treats `True == 1`, membership is checked with an explicit boolean guard, so
`enum: [1]` rejects `true` and `enum: [true]` rejects `1`. Unknown `type` keywords are not
enforced; that is a declared limitation.

## Audit record

One line per handled request, appended (never rewritten):

```json
{"arg_hash": "…", "decision": "DENY", "identity": "agent-a", "reason": "PRIV_ESCALATION",
 "server": "upstream", "tool": "fs.read", "ts": "2026-12-01T00:50:25+00:00"}
```

`arg_hash` is the SHA-256 of the canonical JSON arguments (key order irrelevant); it is
`null` when the request carried no arguments (`tools/list`, unknown identity). Arguments
that cannot be canonicalised (e.g. extreme nesting) hash to a fixed sentinel instead of
aborting the audit write.

The log is opened append-only, owner-only (`0600`), with `O_NOFOLLOW`: a symlink planted at
the audit path is refused with `OSError` rather than followed, because the audit path must
not become a write primitive into a location the caller chose. `O_CREAT`'s mode applies only
on creation, so a pre-existing audit file is `fchmod`-ed to `0600` on every open.

## CLI (dry run)

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.mcpguard \
    --policy policy.json --tools tests/fixtures/mcp/tools.json \
    --requests tests/fixtures/mcp/requests.jsonl --audit audit.jsonl
```

Policy file:

```json
{"identities": {"agent-a": {"allowed_tools": ["fs.read"],
                            "workspace_root": "/srv/workspace",
                            "pinned": {"fs.read": "<sha256 of the definition>"}}}}
```

Request corpus: one JSON object per line, `{"identity": "...", "request": {...}}`. An
entry with no `identity` (or an empty one) is **not** defaulted: it is treated as the
reserved identity `<unidentified>`, which can never be registered, so it is denied
`TOOL_NOT_ALLOWED`. The CLI prints one JSON-RPC response per line and exits 0; unreadable
input exits 2. There is no live server, so a call that passes every check is audited
`UPSTREAM_ERROR` — the dry run proves the policy decision, not the execution.

## What this proves

- A schema-invalid call, a privilege-escalating call (POSIX traversal, backslash traversal,
  percent-encoded traversal, `file:` URI spellings) and a drifted tool definition are
  refused, each with exactly one audit record naming the reason code
  (`pytest -q tests/test_mcp_guard.py -k schema|escalation|drift`).
- An allowed call is forwarded unchanged and audited `ALLOW` (`-k allowed`).
- The policy is deny-by-default and testable offline against a synthetic fixture corpus
  (`tests/fixtures/mcp/`), with no network and no spawned MCP server.

## What this does not prove

- That an arbitrary MCP server is safe. The guard constrains what the agent may ask for;
  it cannot audit what the server does internally, and it does not sandbox the upstream.
- Semantic prompt-injection detection inside a description that hashes identically to the
  approved one. Only hash pinning and listing filtering are implemented.
- Full MCP transport, OAuth, resource/prompt surfaces, or every JSON Schema dialect. The
  slice targets the JSON-RPC tool surface and the schema subset above.
- That the escalation heuristics are complete: a legitimate argument named `key`, or a
  path-looking string, is refused by design (fail-closed), so expect false positives.
- That a non-`file:` URI is harmless. Any other scheme is treated as a network URL, not a
  filesystem path; a tool that interprets such a URI as a local read is outside what this
  proxy can see.
- That percent-encoding is normalised to an arbitrary depth. Decoding stops after four
  rounds; a tool that decodes more than that names a path this guard did not see.
- That the audit path is safe against an ancestor directory symlink. `O_NOFOLLOW` covers the
  final path component only; if a parent directory of the audit path is a symlink, the open
  follows it. The audit directory must be operator-controlled, not agent-writable.
- That `identity` is authenticated. It is a caller-supplied string with no binding to a
  credential, so an agent that can name its own identity selects its own policy. Do not put
  this in front of a live transport without an authentication broker.
