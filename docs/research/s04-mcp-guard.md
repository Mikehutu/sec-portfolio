# Research — s04-mcp-guard

## Question

What are the real attack surfaces of the Model Context Protocol, what does a defensive proxy
need to enforce, and where does schema validation stop being enough?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| Invariant Labs tool-poisoning disclosure [1] | Shows malicious instructions hidden in tool descriptions hijacking agent behaviour and exfiltrating data | The threat model: descriptions are attacker-controlled input | Their specific payloads |
| MCP-Scan [2][3] | Scans MCP servers for poisoned tools and offers a guardrails proxy | The idea of a proxy between agent and server, and description hashing | Their hosted scanning service and full rule set |
| MCP specification [4][5] | Defines JSON-RPC 2.0 message types, transports, and tool schemas | Message shapes, request/response correlation, `tools/list` and `tools/call` | Implementing a full MCP client or server |
| OWASP MCP Security Cheat Sheet [6] | Catalogues tool poisoning, rug pulls, prompt injection via tool output, excessive agency | The control list we map our policy rules to | Their organisational controls |
| Microsoft rug-pull write-up [7] | Tool definition silently altered after approval | Description/version pinning and change detection | Vendor-specific mitigations |

## Technique notes

MCP is JSON-RPC 2.0: a request carries `jsonrpc`, `id`, `method`, `params`; a response carries
`jsonrpc`, `id`, and either `result` or `error` [4][5]. Tool discovery is `tools/list`; tool
execution is `tools/call` with a `name` and `arguments` object. Because the server supplies
both the tool description and the schema, everything the agent reads from `tools/list` is
untrusted input.

Attack classes and the control that addresses each:

- **Tool poisoning** — instructions embedded in the description or parameter descriptions
  [1]. Control: hash the canonical description and schema per tool at approval time, refuse a
  changed hash unless re-approved, and strip description text from what the agent sees beyond
  a whitelisted summary.
- **Rug pull** — the same tool name returns a different definition later [7]. Control: the
  hash pin above plus a version field in the audit record.
- **Privilege escalation** — a tool call whose arguments reach outside the declared workspace,
  invoke a shell, or request credentials. Control: a per-identity tool allowlist and argument
  rules evaluated before forwarding.
- **Excessive agency** — a tool the agent should never have. Control: deny by default; the
  allowlist is explicit, not a denylist.

Schema enforcement uses Pydantic models generated from the declared JSON Schema, with
`extra="forbid"` so an undeclared argument is a deny rather than a silent pass-through. The
proxy writes one JSONL audit record per call: timestamp, server, tool, canonical argument
hash, decision, reason code, and latency. Reason codes are a closed enum so the log is
queryable: `SCHEMA_INVALID`, `TOOL_NOT_ALLOWED`, `PRIV_ESCALATION`, `DESCRIPTION_DRIFT`,
`UPSTREAM_ERROR`.

Important limit: schema validation proves the shape, not the intent. A well-formed call to a
legitimate tool can still be harmful; that is why the allowlist and the escalation rules are
separate from the schema check.

## Feasibility on our hardware

Pure Python plus Pydantic. The proxy operates on JSON-RPC messages over stdio or an in-process
transport, so tests can feed a request corpus without spawning servers. No network, no
third-party MCP server. The escalation fixture is a `tools/call` with a path argument that
resolves outside the workspace, which must produce exactly one `DENY` record with
`PRIV_ESCALATION`.

## Design decisions forced by the research

1. Deny by default with an explicit per-identity allowlist; a denylist would fail open on new
   tools.
2. Description and schema hashes are pinned at approval time; drift is a deny, not a warning.
3. Schema validation is necessary but not sufficient; escalation rules are evaluated after it.
4. Audit records use closed reason codes, one record per call, including allowed calls.
5. The proxy never executes a tool itself; it forwards or denies, so blast radius is bounded
   by what the upstream server can do.

## Claims we can make

- The proxy blocks a schema-invalid call and a privilege-escalating call, with exactly one
  audit record naming the reason code.
- Description drift is detected by hash comparison.
- The policy is deny-by-default and testable against a fixture corpus.

## Claims we cannot make

- That the proxy makes an arbitrary MCP server safe. It constrains what the agent can ask for;
  it cannot audit what the server does internally.
- Detection of semantic prompt injection inside a legitimate-looking description beyond the
  hash-pin and summary controls.
- Compatibility with every MCP transport and every schema dialect; the slice targets the
  JSON-RPC tool surface.

## Sources

1. Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks" —
   https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks
2. Invariant Labs, "Introducing MCP-Scan" —
   https://invariantlabs.ai/blog/introducing-mcp-scan
3. MCP-Scan documentation, guardrails proxy —
   https://invariantlabs-ai.github.io/docs/mcp-scan/guardrails/
4. MCP specification, base protocol overview —
   https://modelcontextprotocol.io/specification/2026-07-28/basic
5. MCP schema reference (JSON-RPC types) —
   https://modelcontextprotocol.io/specification/2025-11-25/schema
6. OWASP Cheat Sheet Series, MCP Security —
   https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html
7. Microsoft Learn, "Rug-Pull Attack" —
   https://learn.microsoft.com/en-us/security/zero-trust/catalog-ai-attack-techniques/rug-pull-attack

Fetched: 1; search-result only: 6
