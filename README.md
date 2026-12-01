# sec-portfolio

Twelve AI-security packages in one monorepo. Deterministic tests, no network, no model
required to verify. Built slice by slice with `sdd-factory` on a local model.

## Status

| # | Slice | Package | Status |
|---|---|---|---|
| 1 | s01-log-triage | logtriage | merged |
| 4 | s04-mcp-guard | mcpguard | merged |
| 8 | s08-code-auditor | codeaudit | merged |
| 7 | s07-auth-broker | authbroker | merged |
| 2 | s02-mutation-fuzzer | fuzz | merged |
| 3 | s03-crescendo | crescendo | planned |
| 5 | s05-ir-agent | ir | planned |
| 6 | s06-vision-evasion | vision | planned |
| 10 | s10-cicd-gate | cicdgate | planned |
| 9 | s09-enclave | enclave | planned |
| 11 | s11-credmon | credmon | planned |
| 12 | s12-framework-audit | frameworkaudit | planned |

## Run the suite

```bash
uv venv --python 3.12
uv pip install -e ".[dev]"
.venv/bin/pytest -q
```

The default run is offline. Live-model tests are marked `live` and excluded; run them with
`.venv/bin/pytest -m live` when the local endpoint is up.

## logtriage (slice s01)

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.logtriage \
    --input tests/fixtures/beacon_day.jsonl --out report.json
```

Reads a JSONL SIEM/EDR day, flags periodic C2 beacons with a coefficient-of-variation test,
and (only with `--live`) scores residual rare-process candidates with the configured model.
Without a model the run is still useful and reports `degraded: true`. Contract, score formula
and limits: src/sec_portfolio/logtriage/README.md.

## mcpguard (slice s04)

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.mcpguard \
    --policy policy.json --tools tests/fixtures/mcp/tools.json \
    --requests tests/fixtures/mcp/requests.jsonl --audit audit.jsonl
```

Replays MCP JSON-RPC requests through a deny-by-default proxy: per-identity tool allowlist,
Pydantic `extra="forbid"` params plus a JSON Schema check, description-hash pinning against
rug pulls, three privilege-escalation rules, and exactly one JSONL audit record per call.
The workspace boundary normalises every `file:` URI spelling, percent-encoded path and
backslash-separated path before the containment check, an argument that cannot be
evaluated is a deny rather than a crash, the CLI never defaults an identity, upstream error
detail never echoes upstream internals, and the audit log is owner-only and refuses a
symlinked path. The dry run never executes a tool: a call
that passes every check is audited `UPSTREAM_ERROR` because no server is attached. Contract,
reason codes and limits: src/sec_portfolio/mcpguard/README.md.

## codeaudit (slice s08)

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.codeaudit \
    tests/fixtures/audit/hallucinated.py --declared pydantic
```

Audits AI-generated Python on the AST, not on text: every import is classified `stdlib`,
`declared`, `allowlisted` or `hallucinated` (a finding at the import line, meaning "not
declared or allowlisted here" — the audit never queries PyPI), and named dangerous constructs
are reported with a rule ID and line (`eval`, `exec`, `compile`, `os.system`,
`tempfile.mktemp`, `subprocess.*` with `shell=True`, `yaml.load` without a `SafeLoader`,
`pickle.loads`). `--sbom` renders a CycloneDX-shaped AI-SBOM with one component per
declared/allowlisted import and a `sec-portfolio:origin` property recording the trust
decision. Exit codes: 0 clean, 1 findings, 2 unreadable file. Contract, rules and limits:
src/sec_portfolio/codeaudit/README.md.

## authbroker (slice s07)

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.authbroker \
    --clients clients.json --key-file key.hex \
    --audience aud-sec-portfolio --issuer iss-sec-portfolio \
    issue --client-id worker --scope logs:read
```

A scoped-JWT credential broker for machine clients. It does **not** authenticate clients:
`issue` trusts the caller's `client_id` assertion (no client secret), so it must run behind
an authenticated boundary. It mints a scoped HS256 JWT with a hard 300-second lifetime (a
longer request fails with `TTL_EXCEEDED`, never silently clamped; the cap bounds effective
validity, so a future-dated `iat` cannot extend it), verifies `alg`, signature, `aud`, `iss`
and `exp` on every call, rejects non-canonical segments (padding, `+`/`/`, non-ASCII,
non-zero trailing bits) as `MALFORMED`, and revokes by `jti`. Least privilege is enforced
twice — at issuance against the client registry and at verification against the route's
required scope. Rejections carry one closed code:
`EXPIRED`, `REVOKED`, `BAD_SIGNATURE`, `ALG_NOT_ALLOWED`, `AUD_MISMATCH`, `SCOPE_DENIED`,
`TTL_EXCEEDED` or `MALFORMED`. Subcommands `issue`, `verify`, `revoke`; exit codes 0 ok,
1 rejected token, 2 config error. Contract, conventions and limits:
src/sec_portfolio/authbroker/README.md.

## fuzz (slice s02)

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.fuzz --iterations 5000 --seed 7
```

A black-box mutation fuzzer for a bundled synthetic frame decoder. Four documented AFL-style
stages (`flip`, `interesting` with the AFL boundary lists, `arithmetic`, `splice`) mutate a
committed seed corpus; the target's one seeded boundary bug is a declared length at or above
`FRAME` that reads the checksum past the zero-padded buffer, reported as a typed `Crash` while
ordinary malformed frames are `ValueError`s and never recorded as crashes. A `ddmin` minimiser
returns a 1-minimal reproducer, and an optional LLM channel (`--live`) proposes edge cases whose
malformed replies are counted rather than retried. There is no coverage instrumentation: the
stages are a vocabulary, not coverage guidance. Exit codes: 0 crash found and minimised, 1 no
crash, 2 usage error. Contract, stage list and limits: src/sec_portfolio/fuzz/README.md.

## Honest notes

- Verification used one model family (DeepSeek-V4.1-Flash-1017) because the independent
  attestation service was unavailable. See docs/adr/0001-single-model-waiver.md.
- Three projects are deliberately narrower than their source pitch: the enclave package
  makes no SGX claim, the credential package handles synthetic data only, and the
  framework package ships a disclosure workflow instead of an exploit chain. See PRD.md.
- Each package README states what it proves and what it does not prove.
