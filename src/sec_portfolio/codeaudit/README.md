# codeaudit — AST audit of AI-generated Python

> **In Plain English (ELI5):** AI coding assistants sometimes invent library names that do not exist ("hallucinated packages") or slip in risky calls like `eval()` or `shell=True`. `codeaudit` parses Python code's syntax tree (without ever running it), flags undeclared imports and dangerous calls, and outputs an ingredient list (AI-SBOM) of approved libraries.

Classifies every import in a Python file as `stdlib`, `declared`, `allowlisted` or
`hallucinated`, flags named dangerous call constructs, and renders the result as a
CycloneDX-shaped AI-SBOM that records the trust decision per component.

## Why it exists

Code-generating models recommend packages that do not exist, and an attacker can register a
recommended name. The dependency-provenance rule exists to catch that class of defect before
the code runs. The rule set is deliberately named and reviewable: a finding is a decision a
reviewer can check, not a model's opinion.

## Contract

```python
audit_source(path: Path, declared: Sequence[str], allowlist: Set[str]) -> AuditReport
```

- `AuditReport.findings` — `list[Finding]`, each `Finding(rule_id, severity, path, line, message)`.
  `path` is the string the caller passed in; `line` is the 1-based source line of the node.
- `AuditReport.imports` — `list[ImportRecord(module, classification, line)]`, one record per
  distinct **top-level** module named by an import statement, in source order.
- `AuditReport.clean` — `True` exactly when `findings` is empty.

```python
to_cyclonedx(report: AuditReport, tool_version: str, *, timestamp: str | None = None) -> dict
```

## Classification

| Classification | Meaning | Finding |
|---|---|---|
| `stdlib` | top-level name in `sys.stdlib_module_names` | none |
| `declared` | matches an entry passed in `declared` | none |
| `allowlisted` | matches an entry passed in `allowlist` | none |
| `hallucinated` | none of the above | `HALLUCINATED-DEP` |

Declared and allowlisted entries are normalised before comparison: extras, version
specifiers and markers are stripped, the name is lowercased and `-` becomes `_`
(`Pydantic[email]>=2.7` → `pydantic`). Relative imports (`from .sibling import x`) target
this project, so they produce no record and no finding.

## Rules

| Rule ID | Trigger | Severity |
|---|---|---|
| `HALLUCINATED-DEP` | import of a module that is neither stdlib, declared nor allowlisted | high |
| `DANGEROUS-CALL` | `eval`, `exec`, `compile`, `os.system`, `tempfile.mktemp` | high / medium |
| `SHELL-TRUE` | any `subprocess.*` call with `shell=True` | high |
| `UNSAFE-YAML` | `yaml.load` or `yaml.unsafe_load` without `SafeLoader`/`CSafeLoader` | high |
| `PICKLE-LOAD` | `pickle.loads` | high |

Detection is structural: `ast.Call` nodes only, with import aliases resolved first, so
`import subprocess as sp; sp.run(cmd, shell=True)` and
`from pickle import loads as restore; restore(blob)` are both reported. Findings are sorted
by line, then rule ID, then message.

## AI-SBOM

`to_cyclonedx` emits `bomFormat`, `specVersion`, `metadata` (`timestamp`, `tools`) and
`components`. Each component is `{type: "library", name, version, scope, properties}`, where
`scope` is `required` for `declared` and `optional` for `allowlisted`, and
`properties[0]` is `{"name": "sec-portfolio:origin", "value": "declared" | "allowlisted"}`.

Two conventions are pinned by tests rather than left implicit:

1. **Only imports with a trust decision become components.** A `hallucinated` import has no
   decision to record, so it appears as a finding and never as a component.
2. **`version` is `"unknown"`.** Resolution is offline; no installed version is known.

## CLI

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.codeaudit module.py \
    --declared pydantic,requests --allowlist internal_tool
PYTHONPATH=src .venv/bin/python -m sec_portfolio.codeaudit module.py --json
PYTHONPATH=src .venv/bin/python -m sec_portfolio.codeaudit module.py --declared pydantic --sbom
```

Exit codes: `0` clean, `1` findings present, `2` the file could not be read.

## What this proves

- An import that is neither declared nor allowlisted is reported as `HALLUCINATED-DEP` at its
  import line, and the clean fixture produces zero findings.
- Each named dangerous construct is detected from AST nodes and unit-tested per rule.
- The SBOM is CycloneDX-shaped JSON with component scope and a per-component provenance
  property.

## What this does not prove

- **That a flagged package does not exist.** The audit is offline: it never queries PyPI. The
  finding text says "not declared or allowlisted here" and never claims non-existence. A
  package that exists but was not declared is reported the same way as an invented one, and
  the allowlist is how a reviewer records a deliberate exception.
- **Vulnerability detection.** There is no advisory lookup; pip-audit/OSV does that.
  "Declared" and "vulnerable" are different questions and this package answers only the first.
- **That a distribution name maps to its import name.** `PyYAML` declares the distribution,
  `yaml` is the import; the normaliser does not resolve that pair, so such a dependency is
  reported unless it is allowlisted. The mismatch is a known false positive, pinned by a test.
- **Shadowed builtins.** `eval` is matched by name. A local binding called `eval` that is not
  the builtin would still be reported; a builtin reached through an alias would not.
- **Semantic bugs.** The rules cover named dangerous constructs and dependency provenance, not
  logic flaws.
- **Other languages.** Python source only.
