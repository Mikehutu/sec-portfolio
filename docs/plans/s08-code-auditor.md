# Slice Plan: s08-code-auditor

## Goal

Ship the `codeaudit` package: an AST-based audit of AI-generated Python that classifies every
import as stdlib, declared, allowlisted, or hallucinated, flags named dangerous calls, and emits
a CycloneDX-shaped AI-SBOM recording the trust decision per component.

## Target files

- src/sec_portfolio/codeaudit/__init__.py
- src/sec_portfolio/codeaudit/README.md
- src/sec_portfolio/codeaudit/__main__.py
- src/sec_portfolio/codeaudit/astscan.py
- src/sec_portfolio/codeaudit/sbom.py
- tests/test_code_auditor.py
- tests/fixtures/audit/

## Research basis

See docs/research/s08-code-auditor.md. The dependency-provenance rule exists because
code-generating models recommend packages that do not exist; the SBOM field names follow
CycloneDX; the offline limitation is stated rather than hidden.

## Contract

- `audit_source(path: Path, declared: Sequence[str], allowlist: AbstractSet[str]) -> AuditReport`.
- `AuditReport` fields: `findings` (list of `Finding(rule_id, severity, path, line, message)`),
  `imports` (list of `ImportRecord(module, classification, line)`), `clean` (bool).
- Classifications: `stdlib`, `declared`, `allowlisted`, `hallucinated`.
- Rule IDs: `HALLUCINATED-DEP`, `DANGEROUS-CALL`, `SHELL-TRUE`, `UNSAFE-YAML`,
  `PICKLE-LOAD`.
- Dangerous-call detection is AST-based on `ast.Call`: `eval`, `exec`, `compile`,
  `pickle.loads`, `os.system`, `subprocess.*` with `shell=True`, `yaml.load` without
  `SafeLoader`, `tempfile.mktemp`.
- `to_cyclonedx(report, tool_version) -> dict` returns `bomFormat`, `specVersion`,
  `metadata`, and `components` with `name`, `version`, `scope`, and a `sec-portfolio:origin`
  property of `declared` or `allowlisted`.

## Success Criteria

- AC1: a module importing an undeclared package yields one finding with rule ID
  `HALLUCINATED-DEP` at the import line.
  Check: `pytest -q tests/test_code_auditor.py -k hallucinated`
- AC2: the clean fixture yields zero findings.
  Check: `pytest -q tests/test_code_auditor.py -k clean`
- AC3: `eval` and `subprocess(shell=True)` each yield a finding with their rule ID.
  Check: `pytest -q tests/test_code_auditor.py -k dangerous`
- AC4: the SBOM contains a component per non-stdlib import with an origin property.
  Check: `pytest -q tests/test_code_auditor.py -k sbom`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_code_auditor.py`

## Constraints

- stdlib `ast`, `json`, `tomllib`; no network, no PyPI lookup.
- A flagged import means "not declared or allowlisted here", never "does not exist".
- No regex-based import detection; only AST nodes.

## Out of scope

- Vulnerability lookup (pip-audit/OSV), semantic bug detection, multi-language support.
