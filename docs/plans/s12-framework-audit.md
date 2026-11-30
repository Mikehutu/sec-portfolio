# Slice Plan: s12-framework-audit

## Goal

Ship the `frameworkaudit` package: an offline audit that maps pinned AI-framework versions to a
local advisory database, reports severity and remediation, and enforces an embargo state machine
that refuses to publish before a fix ships.

## Target files

- src/sec_portfolio/frameworkaudit/__init__.py
- src/sec_portfolio/frameworkaudit/README.md
- src/sec_portfolio/frameworkaudit/__main__.py
- src/sec_portfolio/frameworkaudit/advisories.py
- src/sec_portfolio/frameworkaudit/report.py
- tests/test_framework_audit.py
- tests/fixtures/advisories/

## Research basis

See docs/research/s12-framework-audit.md. Records follow the OSV schema and GHSA aliasing; the
disclosure lifecycle follows ISO/IEC 29147 and the NCSC guide; severity follows CVSS v4.0. The
package consumes advisories and does not discover vulnerabilities.

## Contract

- `Advisory(id, aliases, ecosystem, package, introduced, fixed, cvss_vector, cvss_score,
  published, summary)`.
- `AdvisoryDB.load(path: Path) -> AdvisoryDB` parses a JSON list; a record missing `id`,
  `package`, or `fixed` raises `AdvisoryParseError`.
- `audit(pins: Mapping[str, str], db: AdvisoryDB) -> AuditReport`; version comparison uses
  `packaging.version` for PyPI and a semver comparator for npm. A version equal to `fixed` is not
  affected.
- `AuditReport` fields: `findings`, `checked`, `clean`.
- `AuditReport.publish(state: str) -> str` raises `EmbargoError` unless `state` is `fixed` or
  `published`; valid states are `embargoed`, `notified`, `fixed`, `published`.
- The report text contains no exploit payload, no proof-of-concept code, and no attack steps.

## Success Criteria

- AC1: the fixture manifest with two pinned vulnerable versions yields two findings mapped to
  the expected advisory IDs.
  Check: `pytest -q tests/test_framework_audit.py -k two_advisories`
- AC2: a pinned version equal to the `fixed` version yields zero findings for that package.
  Check: `pytest -q tests/test_framework_audit.py -k fixed_version`
- AC3: `publish("embargoed")` raises `EmbargoError` and `publish("fixed")` returns the report.
  Check: `pytest -q tests/test_framework_audit.py -k embargo`
- AC4: scanning the report text for exploit markers (`payload`, `exploit`, `shellcode`, `poc`)
  returns zero hits.
  Check: `pytest -q tests/test_framework_audit.py -k no_exploit`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_framework_audit.py`

## Constraints

- Offline; the advisory database is committed JSON.
- `packaging` is the only added dependency; no network, no API key.
- No exploit payloads anywhere, including fixtures.

## Out of scope

- Vulnerability discovery, live OSV/GHSA queries, exploit development, public teardowns.
