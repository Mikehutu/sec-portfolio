# frameworkaudit — offline advisory audit & coordinated disclosure

> **In Plain English (ELI5):** When a library your AI app uses has a known security bug, you need to know which pinned versions are affected—and if you're coordinating a disclosure, you must never publish details before a fix exists. `frameworkaudit` checks pinned versions against an offline vulnerability list and locks publication until the status is `fixed` or `published`.

Maps pinned AI-framework versions against a local OSV/GHSA-shaped advisory database using
ecosystem-aware version comparators (`packaging.version` for PyPI, SemVer 2.0.0 for npm),
reports CVSS v4.0 severity and upgrade remediation, and enforces an ISO/IEC 29147 embargo state
machine that refuses publication while `embargoed` or `notified`.

**Scope boundary:** This package consumes known advisories offline and enforces coordinated
disclosure; it does **not** discover zero-day vulnerabilities, does **not** perform live API
queries, and contains zero offensive code or proof-of-concept artefacts.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.frameworkaudit \
    --pins tests/fixtures/advisories/pinned_manifest.json \
    --advisories tests/fixtures/advisories/advisories.json \
    --state fixed
```

Exit codes: `0` clean, `1` findings matched (published in `fixed`/`published` state), `2`
malformed input or embargo block.

## Contract

- `Advisory(id, aliases, ecosystem, package, introduced, fixed, cvss_vector, cvss_score, published, summary)`.
- `AdvisoryDB.load(path: Path) -> AdvisoryDB` — parses committed JSON and raises
  `AdvisoryParseError` on missing `id`, `package`, or `fixed`.
- `audit(pins: Mapping[str, str], db: AdvisoryDB) -> AuditReport` — compares pinned versions
  per ecosystem; a version equal to `fixed` is not affected.
- `AuditReport.publish(state: str) -> str` — valid states are `embargoed`, `notified`, `fixed`,
  `published`; raises `EmbargoError` unless `state` is `fixed` or `published`.

## What this proves

- Pinned vulnerable versions map deterministically to their advisory IDs, CVE aliases, CVSS
  severity, and remediation version.
- A pinned version equal to `fixed` produces zero findings.
- `publish("embargoed")` and `publish("notified")` fail closed with `EmbargoError`.
- Published reports contain zero offensive markers or proof-of-concept material.

## What this does not prove

- **Vulnerability discovery.** This package maps known advisories; it does not discover new
  bugs.
- **Complete dependency coverage.** The committed database is small and offline by design; a
  clean report only means no entry in the local database matched.
- **Live upstream currency.** A live OSV/GHSA fetcher is an extension point, not shipped here.

## Tests

```bash
.venv/bin/pytest -q tests/test_framework_audit.py
```
