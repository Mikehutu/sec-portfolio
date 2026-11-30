# Research — s12-framework-audit

## Question

How does an audit of pinned AI-framework versions map to known advisories without exploit
development, and what does a responsible disclosure artefact contain?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| OSV schema [1][2] | Machine-readable vulnerability format keyed by package, ecosystem, and affected version ranges | The record shape: id, aliases, affected package/ranges, severity | Live OSV API calls in the default suite |
| GitHub global security advisories [3] | GHSA records with CVE aliases, affected ranges, and severity | The alias mapping between GHSA and CVE | GitHub API calls and authentication |
| ISO/IEC 29147:2018 [4] | Standard for vulnerability disclosure processes | The disclosure lifecycle: report, acknowledge, remediate, publish | Certification claims |
| CVSS v4.0 [5] | Severity scoring across Base, Threat, Environmental, Supplemental groups | The vector and score fields in the report | Re-scoring every advisory ourselves |
| NCSC vulnerability disclosure guide [6] | Practical disclosure programme guidance | The embargo and coordination vocabulary | Their organisational templates |

## Technique notes

An advisory record in our local database carries: `id` (GHSA or OSV), `aliases` (CVE ids),
`ecosystem`, `package`, `affected` ranges (`introduced`, `fixed`), `severity` (CVSS vector and
score), `published`, and `summary`. Version comparison uses `packaging.version` semantics per
ecosystem, because PEP 440 ordering is not valid for npm semver. A pinned version is affected
when it falls inside an `introduced`/`fixed` range; a version equal to `fixed` is not affected.

The audit is offline by design: the advisory database is a committed JSON file with two
entries covering the pinned dependencies. That makes the test deterministic and removes the
need for network access or an API token. A live OSV adapter is documented as an extension
point, not shipped as a default path.

Disclosure state machine, following the ISO 29147 lifecycle [4] and common practice [6]:

- `embargoed` — finding exists, maintainer not yet notified. Publication is refused.
- `notified` — maintainer acknowledged; embargo clock running (default 90 days).
- `fixed` — a patched release exists; publication allowed.
- `published` — advisory is public.

`report.publish()` raises `EmbargoError` unless the state is `fixed` or `published`. This is
the control that stops an accidental pre-fix publication, which is the failure mode the
original "public teardowns" framing would have created.

The report contains no exploit payload and no proof-of-concept code. It contains the affected
versions, the advisory reference, the severity, and a remediation statement. The README says
plainly that this package maps known advisories; it does not discover vulnerabilities.

## Feasibility on our hardware

Pure Python plus `packaging`. No network, no API keys, no exploit code. Two advisory records
and a small pinned-dependency manifest are enough to exercise mapping, severity, and embargo
behaviour.

## Design decisions forced by the research

1. Local advisory database, offline by default; live OSV is an extension point.
2. Ecosystem-aware version comparison, not a single comparator.
3. Embargo state machine with a hard refusal to publish pre-fix.
4. No exploit payloads anywhere in the repo, including fixtures.
5. The report is disclosure-ready, not a teardown: references, affected ranges, remediation.

## Claims we can make

- The audit maps two advisories to the pinned versions and reports the correct severity.
- Publication is refused while the state is `embargoed`.
- The report contains zero exploit payloads.

## Claims we cannot make

- Vulnerability discovery. This package consumes advisories; it does not find them.
- Complete coverage of a dependency tree; the database is local and small by design.
- That a clean report means the dependency is safe.

## Sources

1. OSV Schema — https://openssf.org/osv-schema
2. OSV schema definition —
   https://github.com/ossf/osv-schema/tree/main/docs/schema.md
3. GitHub REST API, global security advisories —
   https://docs.github.com/en/rest/security-advisories/global-advisories
4. ISO/IEC 29147:2018, Vulnerability disclosure —
   https://www.iso.org/standard/72311.html
5. FIRST, CVSS v4.0 specification —
   https://www.first.org/cvss/v4-0/specification-document
6. NCSC, Vulnerability disclosure management guide —
   https://www.bacs.admin.ch/dam/en/sd-web/WN9-CqfzRQrq/vulnerability_disclosure_management-leitfaden_v1-0-en.pdf

Fetched: 1; search-result only: 5
