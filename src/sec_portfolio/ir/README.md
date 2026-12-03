# ir — deterministic incident response toolkit

> **In Plain English (ELI5):** When a suspicious file shows up on a computer, defenders need four things fast: what clues (IPs, domains, file paths) are inside it, a YARA signature to hunt for it elsewhere, a timeline of what happened, and a way to isolate the machine. `ir` automates all four deterministically using safe synthetic samples and a mock isolation API.

Extracts typed IOCs from inert sample bytes, generates precise YARA rules with file-type
guards and minimum-length enforcement, maps incident events onto NIST SP 800-61r3 phases with
dwell-time calculation, and exposes a mock endpoint-isolation API enforcing authorisation,
idempotency, and audit logging.

No sample is ever executed and no network client exists in the package.

## Dependency note

Rule compilation tests require `yara-python` (`pip install -e ".[yara]"`). If `yara-python` is
absent, the test suite fails rather than skipping silently.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.ir \
    --sample tests/fixtures/ir/malicious_sample.bin \
    --events tests/fixtures/ir/events.jsonl \
    --isolate-host wkst-042
```

Exit codes: `0` success, `1` rule generation failed (`RuleTooWeak`), `2` unreadable input or
malformed events file.

## Contract

- `extract_iocs(text: str) -> IOCs` — extracts deduplicated sets (`ipv4`, `internal`, `domain`,
  `sha256`, `md5`, `win_path`, `registry_key`, `mutex`) plus `ipv4_tags` mapping every IPv4 to
  `"external"` or `"internal"` (private, loopback, link-local).
- `build_yara(iocs, sample_sha256, min_string_len=4, *, is_pe=None) -> str` — emits a YARA rule
  with `meta`, `strings` (`ascii wide` for Windows/domain strings), and a multi-string condition
  guarded by `uint16(0) == 0x5A4D` for PE samples. Raises `RuleTooWeak` when fewer than two
  strings meet `min_string_len`.
- `timeline(events: Sequence[IncidentEvent]) -> Timeline` — validates timestamps, sorts
  chronologically, maps events to `detection | analysis | containment | eradication | recovery`,
  and computes `dwell_seconds` from the first malicious event to the first containment event.
- `MockIsolationAPI(token)` — `isolate(host_id, reason, auth_token)` checks the token in
  constant time, is idempotent per host, and appends one `IsolationAuditRecord` per accepted
  call.

## What this proves

- Generated YARA rules compile cleanly with `yara-python`, match the synthetic malicious PE
  fixture, and reject both benign fixtures (plain text with identical strings and a clean PE
  header without the indicators).
- Under-specified samples with fewer than two usable strings fail closed with `RuleTooWeak`.
- IOC extraction separates external IPv4 addresses from loopback/private addresses tagged
  `internal`.
- Incident timelines preserve chronological order and compute positive dwell time across NIST
  phases.
- Containment requires a valid token, does not double-isolate a host, and records every accepted
  call in its audit log.

## What this does not prove

- **Malware detection efficacy.** All fixtures are synthetic text/byte blobs; real malware uses
  packing, obfuscation, and polymorphic strings that require analyst tuning against a corpus.
- **Production YARA tuning.** Generated rules are a starting artefact, not a vetted ruleset.
- **Real endpoint containment.** `MockIsolationAPI` is an in-memory mock; this package has no
  EDR client and makes no outbound network calls.

## Tests

```bash
.venv/bin/pytest -q tests/test_ir_agent.py
```
