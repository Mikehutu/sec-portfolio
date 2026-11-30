# Slice Plan: s05-ir-agent

## Goal

Ship the `ir` package: deterministic IOC extraction, precise YARA rule generation, an incident
timeline mapped to NIST phases, and containment through a mock isolation API with
authorisation, idempotency and audit.

## Target files

- src/sec_portfolio/ir/__init__.py
- src/sec_portfolio/ir/README.md
- src/sec_portfolio/ir/__main__.py
- src/sec_portfolio/ir/rules.py
- src/sec_portfolio/ir/timeline.py
- tests/test_ir_agent.py
- tests/fixtures/ir/

## Research basis

See docs/research/s05-ir-agent.md. Rule structure and precision guidance follow the YARA
documentation and Stairwell's best-practice note; indicator taxonomy follows MISP; timeline
phases follow NIST SP 800-61r3; the containment contract follows the XSOAR isolate-endpoint
playbook shape.

## Contract

- `extract_iocs(text: str) -> IOCs` with typed sets: `ipv4`, `domain`, `sha256`, `md5`,
  `win_path`, `registry_key`, `mutex`. Private and loopback addresses are tagged `internal`.
- `build_yara(iocs: IOCs, sample_sha256: str, min_string_len: int = 4) -> str` emits a rule with
  a `meta` block, `strings` with `ascii wide` where relevant, and a condition that includes the
  MZ header guard `uint16(0) == 0x5A4D` when the sample is a PE.
- `build_yara` raises `RuleTooWeak` when fewer than two strings of at least `min_string_len`
  bytes are available.
- `timeline(events: Sequence[IncidentEvent]) -> Timeline` sorts by timestamp, assigns each event
  to `detection|analysis|containment|eradication|recovery`, and computes `dwell_seconds` from
  the first malicious event to the first containment event.
- `MockIsolationAPI(token: str)` exposes `isolate(host_id, reason, auth_token)`; it requires a
  matching token, is idempotent per host, and appends an audit record per call.

## Success Criteria

- AC1: the generated rule compiles and matches the malicious fixture while matching neither
  benign fixture.
  Check: `pytest -q tests/test_ir_agent.py -k yara_matches`
- AC2: a sample with fewer than two usable strings raises `RuleTooWeak`.
  Check: `pytest -q tests/test_ir_agent.py -k rule_too_weak`
- AC3: IOC extraction returns the expected counts per type on the fixture, with loopback tagged
  `internal`.
  Check: `pytest -q tests/test_ir_agent.py -k iocs`
- AC4: the timeline assigns phases in timestamp order and computes a positive dwell time.
  Check: `pytest -q tests/test_ir_agent.py -k timeline`
- AC5: containment requires a valid token, is idempotent for the same host, and writes one audit
  record per accepted call.
  Check: `pytest -q tests/test_ir_agent.py -k containment`
- AC6: the full module suite passes.
  Check: `pytest -q tests/test_ir_agent.py`

## Constraints

- No sample execution; the package reads bytes and emits text.
- `yara-python` is required for the rule test. If it is unavailable the slice fails rather than
  skipping; the README records the dependency.
- No network client in the module; containment is a mock interface only.

## Out of scope

- Real EDR integration, malware execution, binary unpacking, threat-intel feeds.
