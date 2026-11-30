# Slice Plan: s11-credmon

## Goal

Ship the `credmon` package: a credential-exposure monitor that matches a synthetic breach corpus
against a local IAM inventory, using k-anonymity-style hash bucketing, and emits a
notification-only report with no reset or rotation code path.

## Target files

- src/sec_portfolio/credmon/__init__.py
- src/sec_portfolio/credmon/README.md
- src/sec_portfolio/credmon/__main__.py
- src/sec_portfolio/credmon/matcher.py
- src/sec_portfolio/credmon/report.py
- tests/test_credmon.py
- tests/fixtures/creds/

## Research basis

See docs/research/s11-credmon.md. The k-anonymity pattern follows HIBP; the detection taxonomy
follows TruffleHog; rotation guidance follows AWS IAM practice; the legal boundary follows EDPB
guidelines 9/2022. Real breached credentials are refused by design.

## Contract

- `load_corpus(path: Path) -> list[CorpusRecord]` raises `NonSyntheticCorpus` if any record lacks
  `synthetic: true` or if any record carries a plaintext secret.
- `CorpusRecord(id, synthetic, hash_prefix, hash_suffix, source, first_seen)`.
- `hash_secret(secret: str) -> tuple[str, str]` returns the first five hex characters and the
  remaining suffix of the SHA-256 digest.
- `match(inventory: Sequence[IamKey], corpus, candidates: Sequence[str]) -> ExposureReport`.
  `IamKey` carries `key_id`, `principal`, `created_at`, `last_used_at`.
- `ExposureReport` fields: `matches`, `checked`, `corpus_source`, `recommended_actions`.
- `render(report) -> str` produces a notification-only text report.
- There is no reset, rotate, or disable function in the package. The report only recommends.

## Success Criteria

- AC1: the fixture corpus with one planted candidate produces exactly one match.
  Check: `pytest -q tests/test_credmon.py -k one_match`
- AC2: the report contains zero action records; the module exposes no callable whose name
  contains `reset`, `rotate`, or `disable`.
  Check: `pytest -q tests/test_credmon.py -k no_actions`
- AC3: a corpus record without `synthetic: true` raises `NonSyntheticCorpus`.
  Check: `pytest -q tests/test_credmon.py -k synthetic_only`
- AC4: hash bucketing returns a five-character prefix and the correct suffix, and comparison is
  constant-time.
  Check: `pytest -q tests/test_credmon.py -k hashing`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_credmon.py`

## Constraints

- No network, no Tor, no breach download, no real credential.
- The corpus is committed and clearly marked synthetic.
- The README states this is not legal advice and not a compliance control.

## Out of scope

- Dark-web collection, credential validation, automated account recovery, IAM API calls.
