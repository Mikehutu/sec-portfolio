# credmon — synthetic-only credential exposure monitor

> **In Plain English (ELI5):** How do you check if a key appears in a leak list without ever sending or logging the actual key? You hash it, look up only the first 5 characters (k-anonymity, like Have I Been Pwned), and compare the rest locally. `credmon` demonstrates this safely on **synthetic-only** data and only sends notifications—never touching real accounts.

Matches a local IAM key inventory against a **synthetic-only** hashed breach corpus using
k-anonymity-style SHA-256 prefix bucketing and constant-time suffix comparison, and renders a
**notification-only** report.

**Refusal & scope boundary:** Real breached credentials, Tor scraping, dark-web collection,
and automated password resets or key rotations are **refused by design**. `load_corpus`
rejects any record without `synthetic: true` or with any plaintext secret field, and the
package contains zero reset, rotation, or account-disable code paths.

**Legal disclaimer:** This package is a software demonstration only. It is **not** legal
advice and **not** a GDPR, EDPB 9/2022, or enterprise compliance control.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.credmon \
    --corpus tests/fixtures/creds/synthetic_corpus.json \
    --inventory tests/fixtures/creds/iam_inventory.json \
    --candidates tests/fixtures/creds/candidates.json
```

Exit codes: `0` no matches, `1` one or more matches reported (notification-only), `2` invalid
or non-synthetic input.

## Contract

- `hash_secret(secret: str) -> tuple[str, str]` — returns `(prefix_5_hex, suffix_59_hex)` of
  the lowercase SHA-256 digest.
- `load_corpus(path: Path) -> list[CorpusRecord]` — requires `synthetic: true` on every record
  and rejects plaintext secret fields with `NonSyntheticCorpus`.
- `match(inventory, corpus, candidates) -> ExposureReport` — looks up each candidate's 5-hex
  prefix bucket and compares suffixes with `hmac.compare_digest`. Never stores candidate text
  in the report.
- `render(report) -> str` — renders a notification-only text report with manual follow-up
  recommendations and zero executed actions.

## What this proves

- A planted synthetic candidate produces exactly one match with zero automated actions.
- Any corpus record lacking `synthetic: true` or carrying a plaintext field raises
  `NonSyntheticCorpus`.
- Hash bucketing produces a 5-character SHA-256 prefix + 59-character suffix and compares
  suffixes in constant time.
- No callable exposed anywhere in `sec_portfolio.credmon` performs reset, rotate, or disable
  actions.

## What this does not prove

- **Real breach detection.** The corpus is synthetic and local; no external feeds or dark-web
  sources are queried.
- **Credential liveness.** The module never calls AWS/GCP/Azure IAM APIs.
- **Regulatory compliance.** Not legal advice and not a breach-notification control.

## Tests

```bash
.venv/bin/pytest -q tests/test_credmon.py
```
