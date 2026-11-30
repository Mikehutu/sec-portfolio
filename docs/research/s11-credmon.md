# Research — s11-credmon

## Question

How do defenders find out that a credential has leaked without becoming a handler of stolen
data, and what does the law say about breached personal data?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| Have I Been Pwned [1][2] | Breach and password search, including a k-anonymity range API for passwords | The k-anonymity pattern: send a hash prefix, compare suffixes locally | Sending real credentials to a third party, and any bulk download |
| TruffleHog [3][4] | Secret discovery, classification, and live validation across repos and filesystems | Detection taxonomy (key type, location, validity) and the "verify before alerting" idea | Live validation against provider APIs; that is an outbound call we do not make |
| AWS IAM key rotation guidance [5][6] | Rotate access keys on a schedule and on suspicion; prefer temporary credentials | The inventory model: key id, owner, age, last-used, rotation state | Actually calling AWS APIs |
| GDPR breach notification, EDPB guidelines 9/2022 [7] | Defines personal-data breach handling and notification duties | The legal frame: leaked credentials are personal data and trigger duties | Legal advice; the README is not counsel |

## Technique notes

The k-anonymity pattern [1][2] is the only defensible way to check a password against a public
corpus: hash the secret, send only the first five characters of the hash, receive a list of
suffixes, and compare locally. The server never sees the full hash, and the client never sends
the password. Our package implements the client side of that pattern against a **local**
synthetic corpus, so no request leaves the host:

- Corpus records: `{id, synthetic: true, secret_hash_prefix, secret_hash_suffix, source,
  first_seen}`.
- The matcher hashes a candidate secret with SHA-256, splits the hex digest into a 5-character
  prefix and a suffix, looks up the prefix bucket, and compares suffixes in constant time.
- A record without `synthetic: true` causes the loader to refuse the corpus. There is no flag
  to override this.

IAM inventory matching is on identifiers, not secrets: an access key id (`AKIA...` shape) and
a key fingerprint. A match produces a finding with the key id, the owning principal, the key
age, and the corpus source. The output is notification-only: the report has a
`recommended_action` field with text such as "rotate the key and review last-used", and the
codebase contains **no reset or rotation call at all**. A test asserts zero actions of that
kind exist, which is stronger than asserting a counter is zero.

Legal boundary. Leaked credentials are personal data when they identify a person, and the
EDPB guidelines describe breach handling and notification duties [7]. Handling a corpus of
real stolen credentials creates obligations and risk that a portfolio project has no business
taking on. That is why the scope is synthetic-only, local-only, notification-only. The README
states this is not legal advice and not a compliance control.

## Feasibility on our hardware

Pure Python (`hashlib`, `hmac`, `json`). No Tor, no network, no breach download. The synthetic
corpus is committed and clearly marked. Tests assert the loader refuses a non-synthetic record.

## Design decisions forced by the research

1. Synthetic-only corpus, enforced by the loader; a real corpus cannot be loaded.
2. k-anonymity shape retained even though the corpus is local, so the code matches the real
   pattern a reviewer would recognise.
3. Matching is on identifiers and fingerprints, never on plaintext secrets in logs.
4. Notification-only. There is no reset code path to disable; it simply does not exist.
5. The legal boundary is documented, including the fact that this is not a compliance control.

## Claims we can make

- The matcher finds a planted synthetic credential and reports one match with zero reset
  actions.
- The loader refuses a corpus that is not marked synthetic.
- Hash comparison is prefix-bucketed and constant-time on the suffix.

## Claims we cannot make

- Detection of real breaches; the corpus is synthetic and local.
- Legal compliance with GDPR or any other regime.
- Credential validity; we do not call provider APIs to test a secret.

## Sources

1. Have I Been Pwned API documentation — https://haveibeenpwned.com/api/v3/
2. HIBP Pwned Passwords range search (k-anonymity) —
   https://skmtc.dev/haveibeenpwned/apis/have-i-been-pwned-api-v3/docs/range/:prefix/get
3. TruffleHog repository — https://github.com/trufflesecurity/trufflehog
4. TruffleHog documentation — https://trufflesecurity.com/docs
5. AWS, "Update access keys" —
   https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html
6. AWS IAM best practices — https://aws.amazon.com/iam/resources/best-practices/
7. EDPB Guidelines 9/2022 on personal data breach notification —
   https://www.edpb.europa.eu/system/files/documents/2023-04/edpb_guidelines_202209_personal_data_breach_notification_v2.0_en.pdf

Fetched: 1; search-result only: 6
