# SECURITY — sec-portfolio

## Threat Model

- THREAT-001: A model-generated finding is wrong and a reviewer treats it as proof. The
  portfolio's credibility depends on findings being reproducible without the model.
- THREAT-002: An offensive package (fuzzer, crescendo, CI gate) is pointed at a system we
  do not own, creating legal exposure and collateral damage.
- THREAT-003: The credential package stores or correlates real breached secrets, turning a
  defensive tool into a handling-stolen-data problem.
- THREAT-004: A framework audit publishes an unpatched vulnerability and exposes users
  before a fix ships.
- THREAT-005: A model response is parsed as data and reaches a shell, a file path, or an
  outbound request without validation, giving a prompt-injected payload execution.
- THREAT-006: The factory builder, validator and security reviewer share one model family,
  so a shared blind spot passes a slice that an independent reviewer would reject.
- THREAT-007: A sealed-weight implementation leaks plaintext to disk or logs while
  claiming encryption.

## Authentication

- The auth broker implements OAuth2 client credentials for machines. Client secrets are
  read from the environment by the CLI and never written to a report.
- Tokens are HS256 JWTs signed with a per-broker key, carrying `sub`, `scope`, `iat`,
  `exp`, `jti`. Lifetime is capped at 300 seconds.
- No package authenticates to a third-party service. The local model endpoint is called
  with a key read from an environment variable.

## Authorization

- Least privilege is enforced at token issuance: the broker issues only the scopes the
  client is registered for, and rejects a request for any other scope.
- The MCP guard applies a tool allowlist per agent identity and denies a call whose
  arguments would escalate privilege, for example a shell tool invoked with a path outside
  the declared workspace.
- Factory phases use the Pi phase policy: builder gets read/edit/write/bash, validator gets
  read/bash, security gets read only, harness gets no tools.

## Secrets

- No secret is committed. Fixture secrets are obviously synthetic strings, and a test
  asserts the fixture corpus contains no high-entropy real-looking key.
- The enclave package derives its key from a passphrase supplied at runtime and never
  persists the passphrase.
- The factory secret scan runs in the security round on every slice.

## Dependencies

- Runtime: `pydantic` for schema enforcement, `cryptography` for AES-GCM and HMAC.
- Dev: `pytest`, `ruff`.
- Optional: `yara-python` for rule compilation; the YARA test skips only if the module is
  absent, and the slice plan records that as a known limitation rather than a pass.
- No dependency is added without naming it in the slice plan. The factory dependency guard
  runs on every merge.

## Incident Response

- A leaked fixture secret or a real credential in the repo: stop the slice, rotate the
  affected value, and record the incident in docs/adr/.
- A package that reaches the network in a test: the socket guard fails the suite; the
  slice does not merge until the call is removed or moved behind the live marker.
- A HIGH security finding in the factory round: the merge is blocked. The finding is
  fixed in the same slice or the slice is abandoned and re-planned.
- A disclosure-relevant framework finding: keep it private, notify the maintainer, and
  start the 90-day window recorded in the framework audit report.

## Controls

- CTRL-001: Every acceptance criterion names a command, and the process gate blocks a
  plan whose criterion has no command.
- CTRL-002: A socket-blocking autouse fixture fails any test that opens an outbound
  connection.
- CTRL-003: Offensive packages ship fixtures only and a README that states the authorized
  use boundary; live-model tests require an explicit `--live` marker.
- CTRL-004: The credential package refuses a corpus that is not marked synthetic and
  contains no reset code path at all.
- CTRL-005: The framework audit report carries a disclosure state field and refuses to
  emit a public artifact while that state is `embargoed`.
- CTRL-006: Model output is parsed into typed objects before use; no model string reaches
  a shell, path, or URL without passing a validator.
- CTRL-007: The single-model waiver is recorded as an ADR and the deterministic gates stay
  enabled, so a shared blind spot cannot disable the verify hook.
- CTRL-008: The enclave package writes only ciphertext plus a nonce and a measurement; a
  test scans the output directory for plaintext weight bytes.
