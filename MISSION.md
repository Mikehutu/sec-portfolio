# MISSION — sec-portfolio

Twelve runnable AI-security packages in one monorepo, built and verified by
`sdd-factory` with a local model. The point is not the pitch. The point is that every
claim in the README of a package is backed by a command that exits 0 on a clean
checkout, and by a factory ledger record that names the artifact.

## Non-negotiable rules

1. **Deterministic core, model at the edge.** Every package has a pure-Python core that
   runs with no model and no network. Model calls sit behind one interface and are
   scripted in tests.
2. **No live third-party targets.** Offensive tooling runs against fixtures in this repo
   or against our own local endpoint. No scanning, fuzzing, or jailbreaking a system we
   do not own.
3. **No stolen data.** Credential work uses synthetic corpora only. We do not scrape,
   store, or correlate real breached credentials.
4. **Disclosure before publication.** Framework findings stay private until the
   maintainer has had a disclosure window and a fix has shipped.
5. **No silent failure.** A check that cannot run is a failure, never a skip that reads
   as green.
6. **Honest hardware claims.** We do not claim SGX/TEE isolation on hardware that cannot
   provide it. The enclave package ships a provider interface and a mock attestation
   path, and says so.

## Definition of done for a package

- `pytest -q tests/test_<package>.py` exits 0 from a clean clone.
- The package CLI runs on the shipped fixture and writes machine-readable output.
- The factory merged the slice with the process gate and security round passing.
- The package README states what it proves and what it does not.
