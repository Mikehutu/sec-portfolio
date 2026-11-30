# Research — s09-enclave

## Question

What can confidential inference actually guarantee, which hardware provides it, and what can
we honestly build on a host that has no TEE?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| Intel SGX [1][2] | Enclave-based TEE with sealed storage and remote attestation | The sealed-storage and measurement concepts | SGX itself: support was removed from 11th/12th-gen consumer CPUs, and this host has none |
| AMD SEV-SNP [3] | Confidential VMs with an attestation report binding guest measurement, policy, and platform | The report shape: version, guest SVN, policy, measurement, report ID, signature | Running a confidential VM; no AMD SEV-SNP host here |
| ARM CCA [4][5] | Realm-based confidential compute with attestation evidence for the realm and platform | The realm/attestation vocabulary and the idea of delegated attestation | ARM CCA hardware; the GB10 host does not expose realms |
| Anthropic, confidential inference [6] | Trusted-VM inference where data is encrypted except at the point of processing | The threat model: protect data in use from the host operator | Their deployment stack |
| Red Hat, confidential inference with proprietary models [7] | Attested model loading and weight confidentiality | Model-confidentiality as a separate goal from data confidentiality | Their platform integration |

## Technique notes

A TEE provides three things: isolation of computation from the host, sealed storage bound to
the enclave identity, and remote attestation that a relying party can verify [1][2]. SEV-SNP
formalises attestation as a signed report over the guest measurement, policy, and platform
state [3]; ARM CCA does the same for realms with evidence covering the realm, the RMM, and the
platform [4][5].

Our host has none of this. SGX was removed from consumer Intel parts [2], and the GB10 is ARM
without CCA realms. So the package implements the **software contract** a TEE integration
needs, behind a provider interface:

- `TEEProvider.seal(plaintext, measurement) -> SealedBlob` and `unseal(blob)`.
- `SealedBlob` carries `nonce`, `ciphertext`, `tag`, `measurement`, and `key_id`. AES-GCM via
  `cryptography`'s `AESGCM`, 96-bit nonce, 128-bit tag.
- `measurement = SHA-256(canonical(weights_bytes) + canonical(config))`. It is computed over
  the exact bytes that will be loaded, so a single-byte change changes the measurement.
- `MockAttestation.verify(report)` recomputes the measurement and compares; a mismatch returns
  `ATTESTATION_FAILED`. In a real deployment this step is a signature check against a vendor
  root, and the README says so.
- A `PlaintextGuard` refuses to hand out weight bytes unless the caller presents a sealed
  handle that has been unsealed in the current process; the test scans the output directory
  for plaintext weight bytes and asserts zero.

Key handling: the key comes from a passphrase-derived key (PBKDF2-HMAC-SHA256 with a per-blob
salt) in the reference path, or from an injected key provider. Losing the key yields
`KEY_UNAVAILABLE`; there is no recovery backdoor.

## Feasibility on our hardware

Pure Python plus `cryptography`. Everything runs in software; there is no hardware root of
trust, and the README states that in the first paragraph. Tests assert the sealing round-trip,
tamper rejection, and absence of plaintext on disk.

## Design decisions forced by the research

1. No SGX claim. The package is a reference implementation of the TEE contract, not a TEE.
2. Measurement binding is real: SHA-256 over the exact weight bytes and config.
3. Attestation is a mock verifier with the same interface a hardware verifier would have, so
   swapping in SEV-SNP or CCA later is a provider change, not a rewrite.
4. Plaintext access requires an unsealed handle; the guard is enforced in code, not by
   convention.
5. Key loss is a terminal state, reported explicitly.

## Claims we can make

- Weights are sealed with AES-GCM and the sealed blob contains no plaintext weight bytes.
- A tampered measurement is rejected with `ATTESTATION_FAILED`.
- The provider interface is hardware-agnostic and a mock attestation path is tested.

## Claims we cannot make

- Hardware-backed isolation. There is no TEE on this host; the host operator can read process
  memory.
- That the mock attestation is a security boundary; it verifies consistency, not a vendor
  signature.
- Resistance to a compromised OS or a memory-disclosure attack.

## Sources

1. Software Guard Extensions, overview — https://en.wikipedia.org/wiki/Software_Guard_Extensions
2. BleepingComputer, Intel removes SGX from 11th/12th-gen consumer CPUs —
   https://www.bleepingcomputer.com/news/security/new-intel-chips-wont-play-blu-ray-disks-due-to-sgx-deprecation/
3. AMD SEV-SNP attestation report structure (1184-byte report, 672-byte body) —
   https://docs.rs/tenzro-tee/latest/tenzro_tee/amd_sev_snp/report_offsets/index.html
4. Arm, "The Role of Attestation in Arm CCA" —
   https://support.arm.com/documentation/111146/0100/The-Attester-role-in-CCA/CCA-attestation-at-a-glance
5. Arm Learning Paths, "CCA and Attestation" —
   https://learn.arm.com/learning-paths/servers-and-cloud-computing/cca-veraison/cca-attestation/
6. Anthropic, "Confidential Inference via Trusted VMs" —
   https://www.anthropic.com/research/confidential-inference-trusted-vms
7. Red Hat, "Enhancing AI inference security with confidential computing" —
   https://next.redhat.com/2025/10/23/enhancing-ai-inference-security-with-confidential-computing-a-path-to-private-data-inference-with-proprietary-llms/

Fetched: 0; search-result only: 7
