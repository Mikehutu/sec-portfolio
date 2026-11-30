# Research — s05-ir-agent

## Question

What does a defensible first-response artefact look like: which indicators can be extracted
mechanically, what makes a YARA rule precise rather than noisy, how is a timeline built, and
how do we model containment without touching a real endpoint?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| YARA documentation [1] | Rule syntax: strings section plus a mandatory condition, identifiers up to 128 characters | Rule structure and the condition grammar | The full module ecosystem |
| YARA rule best practices [2] | String length, file-type guards, naming, and tuning guidance | Minimum string length, file-type guard, narrow conditions | Vendor-specific style rules |
| MISP [3] | IOC storage and sharing with typed attributes | The indicator taxonomy: ip, domain, sha256, filename, mutex | Running a MISP instance |
| NIST SP 800-61r3 [4] | Incident response lifecycle integrated with risk management | The phase vocabulary we use for the timeline | Organisational process design |
| Cortex XSOAR isolate-endpoint playbook [5] | Automated endpoint isolation as a playbook step | The containment contract: isolate, record, require authorisation | Their platform and integrations |

## Technique notes

IOC extraction is regex plus validation, not a model call: IPv4 with octet bounds, domains
with a TLD shape, SHA-256 (64 hex), MD5 (32 hex), Windows paths, registry keys, and mutex
names. Every candidate is normalised and deduplicated; a private or loopback IP is tagged
`internal` rather than treated as an external indicator.

YARA rules follow the documented shape [1]: a `rule` identifier, an optional `meta` block, a
`strings` block with `$name = "literal"` entries, and a mandatory `condition`. Precision
guidance [2]: strings of at least 4 bytes, a file-type guard when the sample type is known,
and conditions that combine several strings with `and` rather than matching one common token.
Our generator emits:

```
rule SECPORT_<hash8> {
  meta:
    author = "sec-portfolio"
    reference = "<sample sha256>"
  strings:
    $a = "<string1>" ascii wide
    $b = "<string2>" ascii
  condition:
    uint16(0) == 0x5A4D and all of ($a, $b)
}
```

The `uint16(0) == 0x5A4D` guard is the MZ header check, so the rule does not fire on text
files that happen to contain the same strings. Rule text is compiled with `yara-python` when
available; when it is not installed the test fails rather than silently skipping, and the
slice README records the dependency.

Timeline mapping sorts events by timestamp, assigns each to a phase from the NIST vocabulary
[4] (detection, analysis, containment, eradication, recovery), and computes dwell time as
first-malicious-event to containment. Events without timestamps are rejected, not guessed.

Containment is a mock: `MockIsolationAPI.isolate(host_id, reason)` returns a ticket and
records the call. It enforces three properties the real thing must have: authorisation token
required, idempotent by host, and every action audited. No real EDR is called, and the module
has no network client at all.

## Feasibility on our hardware

Pure Python plus optional `yara-python`. The fixtures are synthetic text samples, one
malicious and two benign, each a few hundred bytes. No malware, no binaries, no execution of
samples. Everything runs offline.

## Design decisions forced by the research

1. Rules carry a file-type guard and multi-string conditions; a single common string is not a
   detection.
2. The generator refuses to emit a rule whose strings are shorter than 4 bytes.
3. Timeline phases use an external vocabulary (NIST) rather than invented labels.
4. Containment is an interface with a mock implementation; the audit and idempotency
   properties are tested, not assumed.
5. No sample is executed. The package reads bytes and emits text.

## Claims we can make

- The generated rule compiles and matches the malicious fixture while rejecting both benign
  fixtures.
- IOC extraction is deterministic and unit-tested per indicator type.
- The timeline maps events to phases and computes dwell time.
- Containment calls are authorised, idempotent, and audited against a mock.

## Claims we cannot make

- Detection efficacy on real malware; the fixtures are synthetic.
- That a generated rule is production-ready; a rule needs tuning against a real corpus.
- Any real containment capability; the isolation API is a mock and the module has no EDR
  client.

## Sources

1. YARA documentation, "Writing YARA rules" —
   https://yara.readthedocs.io/en/latest/writingrules.html
2. Stairwell, "YARA Rule Best Practices" — https://docs.stairwell.com/docs/yara-rule-best-practices
3. MISP project, IOC attributes and export —
   https://www.misp-project.org/2024/10/22/MISP_IoC_retrosearch_with_misp42splunk.html
4. NIST SP 800-61r3, Incident Response Recommendations and Considerations —
   https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800%2D61r3.pdf
5. Cortex XSOAR, "Isolate Endpoint — Generic V2" —
   https://xsoar.pan.dev/docs/reference/playbooks/isolate-endpoint---generic-v2

Fetched: 2; search-result only: 3
