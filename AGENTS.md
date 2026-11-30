# AGENTS.md — rules for agents working in this repo

Protected file. A factory slice must not edit it.

1. Work one slice at a time. Change only files named in the slice plan's
   `## Target files`. Anything else is out of scope and the process gate will reject it.
2. Tests must pass offline. Do not add network calls to a test; the autouse socket guard
   fails them. Live-model checks belong behind the `live` marker.
3. Deterministic core first. A package's core must produce a useful result with no model.
   Model output is advisory and must be parsed into a typed object before use.
4. Never invent a capability. If a package cannot prove something on this hardware, write
   it in the package README under "What this does not prove".
5. No new runtime dependency without naming it in the slice plan. Current runtime surface
   is pydantic and cryptography; stdlib otherwise.
6. No real credentials, no real breach data, no third-party targets. Fixtures are
   synthetic and committed.
7. A skipped test is not a pass. If a check cannot run, it fails or the slice documents
   the limitation explicitly.
8. Commit messages: `feat(<slice>): <what>`. One slice per merge.
