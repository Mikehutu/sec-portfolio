# Coordinated disclosure policy

Applies to slice 12 (`frameworkaudit`) and to any finding produced by this repository.

1. Findings stay private until the maintainer has been notified and a fix has shipped, or
   until the agreed embargo expires.
2. The default embargo is 90 days from the notification date, aligned with common
   coordinated-disclosure practice. A shorter window requires the maintainer's agreement.
3. The report carries a disclosure state: `embargoed`, `notified`, `fixed`, `published`.
   The report writer refuses to emit a public artifact while the state is `embargoed`.
4. No exploit payload is included in any report. Reproduction steps are limited to what a
   maintainer needs to confirm the issue.
5. If a maintainer does not respond within the embargo, the operator decides whether to
   publish a minimal advisory with no weaponised detail, and records that decision in
   docs/adr/.
6. Nothing in this repository is a substitute for the maintainer's own advisory process.
