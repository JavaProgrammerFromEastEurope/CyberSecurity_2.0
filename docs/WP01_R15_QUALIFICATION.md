# WP01 R15 — Offline qualification candidate

Status: WP01 BLOCKED_PARTIAL; WP02 NOT_OPENED; production BLOCKED/NO-GO.

This commit advances the previously published WP01 R8 source to the R15 candidate. It preserves the exact R15 module bytes and includes offline test scripts as qualification references. No new release acceptance or independent attestation is claimed.

Changes since R8:
- stricter offline output, input and database alias checks;
- offline evidence and history validation, bounded file access and descriptor-relative atomic publication;
- rotating log and worker preflight safeguards;
- fail-closed production-mode and delivery configuration validation;
- API configuration validation.

The selected candidate is version 2.45.0; its qualified wheel SHA-256 is `afe3441e6ed026c23e0a99eccf36c8cf7351021a5a127039dfeaa959a3d8d1b6`.

Recorded prior qualification evidence: 2,802 selected successful executions (not unique tests), including 978 native; 48 historically qualified scoped traces and six newly submitted traces pending qualification. Three R15 local and three native cycles yielded 53 successful cases per cycle. No new runs were performed to prepare this Git publication.

Coverage bookkeeping: 233 RTM rows, 38 F01 children, 68 CLI leaves, 26 configuration rows. F01 diagnostic scope 33/38 (5 remaining); historical formal credit 29/38 (9 remaining). The independent release binding and full no-unintended-writes audit are not complete. These counts do not measure engineering effort.

All detailed qualification matrices, raw evidence, historical failures, reports and original archives remain in the cumulative private qualification materials, not this public source commit. The offline scripts are qualification references; their exact installed-wheel runner requires the original pinned wheel and environment. CI does not replace native evidence or the acceptance gate.
