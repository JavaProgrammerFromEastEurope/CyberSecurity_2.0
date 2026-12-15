# Stage 70 — R17 DAY07: Durable Cleanup Recovery

Checkpoint date: 2026-12-04. Development incomplete; not a release.

The exact GUEST_HARDENING release and Darwin evidence are pinned in the preceding 2026-12-03 checkpoint. The working candidate contains the following new source files, inspected locally at this checkpoint:

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| durable_cleanup.py | 9034 | 10b2872677b91767b7bb33a9f9f912a44fcaf2f383f4aa54533f2c15287cc1bc |
| lifecycle_evidence_v3.py | 5560 | 7342fa5d0d9a01718c2741a8f33df8386796feff9f03c651e726bfae5523115d |
| staging_v3.py | 1618 | 1578d1de4d77802b69342fc3f47fd0657c80dd143b7aca2fc7bbfe8f593295d0 |
| ubuntu_durable_candidate.py | 7786 | ae9c2e833fce6c89df875ab51afddf35b70dff7e7cb4bb3525aa0430f29c1c25 |

All four files pass Python AST parsing; this is syntax validation only. Candidate objectives include a durable lifecycle recovery journal, independent cleanup transport despite evidence write failures, strict V3 evidence schema, staging ACL and extra-file checks, and bounded overflow receipts. Functional and crash recovery guarantees remain unverified.

## Open verification gates

- Actual SIGKILL recovery, independent cleanup failure tests and staging ACL verification: pending.
- Three strict cumulative regression runs: not run for this candidate.
- Final three release ZIPs and macOS launcher: not completed.
- Ubuntu guest preflight, live systemd/journald and AppArmor enforcement: not verified.
- Historical dependency completeness: 191/216, inherited.
- G18 independent prerequisites: 0/6.
- DAY07 CONDITIONAL_DEVELOPMENT; DAY08 and Stage71 NOT_OPENED.
- Production BLOCKED/NO-GO.

Historical ledger remains 6312 PASS in 63 successful matrices; 588 partial Darwin PASS and 9 historical Darwin FAIL separately retained. No new regression PASS claimed. Overall readiness remains the prior qualitative estimate of 45%, not a measured certification metric.

This is a sanitized public development checkpoint, not a runtime source import. Private source files, raw evidence and historical archives remain separate. No VM modifications, service starts or policy loads were performed for this publication.
