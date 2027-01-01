# Stage 70 — R17 DAY07: CLOCK RECOVERY R2

Development checkpoint, 2026-12-04. Local synthetic QA candidate; production BLOCKED/NO-GO.

## Candidate

- System-wide `clock_gettime_ns(CLOCK_MONOTONIC)`, canonical boot UUID and signed V3 clock-domain binding.
- Legacy V2 compatibility assessment is read-only; no active migration or revival of permits.
- Child-process stdout/stderr retained; injected clock offset reproduces exit 23 / CLOCK_ROLLBACK on Linux. Historical Darwin cause remains unconfirmed.
- Inherited asynchronous journal-writer coverage strengthened; empty journal prefix is rejected. Original 3s, 8s and 120s budgets retained.
- 340 inherited test IDs plus 10 new tests.

## Exact release pins

| Archive suffix (Stage70_R17_DAY07_CLOCK_RECOVERY_R2_) | Bytes | SHA-256 |
| --- | ---: | --- |
| SOURCE_LT10MB.zip | 37277 | 2892754f85c4ead83d872a5271e7bfeb0dd2dbfe8f097055dd85547eba3f8172 |
| QA_AND_EVIDENCE.zip | 2337126 | c4df2ca0be35244cdccadaff91956301625b3b0f1e6425accfd89b6f57eb19d5 |
| SHA256_CHECKSUM.zip | 8257 | 4cf5aac379de7c3243ff05334499d4fde4fc157da1b033779ecf14eae5c70bf1 |

Runtime manifest SHA-256: `618e203de14b285b1f913710fb2c9e87a8ae754a4ce28830167643a7522faefa`.

All three archive hashes, CRCs and 160 package manifest entries reverified for this checkpoint. Exact external historical dependencies remain required.

## Selected source pins

| Runtime file | SHA-256 |
| --- | --- |
| clock_domain.py | ae134b980193f659d7b78ad5ab4f455c4c874dbfc2f299126d1c7c8a5ce2a976 |
| witness_ledger.py | f98660bb139582fe247fc107b20d28aee742683bd88d13a672a5c5b81d71635d |
| legacy_clock_migration.py | 0132d5d3eda91527e956fedde429e4674d4444d517b4617ef488f8bb164db62a |
| test_clock_domain.py | 8aace0468919cef88835e1a3bb5f82d35a730ae085af75ca588dd552ac127a4b |
| noncheckpoint.py | 4b09ce35dca329e3ff3f3bcbfea635d0bdbdc7f1f2883b95adf207deb3993289 |
| test_noncheckpoint.py | 693984ab50c4aecc9f73783ee3bfe49fac2747cbc653245558fa83e52d42f4c0 |

## Archived QA results (not rerun for this publication)

| R2 attempt | PASS | ERROR | Elapsed seconds | Admission |
| --- | ---: | ---: | ---: | --- |
| 1 | 349 | 1 | 87.112 | REJECTED |
| 2 | 350 | 0 | 89.942 | PASS |
| 3 | 349 | 1 | 86.572 | REJECTED |
| 4 | 350 | 0 | 73.978 | PASS |
| 5 | 350 | 0 | 77.848 | PASS |

Three accepted matrices: 1050 PASS. Two rejected matrices: 698 partial PASS, two ERROR (WATCHDOG_READY and inherited authority subprocess deadline). Successful runs are not an uninterrupted streak. All four superseded first-candidate matrices (1400 formal PASS) are preserved but excluded from the accepted ledger. The release QA audit records 21 ledger SIGKILL receipts, 105 lifecycle invocation IDs, six clock samples, 27 child diagnostics and 588 negative admission cases across the accepted matrices.

## Cumulative ledger (inherited plus accepted R2)

- 21147 PASS in 114 accepted full regressions.
- Partial Darwin PASS: 1584; partial Linux PASS: 2766.
- Historical Darwin FAIL: 33; cumulative Linux ERROR: 8.
- 25497 PASS including partial matrices, excluding superseded candidate raw PASS.

## Open gates

- CLOCK RECOVERY R2 Darwin: PENDING; old WITNESS_LEDGER Darwin failures retained.
- Independent protected monotonic root and trusted clock: NOT_PROVISIONED. Joint rollback remains unprotected.
- Active V2 migration and live OS trust-domain enforcement: not verified.
- Historical dependencies: 191/216, inherited; G18: 0/6, inherited.
- Stage 70 OPEN; DAY07 CONDITIONAL_DEVELOPMENT; DAY08 and Stage71 NOT_OPENED.
- PROTECTED HEAD AUTHORITY NOT_STARTED. Production BLOCKED/NO-GO.

Sanitized public documentation checkpoint only. Private runtime source, full ZIPs, raw receipts, keys and personal paths remain separate. No new tests executed, VM changes or policy loads performed for this publication.
