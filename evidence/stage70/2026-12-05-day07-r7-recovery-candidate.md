# Stage 70 — R17 DAY07 EXTERNAL ROOT R7: Recovery candidate

Development checkpoint, 2026-12-05. Production **BLOCKED / NO-GO**.
DAY07 remains open; DAY08 and Stage71 are not opened. No new release number.

## Candidate changes
- Canonicalize the temporary ledger fixture path using strict resolution; retain rejection of noncanonical paths and insecure directory permissions.
- Add owned-root exit/reap diagnostic correlation with PID, parent, process group, start identity, native zombie observations, monotonic chronology and observation digest. Preserve sticky errors, PID reuse/reparenting checks and global coverage. Do not promote global UNVERIFIED solely from the receipt.
- Refine strict shutdown sequencing and ACK/EOF timing; preserve existing 120/30/3/1-second and specialized budgets.
- Preserve independent authority fail-closed admission, including rejection of caller-supplied positive claims. No independently commissioned TPM, protected nonce consumption, independent monotonic floor, trusted clock, OS MAC or mandatory production IPC proof.
- Preserve historical evidence and exact dependency pins; restore three previously missing priority evidence archives. No Ubuntu UTM or SIP changes.

## Exact candidate release pins
| File | Bytes | SHA-256 |
| --- | ---: | --- |
| Stage70_R17_DAY07_R7_RECOVERY_CANDIDATE_SOURCE.zip | 19792 | 4b05f76d4182a950ba575d5787c94c1043df6f26144b026b932bf0bb750e01af |
| Stage70_R17_DAY07_R7_RECOVERY_CANDIDATE_QA.zip | 6573269 | 749eebeeb7fe8682a0e9256a630518848a4ab33ac2f5c2ba428bed034ac45cdd |
| Stage70_R17_DAY07_R7_RECOVERY_CANDIDATE_CHECKSUM.zip | 1881 | 06e5bbe78c6bd135b14168b22526a06be70862698eafa992df64225fc35d306a |
| R7_RECOVERY_MAC_COMPLETE_INPUTS.zip | 88026366 | 861618bab57e10e8232d6be4514e38c6b37454723ef4ac4bd146b278e838d086 |
| Run_R7_Recovery_Mac.command | 1474 | 5e1f00dcb156cfe36defe1fe5c6fc454f75e2a12c5a2182ce7d54c65917f6123 |
| Auto_Run_R7_Recovery_Mac.command | 212 | 4cfb2467399ee34a3229e373974caaf59773d1aeb8b36cb433fbb89df96b8760 |

SOURCE is a pinned overlay, not a standalone distribution. The 12 original inputs are required for exact hydration. The complete transport package contains 17 mandatory files and a manifest; it is not itself a less-than-10 MB release ZIP. All 17 input hashes and 15 ZIP CRC checks reverified for this publication. Both launcher scripts pass Bash syntax checks. Candidate runtime manifest SHA-256: `47edccf0489d90ec000d289b16fdabcfe96e6e1927eef46109369e9f962362ca` (375 entries; predecessor manifest 369 entries).

## Changed source inventory (SHA-256 after overlay)
| File | SHA-256 |
| --- | --- |
| legacy_close_r7/observer.py | 4af9eb41d1369ed894672ced529a4230d469e0e8722095e1bd624807bb09ab92 |
| legacy_close_r7/run_matrix.py | 7e1d914fc4bfea5c57c65335bdfb56e27bb2afdf2fa227528186b880ac5759b9 |
| legacy_close_r7/test_new.py | cc54ca923b25a3833f8a46f30fb033bed4b229e9a219ee556fba6aebe66c76fe |
| recovery_r7/exit_reap.py | fd518c2cbf67e4ba797ef4bf953c9ea6cef0ad483612257da3c715df1b75f99f |
| recovery_r7/monitor.py | d2779ca0674565d0d8662bafe5d6328325e1bde26b2587aafd9ef607ecb98fcc |
| recovery_r7/test_directory.py | e00660aeae0d8b0a140b00bc7c33a5785932baef26edc7d003af6b6477ff11c6 |
| recovery_r7/test_reap.py | b0358468418c3e30a06b56d88e168da9a93ddf2dd46ba6bb3e9c17ebccd0e385 |
| recovery_r7/test_shutdown_adapter.py | ebf935ee3024c4bb4efb95b7081fc2b287ce67993a2f7decaf1cd05006883b10 |

## Archived QA (not newly executed for publication)
| Run | PASS | Elapsed seconds | Admission |
| --- | ---: | ---: | --- |
| Initial targeted | 24/24 | — | Targeted only |
| Targeted 1 | 43/43 | 12.669 | Targeted only |
| Targeted 2 | 43/43 | 12.565 | Targeted only |
| Targeted 3 | 43/43 | 11.942 | Targeted only |
| Full matrix attempt 1 | 72 partial | — | INTERRUPTED, controller exit 4 |

Full cumulative regressions: **0/3 complete**. No new accepted cumulative PASS. Historical targeted fixture QA: 63/63; historical Darwin LAB: 1119/1152 with 30 errors and 3 shutdown failures; full Darwin admission 0/3. Native observation and quiescence defects remain open. No new native macOS run. Launcher help and negative smoke passed historically; full launcher execution and atomic export are not verified for this candidate.

## Historical dependency recovery
Three intake archive pins:
- Darwin final intake: d830c2c783a619e924efc193dd778ea90a7a992cf181739d48cde6d1acc95380
- Historical dependency intake: 15978bd828a7154b11865a89be30117b53994528da9ee550a36b2e3801579fc8
- Service admission historical intake: 872d5ff91da6cf96f7a5f3fef7214a8728982fcc52028a21bcd7491041ff6a86

Priority dependencies recovered: 7/7. Historical union coverage: 61/61, not simultaneous original-byte availability. Physical availability recorded at last registry audit: 12/61. Library metadata discovery is not independent SHA verification; raw-byte retrieval of missing originals was denied. Preserve all historical failures, timeouts, receipts, and 163 verified manifest records.

## Admission ledger
- 36,824 recovery PASS + 28,472 historical PASS + 5,501 imported Darwin PASS = 70,797 accepted PASS; 134 historical regressions. Do not double-count archived, targeted or partial results.
- Independent G18: 0/6. R2 hold ACTIVE.
- DAY08 requirements: 6 PASS, 8 PARTIAL, 12 OPEN (26 total).
- Inherited readiness estimate: 45%, not a measured certification result.
- KNOWN_LAB_GAP_FULL_ROLLBACK_NOT_PREVENTED.
- Production BLOCKED/NO-GO.

Public sanitized evidence checkpoint only, following the existing repository publication boundary. Runtime sources, full archives, original receipts, keys and personal paths remain separate. Existing CI is not modified or bypassed. A successful repository CI does not establish R7 full regression or production admission.
