# Stage 70 — R17 DAY07: Guest Evidence Admission Hardening

Work date: 2026-12-03 (UTC evidence archive date). Published as a historical checkpoint, not a backdated Git commit.

## Verified release pins

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Stage70_R17_DAY07_GUEST_HARDENING_SOURCE_LT10MB.zip | 327528 | 83a0a08fe8175dd9fc3b3389aa83ba3cca23395372bb0f15b7211160cb9f36eb |
| Stage70_R17_DAY07_GUEST_HARDENING_QA_AND_EVIDENCE.zip | 424317 | 35f63f227ce738e3d9cecf2da61ada862284d219062bd29244b255e0dffed501 |
| Stage70_R17_DAY07_GUEST_HARDENING_SHA256_CHECKSUM.zip | 15763 | 8476a9e63a3fe6fae6606743900a58bb8610999c259808f48a93396730b6b61e |
| evidence(20261203-205502).zip (Darwin) | 66946 | 9b34d6638b9ffa3c29d9e8c7ae515232ad510cf927916f21b4b6974ca3f16713 |
| linux_evidence.zip (inside QA) | — | 93281500055260b7048c0322d9eb14359a68f6c6cc211d2724320e4fdb3b005d |

Mandatory external PROFILE_ISOLATION dependencies:
- SOURCE: 9997725 bytes, 13f8fb0956ead055978a20567abc3d0768ebd5a93358b205b1349c60e704febf
- QA: 9993184 bytes, 80400aa49b036b7f0eeb8b844739618b008a782dd7973f59fbfb9deab88da5c2
- CHECKSUM: 9994592 bytes, 28644cc3c56df7d01240c5b97f5b6fd03559ffd733b88c14063c168cd492398b

Rechecked seven exact ZIPs: CRC PASS, 138/138 manifest entries match (77 release + 26 external + 35 Darwin). Linux evidence ZIP also passes CRC. All three raw unittest logs on each platform report Ran 201 tests / OK; run receipts report exit 0 and GROUP_ESRCH.

## Engineering progression

DAY07 recovery sequence: quiescence and live recovery; initialization lifecycle and legacy fork recovery; cross-version and cross-platform completion; dependency reconciliation and transitive content review; runtime boundary and entrypoint binding; Python environment recovery; production profile isolation; service admission and transient lifecycle recovery; journal completion; Darwin ABI path recovery; guest hardening.

Guest Hardening adds strict guest receipt V2, descriptor-relative AppArmor inventory with fail-closed read errors, read-only service-manager transport observation, protected staging admission, and bounded lifecycle evidence accounting (8 MiB raw budget, including 2 MiB cleanup reserve). The previous ABI fixture portability defect was recovered in ABI_PATH_RECOVERY. Earlier failed, timed-out, interrupted and SIGHUP evidence remain part of the private historical chain.

## Regression checkpoint

| Platform | Executions | Runner elapsed seconds |
| --- | ---: | --- |
| Linux | 603/603 PASS | 41.939 / 38.305 / 36.588 |
| Darwin | 603/603 PASS | 6.752 / 4.037 / 3.419 |
| Total | 1206/1206 PASS | six completed matrices |

Historical cumulative accounting from the release ledger: 6312 PASS in 63 fully successful matrices, including Linux 3549 and Darwin 2763; 588 partial Darwin PASS and 9 historical Darwin FAIL retained separately. The reported 1176 negative admission scenarios in this release are not additional unit test counts. These historical totals are carried forward, not a fresh replay of all historical suites.

## Acceptance state

- Stage 70 OPEN; DAY04 OPEN; DAY05 NOT_ADMITTED; DAY06 PRE_ADMISSION; DAY07 CONDITIONAL_DEVELOPMENT.
- DAY08 and Stage71 NOT_OPENED.
- Guest Ubuntu preflight NOT_RUN; live systemd/journald NOT_RUN; AppArmor enforcement and same-UID production protection NOT_VERIFIED.
- G18 independent prerequisites 0/6; historical dependency availability 191/216 (inherited, not freshly audited).
- Production BLOCKED/NO-GO.
- Evidence budget is logical raw bytes, not a journald filesystem quota. Durable cleanup under runner SIGKILL and complete staging ACL review remain open.

This public commit records sanitized evidence and release pins only, consistent with the earlier repository checkpoints. Raw archives, local paths and the private source tree are not uploaded. No production authorization or independent guest attestation is implied.
