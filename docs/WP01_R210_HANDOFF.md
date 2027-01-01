# WP01 R210.1 — Astra handoff, 27 декабря 2026

Продолжение [R208.1](WP01_R208_HANDOFF.md), Git parent 6eb8b9631c604975435e0569772aa9162d7928ee. Документальная передача результатов R209–R210.1, не импорт wheel или release admission.

## Итог
- WP01 **35/37 functional (94,59%), 35/38 formal (92,11%)**. F01-09.05, F01-10.05, F01-07.05 остаются OPEN; WP02 NOT_OPENED; Stage71 HOLD; Production BLOCKED/NO-GO.
- Exact wheel 2.45.25, SHA-256 `f6bcc2c174cb11ddaabc597eecf782ef83c7e43eee24b5bb4d372cfef6fa4592`. Git 2.45.0; 94 wheel files: 69 same, 21 changed, 4 wheel-only, not original Git source tree. No source modifications in R209/R210.
- Accepted R210.1 ZIP `CyberSecurity_2.0_WP01_R210_1_NATIVE_INTAKE_NO_GO.zip`, SHA-256 `6eb97c08ea24d20d5f16c66c1f8ba253266947babea922d8c4e981c18208181c`, 8 255 047 bytes. Candidate SHA `5d2cb32f4a9aa5146e9ba13b752439b685a181637cf3ccf4ec187a9be653f6e2`. Raw SHA `07fa976eeca6d2ca6f853cfc3dc6b8d1a891d3db19ed5931718518fb2faea437`.
- Verified exact outer ZIP SHA+CRC, 38 outer/70 candidate/29 raw manifest records, 72 R209.2 records, nested R209.1/candidate manifests; three archived R210.1 audit tables and status byte-identical. No additional product execution.

## R209.2 — текущая версия 68/68 scoped
R209 initial BLOCKED before dispatch; R209.1 original raw BLOCKED, 411 checks executed, 267 individual PASS/144 FAIL, 120 runner credited (only whole successful suites). Preserve 27 suite failures and all 144 original case FAIL. R209.2 reaudited same data, no repeat: 411/411 expected outcomes including 3 support API starts, 3 sink traces separately. Parser alignment after PID corrected reversibly; raw evidence unchanged; 267 previous PASS reproduced. 408 additional scoped direct CLI across 52 new routes, 309→717 across all 68. 219 exit0, 189 expected nonzero. No new formal credit.
- 414 trace hashes, 1,065,797 lines, 3,540 controls (including sink), 444 SQLite snapshots, zero FK errors, 99 journal cycles, 1602 journal writes, 468 DB writes, 39 output writes, 21 renames, 25,051 mmap observations, no observed shared writable mapping. Scope is recorded syscalls and window only, not universal confinement. 
- Accepted R209.2 SHA `83e4f0a8ec5398dac9edb002d843db556bd770ccbeae25090da17a35a91950c6`; original R209.1 raw pin `1ddd158272b69d415176e4c8376321d6d048d6b5ea17fa719156c2d211bfd3dd` preserved. Full raw R209.1 archive NOT embedded in latest volume; its previous verification is recorded by R209.2. Do not silently substitute it.

## R210.1 — connected flow + negative contracts
3 accepted ARM64 cycles on Linux/Python 3.14.8, 99 new flow invocations and 81 denials across 38 unique routes; 717→897 direct scoped, all 68. 816 help/syntax invocations and 1698 parser checks separately; not added to direct count.
| Scope | Routes | Prior | Added | Total |
|---|---:|---:|---:|---:|
| Local | 52 | 567 | 102 | 669 |
| Loopback API | 8 | 69 | 54 | 123 |
| Loopback HTTPS | 4 | 48 | 12 | 60 |
| Demo/refusal | 2 | 27 | 12 | 39 |
| Host NO-GO | 2 | 6 | 0 | 6 |
| Total | 68 | 717 | 180 | 897 |

Exit totals: 468 exit0, 78 exit1, 285 exit2, 6 exit3, 57 SIGKILL, 3 SIGTERM. Expected results are not all successes. 9 confirmed local deliveries, 18/18 TLS1.3 request receipt bindings, 33 API requests incl. 3 HTTP401 refusals, demo-only scoped. CLI exit0 for failed delivery is not proof of delivery; validate outcome field and history. 19 acceptance-tool tests in each of 3 runs, separate from product runs. No new qualified strace in R210.1; do not extend F01-10.05 conclusion with these results. Original R210.1 archive includes prior R209.2 exact; earlier FAIL retained.

## Next steps for Astra
1. F01-09.05: all routes have exact-current-version direct scoped claims; six constrained routes (alert deliver/retry/worker/worker-once, job run, scanner-worker) total 99 direct calls under synthetic boundaries. The eight loopback API routes and two diagnostic NO-GO routes also have bounded evidence. Resolve full applicability against approved specification or existing permitted evidence; no automatic credit or external scanner/delivery in current lab. No need to rerun R209/R210.
2. F01-10.05: residual full no-unintended-writes audit beyond observed syscall window and profile. R209.2 improves coverage; R210.1 has no new qualified strace. Preserve ordinary mutation WAL exception scoped to unchanged logical data; strict read-only unchanged.
3. F01-07.05: independent release authorization bound to exact candidate SHA after functional 37/37. Keep WP02 closed.

The Git branch remains product version 2.45.0. Commit only documentation, not candidate wheel/code, raw logs, credentials or binaries. Previous CI #265: 427 PASS, 7 same FAIL, 16 SKIP, Python 3.11 completed; 3 other jobs cancelled. Production gate NO-GO; no force push.
