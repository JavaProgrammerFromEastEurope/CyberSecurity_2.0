# WP01 R212.1 — Astra handoff, 28 декабря 2026

Продолжение [R210.1](WP01_R210_HANDOFF.md), parent Git dba782b127d30d2c851f648e1fcdaf204de07f95. Документальный checkpoint R211–R212.1, не импорт product source или release authorization.

## Текущее состояние
- **35/37 functional (94,59%), 35/38 formal (92,11%)**. F01-09.05 (приоритет), F01-10.05, F01-07.05 OPEN. WP02 NOT_OPENED; Stage71 HOLD; Production BLOCKED/NO-GO.
- Новый exact wheel **2.45.25+wp01.r211**, SHA-256 `c6aaa15185b1119493fa1b6bd8365e8712f2d5fd4ad7761fb7aae1132ea40de1`. На этой сборке 156 наблюдений по 8/68 маршрутам: 84 R211, включая 6 support, +72 R212 negative-only. 897 direct scoped на старом 2.45.25 ведутся отдельно, не перенесены автоматически. 68 parser names unchanged, 60 current wheel routes remain without direct evidence.
- R212.1 accepted ZIP `CyberSecurity_2.0_WP01_R212_1_NATIVE_INTAKE_NO_GO.zip`, 8 723 584 bytes, SHA-256 `9d3b661ffe5d31f5acc49fc32dc8f5b17b8d3f063f1d8c17178448c2b70a8e64`. R212 candidate SHA `0f133e50daa9fa36ded841fb41279d647685c3d59d816c556afb19dedccf6dec`. R212 raw SHA `d22ce81160377c5b47922ee09234c526a97c13d8ce5d71da65ea8f2511810e37`.
- Verified original external SHA, CRC and nested manifests: R212.1 31, R212 candidate 34, R212 raw 14, R211.2 16, R211.1 54, R211 candidate 64, R211 raw 20, recovery index 1. Three archived R211/R212 intake output sets match byte-for-byte; wheel SHA/CRC verified. No additional product execution.

## R211.1 — четыре исправления ручной доставки
Candidate R211 SHA `4d8fdec3bcc1577cbd84bd9d41c36ad2211052633593c19f4e8fdc78d9ca8f00`; raw SHA `a07192a4d8c4b62eaa8e0ec60282152b1ff4b4cfe23d3f129f0e75d4445ae989`. 91/94 package files unchanged versus previous wheel, three changed: `__init__.py`, `cli.py`, `notifications.py`. Two manual CLI handlers and shared delivery function changed. Full runtime equivalence not claimed.

- Baseline local pilot showed four defects: manual deliver/retry with foreign active lease or quarantine produced HTTP 204. R211.1 ARM64: all four scoped fixes accepted, 12/12 expected refusals before sending. 15 concurrent scenarios, one successful local delivery each; on ownership change after 503 former owner stops, new lease preserved.
- 3 cycles of 17 scenarios/28 CLI: 84 direct (78 target +6 support), 42 exit0, 42 expected exit2. 33 TLS1.3 loopback requests (21 HTTP204, 12 HTTP503). Exit0 with outcome failed does not count as delivered. Case-by-sequence TLS assignment is inferred from order, not original explicit scenario IDs.
- Git parent remains original tree version 2.45.0. R211 compares 94 package files with historic Git reference: 69 same, 21 changed, 4 wheel-only; no original tree identity. Candidate modifications not yet incorporated into Git due to Gate NO-GO. Astra should review exact SHA-pinned source delta, not overlay it blindly.
- R211.2 evidence inventory recovery: prior incomplete Mac index was resolved in R212, no matching qualifying operational evidence in searched scope; not proof that no evidence exists elsewhere. No need to repeat the search in same scope. Raw local inventory retained privately, not published.

## R212.1 — 72 ARM64 expected refusals
6 commands x 4 cases x 3 cycles. All 72 exit2, empty stdout, expected stderr. 48 notification guard refusals and 24 job mode refusals; no real scanners/external deliveries. Python audit hooks recorded zero SQLite opens or forbidden network/subprocess events in controlled product interval. 36 empty homes unchanged and 36 seeded state comparisons unchanged. 63/72 cross-platform full row matches; 9 retry records differ in before/after hashes across platforms, within each call unchanged. No claim of byte-equivalence for those nine DBs (full snapshots unavailable). No new qualified strace or independent hardware attestation. Three 19-test strict intake regressions archived; product not rerun by intake.

## Остаток F01-09.05
[Six-route operations table](wp01/R212_1_OPERATIONS_6.tsv):
| Route | R211 direct | R212 refusals | Operational qualifying |
|---|---:|---:|---:|
| alert deliver | 33 | 12 | 0 |
| alert retry | 21 | 12 | 0 |
| alert worker | 3 | 12 | 0 |
| alert worker-once | 6 | 12 | 0 |
| job run | 9 | 12 | 0 |
| scanner-worker | 6 | 12 | 0 |
| Total | 78 | 72 | 0/6 routes |

Priority: reconcile operational requirements with approved specification, existing authorized evidence and exact candidate binding. Four notification routes need linked sender/recipient outcome, retry/dedup/lease proof. Two job routes need authorized execution and linked result artifacts; current candidate refuses production mode. Do not start real external delivery or scanners under current lab constraints. Six-route proof is not full product acceptance; 60 routes still require current-version qualification or approved equivalence. F01-10.05 requires full unintended-write evidence; audit-hook/snapshot checks are not complete syscall audit. F01-07.05 requires independent release authorization after functional gate; WP02 remains closed.

Preserve prior PASS/FAIL, pilot failures, RAA, 233 RTM, 38 F01, 68 CLI, 26 CONFIG. No repeat of completed R211/R212 tests. Published only aggregate documentation, SHA catalog and scoped case receipts; no code/wheel, raw evidence, private paths or credentials. Prior CI #267 427 PASS, 7 same FAIL, 16 SKIP, three other Python jobs cancelled. 
