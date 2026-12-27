# WP01 R208.1 — накопительная передача Astra (27 декабря 2026)

Продолжение [R174 handoff](WP01_R174_HANDOFF.md), parent Git `26cecf3f39f2150644b0fdfc9d3dec0958dd3fff`. Документальный checkpoint R174–R208.1, не релиз и не автоматическое принятие исходников. Предыдущие handoff R135/R174 сохранены.

## Точное состояние

- **35/37 functional (94,59%), 35/38 formal (92,11%)**. Новый формальный credit 0. WP02 NOT_OPENED; Stage71 HOLD; Production BLOCKED/NO-GO.
- Текущий candidate wheel 2.45.25 SHA-256 `f6bcc2c174cb11ddaabc597eecf782ef83c7e43eee24b5bb4d372cfef6fa4592`. Git parent `src/cybersec/__init__.py` проверен: 2.45.0. Не отождествлять историческую Git версию с wheel.
- 2.45.21 SHA-256 `592ede89d427de7659e5f8e7463fd237d6ab2c325adf3f8e1b308dfe570d7ad0`: 537 scoped direct CLI, 68/68 routes (64 limited positive, 2 demo-only, 2 diagnostic NO-GO); 48 wrapper separately. Не full acceptance; не автоматический transfer на 2.45.25.
- 2.45.25: 309 scoped direct invocations / 16 из 68 routes; 52 historical-only. R206 213/8; R207.1 +60/5; R208.1 +36/3. Суммы проверены по матрице.
- Последний архив: `CyberSecurity_2.0_WP01_R208_1_NATIVE_API_LIFECYCLE_NO_GO.zip` (4 384 440 bytes), SHA-256 `9efd7931630d18ebccc213a4921be1a6ac78d742164b423ab5f9cc07b131c653`. Raw SHA `466e510d767f93b3753a3c27ccbab5d1accc304fd9819873c14eb03f0d825db7`; candidate SHA `1388c5414949a59fb9bea1c8a94e4110da4dba9e0e3eb940b34ccc921fff5954`; три детерминированных аудита SHA `7bf14c33bec56030c69cca4f9bc7ba7c3cfbf989d1622697cef1481233ce6802`. Прямые проверки Ubuntu ARM64, Python 3.14.8.

## Что сделано после R174

| Ревизия | Фактический результат и польза | Граница |
|---|---|---|
| R174–R176 | 9 fresh-init, 9 hot-journal cases, 12 alias/RESERVED read-only; корректные создания и отказы | scoped .21 |
| R177–R179 | R177 BLOCKED до dispatch (stdin), R178 147/180 passed; 33 recovery cases с ошибкой oracle; R179.1 33/33 recovery after oracle correction | 48 wrapper results отдельно, НЕ штатный report export; сохранить исходные FAIL |
| R180–R184 | 72 local CLI, 48 history/publication, 36 reports, 48 FQ08/FQ09, 6 host diagnostics | диагностики NO-GO не product success |
| R185–R187 | 45 loopback API, 48 local HTTPS sink +3 lifecycle, 27 demo-only/negative scanner-worker; без внешних сервисов | synthetic/demo; реальный scanner/delivery не квалифицирован |
| R188–R189 | 528 direct CLI, затем +9 exact positives (3 release, 6 report export); классификация 62→64 positive scoped, 537/68 | 48 wrapper отдельно; исторические отказы и preflight FAIL сохранены |
| R190–R194 | полный no-unintended-writes audit оставался OPEN; выявлена partial publication, синхронный rollback и crash boundary FAIL | 2.45.22 исправляет scoped synchronous publication; R194 crash gaps реальны, не скрывать |
| R195–R198 | 2.45.23 journal recovery, R196 boundary failures; 2.45.24 correction, 24/24 scoped boundary tests, 27/27 concurrent same-directory | реальный power loss, hostile same UID не доказаны |
| R199–R202 | 2.45.24 cross-directory partial publication/residue FAIL; .25 scoped retry/recovery & concurrent publication: 30/30, 60/60 (6 исходных oracle FAIL retained/requalified), 45/45 | два имени не атомарны одновременно; actual multi-filesystem/power-loss не доказаны |
| R203.1 | 12 pairs/24 CLI; 12 commits, 12 losers zero bytes, 82 RESERVED denials | очередь/cancel scoped |
| R204.1 | 12 pairs/24 CLI; 6 canonical findings, 18 observations, 6 events, 24 commits/6 rollback | scoped database mutation, не arbitrary scanner input |
| R205.1 | 12 own process crashes +18 recovery/refusal/clean init (30 CLI), 42 DB images; explicit recovery SQLite-owned journal retirement | non-hot rollback journal, не power loss/no hostile same-UID guarantee |
| R206 | 18 accepted volumes, 15 candidates, 15 raw; 348 traces, 948457 lines, 4896 raw manifest entries; 213 direct/8 current | original F01-10.05 full requirement still OPEN_PARTIAL |
| R207.1 | 60/60 native (5 routes); 15 RESERVED reads, 45 pre-SQLite alias refusals, 120 byte-identical DB images, 30 RO opens, 540 guard controls | exact private lab fixture only |
| R208.1 | 9/9 lifecycle, 18 API starts/stops, 9 same-port restarts, 6 interrupted own GETs, 18 remote CLI, 9 HTTP 401, 27 identical DB images, 36 traces/82534 lines/144 controls | isolated API only; no observed residual listener/child; worker/sink/demo and OS residual open |

## Product delta and integration

R206 established exact static delta 2.45.21→2.45.25: 88 unchanged product files, 3 changed (`__init__.py`, `cli.py`, `validation.py`), 3 new publication modules, 0 removed. R207/R208 did not change product wheel. Source delta describes distinct recovery/publication candidates, not an authorized merge. Preserve all raw FAILs, including R177/R178, R191/R194/R196/R199, and R201 original oracle failures; never count a corrected oracle as a new independent native run. R208 preliminary local oracle discrepancy was preserved and corrected without product modification.

Published documentation only. Obtain exact authorized artifacts from owner using filenames and SHA index; check CRC, manifest, wheel RECORD and source correspondence before any integration. Do not copy raw Evidence, local paths, private credentials, binaries or unaccepted candidate product source into Git. No force push, scanner or external delivery. Neither Gate failure nor limited scoped results certify production. Prior CI #263: 427 PASS, 7 historical FAIL, 16 SKIP. Check fresh CI independently; code changes require gate.

## Astra next actions

1. R209: remaining isolated lifecycle/OS effects in permitted lab, no repeat of R208 API scenarios. Preserve exact outcomes; don't overclaim universal confinement.
2. F01-10.05: reconcile residual worker/sink/demo lifecycle and FD/mapping/sidecar effects with full original no-unintended-writes criterion; mark untested scope explicitly.
3. F01-09.05: complete qualified current-version delta and distinguish synthetic, diagnostic, historical and actual operational contracts. No real external scanner/delivery under current lab constraints.
4. Only after functional acceptance 37/37, F01-07.05 independent signed conclusion with exact release binding. WP02 closed until actual gate.

## Supporting files

- [Archive index (89 exact SHA records)](wp01/R208_ARCHIVE_INDEX.tsv), [historical Native 172–187](wp01/R208_HISTORICAL_NATIVE_172_187.tsv), [Native 191–205](wp01/R208_NATIVE_191_205.tsv)
- [68 CLI matrix](wp01/R208_CLI_DELTA_MATRIX_68.tsv), [current cohorts](wp01/R208_CURRENT_COHORTS.tsv)
- [Source delta](wp01/R208_SOURCE_DELTA_SUMMARY.json), [blockers](wp01/R208_BLOCKERS.tsv), [remaining plan](wp01/R208_NEXT_DELTA_PLAN.tsv)
