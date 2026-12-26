# WP01 R174 — передача Astra, 26 декабря 2026

Продолжение предыдущего checkpoint [R135.1](WP01_R135_HANDOFF.md) (`bd231e345f86d87dc36415ae828dd2853bed0180`). Документальный handoff R136–R174, не синхронизация product source tree, публикация релиза или допуск в production.

## Текущее состояние и точные артефакты

- **35/37 functional (94,59%), 35/38 formal (92,11%)**. Нулевой новый формальный зачёт. F01-09.05, F01-10.05 и F01-07.05 OPEN. Предшествующие зачёты (в том числе F01-10.03/10.04 на 2.45.3) не расширены автоматически.
- WP02 NOT_OPENED; Stage71 HOLD; Production BLOCKED/NO-GO.
- HEAD Git `prework_cybersecurity` до handoff: `bd231e345f86d87dc36415ae828dd2853bed0180`, файл `src/cybersec/__init__.py` содержит 2.45.0. Не отождествлять это дерево с wheel-кандидатами.
- 2.45.20 exact wheel SHA-256 `7e5c174bc2304824301db40efee42cb934ba05400979d5c2640dc171b02be615`: 68/68 **scoped** CLI, 729 cases (681 R168 + 24 R169 + 24 R170), 12 отдельных crash cases R171. 52 local positive + 8 isolated local API + 4 synthetic HTTPS + 2 demo-only + 2 diagnostic NO-GO; не full acceptance.
- 2.45.21 exact wheel SHA-256 `592ede89d427de7659e5f8e7463fd237d6ab2c325adf3f8e1b308dfe570d7ad0`: 3/68 scoped direct Native, 36 CLI (30 init, 3 report export, 3 alert release); 65 исторические с доказанной статической дельтой, НЕ Native 2.45.21.
- R172 candidate SHA-256 `2731ffab2dfffbfa9a232e4c141baa3941b87993b4976df73239c285d7e4189c`; R172.1 audit ZIP SHA-256 `df0462c80be7b56d4e91dada3c29d3caf638938a3824d5fc97ec7e57b65f6699`.
- R173 exact audit ZIP SHA-256 `299ff23ff8be6cc693363dfaf19daeed635fd000c1768e7f9eba69a1bb6be496`.
- R174 candidate `CyberSecurity_2.0_WP01_R174_FRESH_INIT_NO_GO.zip`, SHA-256 `48b75236430c77cb9605c568aad30faf27e9c896ac33cb6dce081dfaf34c61c8`, 2160132 bytes. Native Evidence пока PENDING; не rerun уже завершённые R172 проверки.

## Изменения и фактическая польза

| Серия | Подтверждение / исправление | Ограничение |
|---|---|---|
| R136–R137.1 | Rollback contract, затем 9 Native chains/18 CLI; 9 lock probes; исторические исходники/FAIL сохранены | ограниченные локальные сценарии .15 |
| R138–R143 | Partial replay сохраняет committed prefix; повторный replay показывает неидемпотентность observations; .16 исправлена дубликация evidence fragments, конкурентный merge подтверждён | R139 идемпотентность 0/9; R143 не нашёл явного контракта дедупликации observations, не удалять историю |
| R144–R146 | .17 нормализует explicit aware ISO UTC observed_at; неизвестное/naive не заменяется временем replay; 27/27 Native logical, 21+21 guarded CLI | корректное время не равно глобальной идемпотентности |
| R147–R151 | Убраны лишние writable opens из read-only risk preview (.18), comparison (.19), governance/status (.20); старые 108 и 24 RW opens и 6 backfill inserts отмечены отдельно | только проверенные library/read-only сценарии |
| R152 | 21 archive volume audited, 327 delta receipt rows, 285 guarded/42 logical only, 18 raw Native, 896235 trace lines; 86 из 90 product files одинаковы .14/.20 | 0 direct .20 на этой точке; нельзя переносить older Native |
| R153–R162 | 561 exact .20 CLI cases; batch read-only, reports, integrity, local SQLite/alerts; 36 R159 original FAIL requalified по точному per-PID parser, сохранены; 2 host diagnostics NO-GO | 54/68 scoped, а не полноценная приемка; diagnostic exits не product success |
| R163–R168 | Reconciled all 68; R164 initial blocked (нет product); R165 local isolated API 45, R166 synthetic loopback HTTPS 48 +3 lifecycle, R167 synthetic demo 27; R168 681 exact CLI rows, 2043 actual outputs, 1,748,278 CLI strace lines | реального scanner/external service не запускали; два demo, два diagnostic |
| R169.1 | 12 pairs/24 CLI local queue, 82 RESERVED denials before unlock; 12 losers 0 bytes; один winner/terminal transition | не exhaustive hostile races |
| R170.1 | 12 pairs/24 CLI finding/replay/evaluate, 111 RESERVED denials before unlock, 24 commits +6 rollback | разрешённое SQLite sequence исключение, не все process lifecycles |
| R171.1 | 12 own-process crash cases, 12/12 data preservation; 6 non-hot journal оставались после штатного init; 6/12 FAIL quiescence. SQLite-owned probe устраняет journal | не power loss; исторические FAIL не переписаны |
| R172.1 | 36/36 exact .21 Native, включая 6/6 точных прежних отказов recovery, 6 clean init, 24 expected refusals (21 strict без RW opens); 87,757 trace lines, 360 controls, 422 manifest | non-hot rollback journal; настоящий hot journal и same-UID TOCTOU не доказаны |
| R173 | Обе wheel CRC/RECORD 96/97; 88 идентичных product-файлов; 68/68 parser contracts equal, AST CLI после удаления одной ветви идентичен; 15/15 local fresh init cross-version | 65 historical only на .21; static != runtime |
| R174 | 9/9 final local fresh init, 93/93 auxiliary; 6 preliminary local oracle FAIL сохранены и устранены в harness; exact .21 wheel unchanged, runner prepared | native pending; 6 creation, 3 orphan refusal ожидают фактической VM проверки |

## Source handoff (не применять вслепую)

R172 изменил `cybersec/__init__.py` (версия) и одну ветвь explicit `init` в `cli.py`; новый `init_recovery.py`. 88 product files identical, METADATA/RECORD adjusted. Узкая recovery квалификация: только verified non-hot rollback journal; explicit init проверяет identity/shape/integrity under bounded SQLite writer transaction и сохраняет logical data; SQLite-owned retirement journal. Не ручное удаление sidecar, не recovery для read-only. Preliminary wheel не admitted, сохранён в истории. Native R172.1 проверил pinned DB FD close после SQLite unlock; продукт hot/malformed journal не принимает. R173 доказал exact AST delta, 25 маршрутов возвращаются до ветви, 42 проходят мимо/раньше, только init входит в неё. Реальные исторические исходники и signer authorization получать у владельца, SHA validate, сопоставлять с точным Git tree; не overlay на 2.45.0.

## Очередность Astra

1. Получить R174 Native ZIP + SHA от владельца, проверить CRC/manifest, 9 expected/actual, exact wheel, 6 DB creations и 3 orphan refusals, guard/FD/file effects. Не присваивать PASS при отсутствие raw.
2. F01-10.05: остаточная recovery interruption/hot-journal characterization, read-only inode/alias/snapshot under concurrency, атомарность publication и bounded isolated lifecycle; не ослаблять защиту, не использовать реальные данные или внешний сервис. R169–172 результаты не повторять без delta доказательства.
3. F01-09.05: отделять parser, scoped current, historical, demo, diagnostics. Полная операционная квалификация невозможна в ограниченном scope, не увеличивать процент без закрытия критерия.
4. F01-07.05: independent reviewer after functional 37/37, exact release binding and actual signed conclusion. WP02 не открывать.

CI предыдущего HEAD [#261](https://github.com/JavaProgrammerFromEastEurope/CyberSecurity_2.0/actions/runs/51788302702) failure; исторически 7 FAIL, 427 PASS, 16 SKIP. Не считать незелёный CI regression от docs без сравнения.

Опубликованы только handoff, SHA/name index, агрегированные когорты, 68 CLI delta matrix, source-delta summary, блокеры и план. Ни product source, ни wheel, ни raw/private Evidence, credentials, реальные адреса/пути, CI изменения, бинарные файлы или новый релиз в Git не включены. Историческая политика commit-after-gate остаётся для продукта; этот commit документальный.
