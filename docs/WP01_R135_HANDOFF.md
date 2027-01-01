# WP01 R135.1 — 25 декабря 2026: передача Astra

Документальный checkpoint после R67 (65a24b72c7b3c9dedfd80cf82d26f9fc77d743ee). Сводка квалификации R68–R135.1, включая реальное исправление конкурентного finding merge и проверку его зависимого replay. Это не синхронизация исходного дерева, не выпуск и не допуск в production.

## Gate и идентичность версий

- F01: **35/38 (92,11%)**; функциональные критерии без отдельного независимого заключения: **35/37 (94,59%)**. Зачёты относятся к ранее принятым версиям и scope. F01-10.03 и F01-10.04 зачтены по зарегистрированным контрактам 2.45.3. Новых формальных зачётов в R68–R135.1 нет.
- WP02 NOT_OPENED; Stage71 HOLD; Production BLOCKED/NO-GO.
- HEAD ветки prework_cybersecurity на момент подготовки имеет src/cybersec/__init__.py версии 2.45.0. Нельзя объявить этот Git tree идентичным wheel 2.45.14 или 2.45.15.
- 2.45.14 wheel SHA-256: fe468bcb4a859009e7e03d9de3d428604ae51304559e66621b2b4f1e82956f3a.
- 2.45.15 кандидат R134 wheel SHA-256: 218dca93527cf8c995bd85564061c7bfcaa4a9579577dffe4486d2381a4edc87. Кандидат собран из точного предыдущего wheel; две сборки побайтно совпали. Из 90 продуктовых файлов 88 неизменны, 2 изменены (repository.py и __init__.py), dist-info/RECORD пересчитан. Это не исходный Git checkout.
- 54/68 direct scoped на точной 2.45.14 (52 positive scoped, 2 diagnostic NO-GO). 14 operational/service routes вне разрешённого объёма. На 2.45.15 **2/68 direct scoped Native** (finding add, artifact replay), не автоматический перенос 54/68.

## Фактический результат и польза Evidence

| Серия | Подтверждённое изменение/контракт | Граница |
|---|---|---|
| R68–R77 | Контроль io_uring, local CLI, RBAC/SQLite effects, точечное отделение логических изменений от rollback/WAL; исторические FAIL сохранены | R68 изолированные kernel controls не доказывают product admission; WAL exception только в принятой области |
| R78–R86 | Убраны лишние writable opens/временные копии из выбранных export; hash gate artifact validate; защищённые read-only проверки; R86 безопасно остановлен при отсутствии native capability | не все read-only маршруты и не весь kernel profile |
| R87–R96 | FD provenance, libffi exact identity, Landlock/seccomp guard, read-only уведомления и integrity, ABI и PDF publication | исторические predispatch/PDF FAIL не преобразованы в PASS |
| R97–R107 | Scoped local mutations, queue, init/compare, artifact import/replay, history, две diagnostic host-preflight ветки | 54/68 scoped, 14 operational вне scope; registry R107 — 1431 actual rows, 123 original FAIL |
| R108–R113 | Exact 2.45.14 validate/FQ08, отчётность и итоговая reconciliation | R113: 1536 rows, 123 original FAIL, 621 guarded PASS; 7/68 direct на .14 |
| R114–R121 | Delta на .14: artifact, inventory/alerts, integrity/history, публикация, init/compare | byte-identical read-only, ограниченные разрешённые write effects |
| R122–R130 | SQLite/alert/queue mutations, FQ09 negative и positive, required/kernel-required WAL, VFS refusals | R128.1 key mismatch invalidated: 9 original FAIL + 12 runner PASS без строгого credit; исправленный R128.3 отделён |
| R131 | 2088 исходных результатов: 1536 baseline + 552 delta; 531 новых qualified scoped PASS; 132 original FAIL и 12 invalidated runner PASS; 61 raw Native archive; 1152 guarded scoped PASS across versions | не 68 полностью принятых маршрутов |
| R132.1 / R132.3 | 12 исходных пар FAIL до CLI из-за неподходящего stdin FD; исправлен launcher без ослабления guard; 12/12 Native pairs, 24 CLI, 88 реальных RESERVED denials до unlock; 12 проигравших без байтовых записей | local queue, один победитель, rollback DELETE, не hostile races |
| R133.1 | 12/12 Native pairs, 24 CLI/транзакции, 93 RESERVED denials до unlock, 947376 разрешённых байт; два distinct targets, target dedup, queued jobs и distinct findings/observations | только synthetic local metadata, не выполнения jobs |
| R134 baseline / R134.1 | На .14 контролируемое совпадение read-before-write: 12/12 local forced FAIL, шесть IntegrityError при новых fingerprint, lost merge в существующих. Исправленная .15: 12/12 Native pairs, 24 транзакции, 115 RESERVED denials после точного transaction marker до unlock | 24/24 отдельные guarded CLI на synthetic fixture; не независимая production attestation |
| R135.1 | 18/18 Native, 9 разрешённых мутаций, 9 byte-identical DB, 36 snapshots, 227 manifest entries, 54628 strace lines, 162 controls, 572088 разрешённых transaction bytes | scoped replay, в т.ч. две observations одного fingerprint; не атомарность всего multi-item replay |

Не суммировать единицы пар, отдельных CLI, strace, контрольных отказов и продуктовых критериев. R131 baseline (2088 rows) не переписан; пост-R131 cohorts вынесены отдельно. 12 FAIL R132.1 и 12 local forced FAIL R134 сохраняются независимо от следующих PASS. Historical 4164 PASS и 1377 Native PASS остаются в первоначальных когортах; ни один показатель не даёт нового формального F01 credit.

## Дефект, исправление и передача source-кандидата

В методе Repository.add_finding исходной 2.45.14 SELECT по fingerprint предшествовал первой операции записи, и два процесса могли выбрать stale state. Кандидат R134 добавил BEGIN IMMEDIATE непосредственно перед этим SELECT внутри существующего connect context. Выбор, insert/update merge, observation и commit теперь выполняются в одной writer-транзакции. Ранее существующий commit/rollback из connect не изменён. Не изменена принятая последовательная семантика merge.

Точный candidate/source delta предоставлен владельцу как отдельный проверяемый пакет. Astra должна восстановить точный оригинальный source tree и сопоставить wheel/метаданные/дифф, а не накладывать исправление вслепую на Git 2.45.0 и не менять версию публичного дерева без согласованного gate. Статический анализ выявил вызовы в finding add, artifact replay и job run. Последний находится вне разрешённого operational scope. 88 неизменных файлов не являются достаточным доказательством runtime equivalence.

## Что необходимо для закрытия WP01

1. F01-09.05 OPEN: полный семантический контракт 68 зарегистрированных маршрутов, exact current artifact и согласованный scope. 14 operational/service маршрутов не допускаются текущим лабораторным профилем; не считать parser/diagnostic-only или historical witnesses полноценной приёмкой.
2. F01-10.05 OPEN: exhaustive route-by-route filesystem effects и конкурентные сценарии, rollback при отказах на новой transaction boundary, WAL/SHM lifecycle, descriptor/inode, applicable external contracts. Учитывать исключение SQLite sequence и ограниченно принятую семантику WAL только для согласованных обычных mutation-capable NO-OP (не strict read-only). Не ослаблять защиту.
3. F01-07.05 OPEN: только после функционального gate — независимая авторизация, независимая key custody, detached signature и exact release binding, source/wheel/native evidence. Synthetic FQ09 не заменяет независимую авторизацию.
4. Следующий запланированный рабочий шаг R136: ограниченный rollback test новой транзакции 2.45.15 (не повторять завершённые R134/R135 Native проверки). WP02 не открывать.

## CI, архивы и границы публикации

CI предыдущего HEAD [#260](https://github.com/JavaProgrammerFromEastEurope/CyberSecurity_2.0/actions/runs/51561364267) проверен: Python 3.11 failure, 7 failed, 427 passed, 16 skipped, 9 subtests passed; 3.12/3.13/3.14 cancelled. Семь ошибок: manifest checks, четыре fake response close, API refusal regex и offline verification schema metadata. Это исходный незелёный baseline; не доказательство новой регрессии от docs-коммита и не замена Native acceptance.

- docs/wp01/R135_ARTIFACT_INDEX.tsv: 173 записи контейнеров (104 R113 index, 54 R131 delta, 15 direct ZIP проверены в текущем handoff), только публично пригодные имена и SHA. Индекс не утверждает повторную проверку всех nested historical volumes. R135.1 archive SHA-256 ad4b0b8b23ce019f0225bdb9de21345cb87a1a1d9add9115c918ffae7d417d38, 7049000 bytes; локально сформирован, CRC/SHA проверены, сохранение в библиотеку владельца отклонено из-за квоты. Оригинальный Native R135 raw archive получен и проверен.
- docs/wp01/R135_CLI_EVIDENCE.tsv: 68 routes, исторический scope .14 и exact scoped .15.
- docs/wp01/R135_R131_REGISTRY_SUMMARY.tsv: агрегирован исходный 2088-row registry без raw outputs.
- docs/wp01/R135_R131_FAIL_INVALIDATED.tsv: 132 original FAIL + 12 invalidated runner PASS, исходные результаты не преобразованы.
- docs/wp01/R135_POST_R131_RECEIPTS.tsv: прямые новые когорты с типом единицы и SHA.
- docs/wp01/R135_F01_ACCEPTANCE.tsv: 38 критериев с 35 historical internal credit и тремя OPEN.
- docs/wp01/R135_CONFIG_DELTA.tsv: 26 предыдущих зарегистрированных config решений, новый wheel не переквалифицирован.
- docs/wp01/R135_DELTA_CALL_SITES.json: byte-level product delta и статическая карта места вызовов, не runtime equivalence.

Исходные candidates, raw Evidence, личные данные, ключи, настройки, бинарные файлы и рабочий diff не включены в публичный docs-only commit. Оригиналы получать через авторизованный архив владельца и сверять SHA. Никаких внешних сканирований, фактического запуска заданий, внешней доставки или изменений политики/production не делать в ходе этого handoff.
