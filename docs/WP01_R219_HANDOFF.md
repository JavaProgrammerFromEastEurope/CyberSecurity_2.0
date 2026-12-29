# WP01 R219.1 — Astra handoff, 29 декабря 2026

Продолжение [R212.1](WP01_R212_HANDOFF.md), parent Git `ea6d18a7fa209396d519f5c9843cdbb0b8aaf377`. Документальный checkpoint R213–R219.1, без подмены product source и без выдачи release approval.

## Текущая готовность

- Функционально **35/37 (94,59%)**, формально **35/38 (92,11%)**. F01-09.05, F01-10.05, F01-07.05 OPEN. Эксплуатационная приёмка 0/6. WP02 NOT_OPENED до 38/38; Stage71 HOLD; Production BLOCKED/NO-GO.
- Точный текущий wheel: **2.45.25+wp01.r218**, SHA-256 `c0c7ea90ed2e12522dc33945c9da56acd20e10c09613613482180178b39964b6`, 867920 bytes. R219 не менял продукт. 95 payload files, 105 installed RECORD entries заявлены, parser inventory 68, 38 F01, 233 RTM и 26 CONFIG inherited. Полное тождество Git tree и wheel не доказано; исходники Git остаются отдельной базой 2.45.0.
- R219.1 accepted ZIP 9 794 089 bytes SHA-256 `4593ab820c49bdb0c6f4cb28ed3c04e12c6cf0164c80c4acab812265f9720a20`. Независимо сверены внешний SHA, CRC, уникальность имён, полный состав и хеши manifest, обе цепочки R219.1 и R217.1 до pin R212.1, raw manifest JSON и RECORD трёх найденных wheel. Точный R217.1 архив 9 991 097 bytes SHA `06072eea5c0ad3340b02026cf7c18ccb847972fd0a1c9edaa83084f09e01edc2` хранится отдельно (R218 содержит pin, а не весь R217.1 ZIP). R217 wheel SHA указан в принятом STATUS, его отдельный wheel в просмотренных архивах не найден; не утверждаем новый byte-level аудит этого wheel. Прежняя цепочка R212.1 сверена по ранее принятому SHA, без повторного переаудита ранней истории.
- Источники и числа: [реестр SHA](wp01/R219_1_ARTIFACTS.tsv), [сводные STATUS](wp01/R213_R219_STATUS.json), [R213.1 CLI](wp01/R213_1_CLI_68.tsv), [R219.1 шесть сценариев](wp01/R219_1_SCENARIOS_REDACTED.tsv), [операционные остатки](wp01/R219_1_F01_09_05_6.tsv). Raw ZIP, SQLite, private paths, credentials и неприемлемые binaries/source в Git не импортированы.

## Накопительный результат R213–R219.1

| Этап | Подтверждённое | Границы |
|---|---|---|
| R213.1 | Exact .r211: 228 новых ARM64 +156 предыдущих =384 observations, 68/68 routes; 129 exact/93 dynamic/6 host-dependent; 3×24 intake tests; 27 API requests incl 3 HTTP401 | 66 routes with exit0, 2 host diagnostics exit3; 76 pilot excluded; 0 operational; 897 old .25 separate |
| R214 | Сверка 111 alert calls (63 R211+48 R212); 33 local POST, 30 sequence-only; исправления Mac verifier (Bash, optional Python 3.9+); 3×28 checks | 2 прежних Mac launch refusals и pilot FAIL сохранены; 0 independent receipts; no new product calls |
| R215.1 | Exact .r215: 15 CLI, 33 request UUID/receipt links, 21 expected HTTP503, 12 applied, 12 isolated receiver DB, 3 ARM64 cycles | Исторические .r211 384 calls не перенесены автоматически; local TLS only |
| R216.1 | Same .r215: 21 CLI, 30 attempts, 24 both/3 receiver-only/3 sender-only, 12 effects, 0 duplicates | Sender journal incomplete after controlled kill; exactly-once NOT_ESTABLISHED |
| R217.1 | Exact .r217: 21 CLI, 30 attempts, 27 finalized, 3 UNKNOWN, 27 durable receiver records (12 apply/15 dedup), 3 rollback, 0 lost intent; 3×22 intake | 3 UNKNOWN matched in lab, original records unchanged; no external independent proof |
| R218.1 | Exact .r218: 33 CLI diagnostics (6 positives across 3 incidents, 27 expected refusals), no new delivery, 3 nonce /3 UNKNOWN retained; 3×33 intake | Reconcile only pinned lab snapshots from R217; input byte hashes stable; no hardware attestation |
| R219.1 | Same .r218: 12 CLI, 27 HTTPS attempts, 18 rollbacks, 6 first applications, 3 prevented duplicates, 24 SQLite images, 9 durable receipts; 3×39 intake tests | Loopback + observer on same VM, not independent operational receiver; no product modifications |

R219: six initial deliver calls returned exit0 with result failed after three rollbacks each. Retry acknowledged all six. Three retry_ack cases applied and returned 204 on same UUID; three retry_lost applied without response, then received 204 on distinct UUID, no duplicate apply. Candidate join count 243 by key/body, 42 with receiver, 9 with attempt UUID; only nine durable receipt links, not 243 deliveries. Facts apply to the observed sample, not a general exactly-once guarantee. Test counts for importers/local pilots separate from native product calls. R218+R219 exact .r218: **45 scoped CLI calls across 3 routes**, no automatic inheritance of 68/68 execution on .r211 or prior products. No new qualified strace claimed.

## Astra — следующий приоритет R220

1. **F01-09.05:** пользователь требует полную проверку, включая эксплуатационные режимы (28.12 13:14 UTC). Принятые loopback, demo and expected refusals не заменяют эксплуатационный допуск. Сверить ранее сохранённые авторизованные журналы, их происхождение, привязку к точному wheel SHA и полноту; не повторять R213, R215–R219 без новой причины. Четыре alert route требуют подтверждения отправителя, очереди и независимо контролируемого получателя, с однозначным UUID, хешем, результатом применения и provenance. Для двух job routes отдельно нужна проверенная авторизация и документированные результаты разрешённых режимов; сохранить deliberate fail-closed. Никаких внешних запусков, сканеров, AWS или изменения policy в рамках handoff.
2. **Change impact:** инвентарь 68 не равен direct runtime coverage текущего .r218. Рассмотреть прежние 384 .r211, 36 .r215 и 21 .r217 CLI по зависимостям, не переносить кредит автоматически. Сверить только uncovered/impacted contract results с pinned candidate; preserve all historical FAIL and expected denials.
3. **F01-10.05:** полный residual OS write/FD/mmap/sidecar и lifecycle audit по утверждённому scope ещё открыт. Снимки SQLite не доказывают отсутствие промежуточных записей. Сохранить строгий read-only и только ранее согласованное исключение обычных WAL effects.
4. **F01-07.05:** лишь после 37/37 functional независимое release binding/authorization к точному SHA. WP02 не открывать. Git source integration only after Gate; никакого force push.
5. Если новые native tests действительно нужны, сохранять привычный Mac launcher пользователя: exact N/H/Z under Downloads, SHA256 before extraction, mktemp, internal SHA256SUMS verification, bundled Run_WP01_Rxxx_Native_From_Mac.command ZIP+SHA. Отдельная загрузка .command не требуется. Не требовать повторной отправки уже принятых Evidence.

Исторические FAIL, RAA, exact archived artifacts и прошлые статусы сохраняются через pin R212.1 и две накопительные цепочки; этот commit публикует только агрегированные документы. Никакого нового функционального или формального зачёта.
