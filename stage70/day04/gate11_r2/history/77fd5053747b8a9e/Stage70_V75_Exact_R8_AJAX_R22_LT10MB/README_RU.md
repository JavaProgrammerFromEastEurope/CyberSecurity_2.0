# Cyber Security 2.0 — Stage 70 V75 R22

**Exact R8 Evidence Restoration & Mandatory AJAX Remote Admission**

Статус: **Stage70 BLOCKED/NO-GO**, **Production BLOCKED/NO-GO**, **DAY-04 NOT_RUN**, **Stage71 NOT_OPENED**. Новых числовых Stage нет. Удалённый Ubuntu R22 E2E в локальной QA **NOT_RUN**. GitHub не затронут.

## Точная причина исторического отказа

`r9_launcher.py::run_inner(mode,r8_evidence=None)` требует явно передать R8 evidence, если режим `remote-audit`/`b-control`. При вызове из накопительной цепочки R10 делает `m.run_inner(mode)` без `r8_evidence`; отсюда `R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE`. Требуемый файл — `EVIDENCE(20261127-145844).zip`, SHA-256 `914bf0d866ce907a22a13c78d496e526fcb8cb30b4e704d82fee955b8e639687`. Он найден побайтово внутри R12 QA (9-уровневый QA-chain из R21), а не потерян безвозвратно. Имена и хеш сверены в исходном `r8_evidence_audit.py`.

## Исправление без изменения оригиналов

В R22 QA включены **точные неизменённые** R21 ZIP, R21 QA, исходный R8 ZIP из R12 QA, оригинальный исходник `r8_evidence_audit.py` и два предоставленных терминальных Markdown. R22 заново получает R8 evidence из R21 QA по фиксированному пути, проверяет SHA-256, CRC и использует **оригинальный** R8 auditor с его собственным неизменённым fail-closed контрактом. Исторический R8 результат `BLOCKED_EXIT_4` не становится успешным новым испытанием.

В *разрешённых интерактивных удалённых* режимах R22 сначала захватывает стабильный локальный exclusive lock и создаёт частный временный каталог, распаковывает **точный R21**, восстанавливает рядом **точный R21 QA**, и устанавливает в *дочерние процессы только этого запуска* ограниченный Python import-hook `r22_hook.py`. Он обрабатывает **только** конкретную загрузку `r10_verified_r9_launcher` из SHA-pinned оригинального `r9_launcher.py` и **только** в памяти заменяет вызов без R8-пути на вызов со строго проверенным R8-путём. Исходные R9–R21 ZIP, исходники, исходный R8 auditor и все остальные режимы остаются неизменными. При отсутствии пути, неверном SHA, подменённом r9_launcher или предустановленном R22 окружении — `BLOCKED` до какой-либо попытки удалённой лаборатории.

**Дополнительная проверка восстановительного пути:** исходный R21 QA не содержит R8 в корне временного каталога, хотя точный архив хранится внутри исторической вложенной QA-цепочки. Оригинальный auditor создаёт восстановленный файл через exclusive-create и проверяет его до R9. При повторном существовании файла R22 запрещает перезапись, проверяет его SHA-256 и выполняет аудитор в отдельном приватном каталоге. В обоих случаях неисправный SHA и symlink блокируются до SSH. Три локальных теста проверяют эти ветви без удалённого запуска.

**Ограничение:** перед любым удалённым запуском R22 выполняет независимый startup-probe в дочернем Python. Если другой системный `sitecustomize` скрывает частный `sitecustomize.py`, программа отказывает `R22_REMOTE_STARTUP_HOOK_NOT_VERIFIED_NO_SSH` ещё до SSH. Это было воспроизведено в тестовом окружении с системным `sitecustomize`. Python import-hook — временный диагностический кандидат, не замена на доказанный интеграционный тест на macOS. Наличие верного R8 не означает, что другие исходные блокировки исчезли. В частности, оригинальный R19 требует **свежий** post-interrupt `remote-audit` и ручной ввод `READONLY`. Любая новая ошибка возвращает `BLOCKED`. После Ctrl+C локальный exit 130 не удостоверяет удалённую quiescence. R22 не изменяет тайм-аут ZAP API 180 секунд, не запускает ZAP автоматически и не ускоряет тесты с обходом отказов.

## Неизменные лабораторные гарантии

- **Все подтверждения строго руками:** `READONLY`, `APPLY`, `256`, `384`, `LAB`, `SNAPSHOT`, `YES`. Никаких предустановленных ответов, автоматического `YES`, обхода R8, подмены evidence или SSH в локальных режимах.
- PID A=256, PID B=384; 3 повторения с 4 ролями на каждой руке — 24 обязательные ячейки. Недостающие/UNKNOWN не приравниваются PASS.
- Строгий успех требует ZAP API readiness, обычный Spider, первый Passive Scan, WebDriver/Firefox Headless, **завершённый AJAX Spider, реальные message ID с проверенными in-scope URL и второй Passive Scan**. Для B=384 дополнительно ноль PID-отказов. При раннем fail-closed STOP AJAX = `NOT_RUN`, не PASS.
- Только разрешённый внутренний target, sandbox, seccomp=2, NoNewPrivs=1, **Active Scan запрещён**, remote quiescence после прерываний должна быть доказана заново.
- R22 in-memory forwarding — **не доказательство удалённого E2E**. Тестируется на Mac/UTM отдельно; до получения его evidence Production = BLOCKED/NO-GO.

## Mac — после помещения трёх ZIP в ~/Downloads

```bash
cd "$HOME/Downloads"
BASE="Stage70_V75_Exact_R8_AJAX_R22_LT10MB"
QA="Stage70_V75_Exact_R8_AJAX_R22_QA_AND_EVIDENCE"
unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c "${QA}.zip.sha256"
unzip -oq "${BASE}.zip"
unzip -oq "${QA}.zip"
cd "$BASE"
bash Run_Stage70_V75_AJAX_R22.command --mode integrity
bash Run_Stage70_V75_AJAX_R22.command --mode audit
bash Run_Stage70_V75_AJAX_R22.command --mode r8-preflight
bash Run_Stage70_V75_AJAX_R22.command --mode review
```

Только в собственной лаборатории и при подтверждённом UTM snapshot, без параллельного запуска:

```bash
bash Run_Stage70_V75_AJAX_R22.command --mode remote-audit
# READONLY только руками, требуется свежий REMOTE_POINT_IN_TIME_QUIESCENCE_PASS.
# Лишь после такого результата:
bash Run_Stage70_V75_AJAX_R22.command --mode paired-diagnostic
# Оригинальный R19 делает ещё один remote-audit; READONLY / APPLY / 256 /
# 384 / LAB / SNAPSHOT / YES вводятся только оператором.
```

**Если remote-audit не подтвердил реальную Ubuntu quiescence, не запускайте paired-diagnostic.** Если R8 signature/schema/CRC не проходят, остановка до вызова исходного runner. Новые Ubuntu evidence и журналы `paired-diagnostic` должны быть переданы для отдельной независимой проверки.
