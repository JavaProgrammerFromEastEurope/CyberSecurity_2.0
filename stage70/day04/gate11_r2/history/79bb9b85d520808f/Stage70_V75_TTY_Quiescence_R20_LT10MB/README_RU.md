# Cyber Security 2.0 — Stage70 V75 R20: Operator TTY & Post-Interrupt Admission

**LAB-ONLY / BLOCKED-NO-GO.** Новый функциональный Stage не открывается. `DAY-04=NOT_RUN`, `Stage71=NOT_OPENED`, `Production=BLOCKED/NO-GO`. Исходные A=256/B=384, sandbox/seccomp/NoNewPrivs, изолированный scope, отсутствие Active Scan и все ручные подтверждения неизменны.

## Provenance

- `r19_exact.zip`: ТОЧНЫЙ неизменённый накопительный R19 с R18→R9; SHA-256 отдельно закреплён в `R20_SOURCE_SHA256.json`.
- `R19_QA_AND_EVIDENCE_IMMUTABLE.zip`: точный R19 QA (отрицательные прогоны, R9–R18 evidence, source pins). Распаковывается **рядом** с исходниками R20.
- `EVIDENCE(20261128-093151).zip` и `EVIDENCE(20261128-093610).zip`: исходные неизменённые evidence. Их 212 ранее существовавших записей побайтово совпадают; 27 новых записей.
- Локальные review 09:18 и 09:34 UTC PASS, но новый Ubuntu A/B и remote quiescence в этих evidence **NOT_RUN/UNVERIFIED**. Исторический ZAP readiness 180s / 18 URLError / 0 PID-отказов остаётся отдельной ошибкой с причиной NOT_PROVEN.
- R9 `R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE` не обойдён: отсутствующее подписанное R8 evidence должно предоставляться исходному runner штатным образом.

## Техническое изменение R20

1. R20 перед `pty.fork` проверяет реальный TTY и сохраняет termios; при сигнале прерывания восстанавливает терминал, посылает SIGINT собственной группе, затем bounded SIGTERM/SIGKILL и выполняет waitpid. Detached-child / remote quiescence не объявляются гарантированно закрытыми.
2. Только точный `r18_driver.py --mode remote-audit` или `--mode paired-diagnostic` разрешён для PTY. Никаких автоматически генерируемых `READONLY`, `APPLY`, `256`, `384`, `LAB`, `SNAPSHOT`, `YES`; весь ввод исходит из реального терминала. Никаких SSH-операций в `integrity/audit/review`.
3. Реальный `paired-diagnostic` по-прежнему проходит *оригинальную* R19 проверку свежего `remote-audit` и ручного `READONLY`, затем оригинальные подтверждения R18→R9. Ранее напечатанные маркеры и архивные evidence не заменяют новую remote quiescence.
4. `.r20_operator_session.lock` сериализует вызовы из одного извлечённого рабочего каталога. `.r20_operator_state.json` сохраняет только **отрицательное** состояние: `UNVERIFIED_BEFORE_REMOTE_ACTION`, `UNVERIFIED_AFTER_ATTEMPT`, `UNVERIFIED_AFTER_INTERRUPT` либо `LOCAL_AUDIT_ONLY_NOT_REUSABLE`. Оно никогда не служит разрешением.
5. Удалённое состояние после `Ctrl+C`, SIGKILL, перезапуска терминала или отдельного потомка всегда остаётся `UNVERIFIED`, пока свежий remote-audit и исходный admission не подтвердят допустимость следующего запуска.
6. Исходный R19/r18 и весь накопленный ZIP-ряд не меняются; в **памяти** временной восстановленной копии R19 подменяется *только* callback `run_with_pty`. Не расширяется ни ZAP readiness timeout (180s), ни Docker/Firefox/env, ни область сканирования.

## Проверки и ограничения

Три независимые строгие локальные регрессии `R12..R20` с ResourceWarning / DeprecationWarning как ошибками, stdout/stderr/exit, SHA-256. Synthetic PTY fixtures **не эквивалентны** реальному ручному `YES` на macOS. Remote Ubuntu R20 E2E **NOT_RUN**. 24-cell matrix **BLOCKED_INCOMPLETE**. PID→AJAX causality **NOT_PROVEN**. После SIGKILL parent cleanup недоказуем сам по себе; локальная процедура отказывает в повторном запуске до нового допуска. Нельзя запускать Active Scan или production.

## macOS (три ZIP рядом в Downloads)

```bash
cd "$HOME/Downloads"
BASE="Stage70_V75_TTY_Quiescence_R20_LT10MB"
QA="Stage70_V75_TTY_Quiescence_R20_QA_AND_EVIDENCE"
unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c "${QA}.zip.sha256"
unzip -oq "${BASE}.zip"
unzip -oq "${QA}.zip"
cd "$BASE"
bash Run_Stage70_V75_AJAX_R20.command --mode integrity
bash Run_Stage70_V75_AJAX_R20.command --mode audit
bash Run_Stage70_V75_AJAX_R20.command --mode review
```

Затем **только с реального локального TTY**, если разрешена лаборатория, нет параллельных запусков и существует проверенный snapshot:

```bash
bash Run_Stage70_V75_AJAX_R20.command --mode remote-audit
```

Ручной `READONLY` обязателен. Если подтверждения нет, **не запускайте** A/B. Только после нового подтверждения quiescence:

```bash
bash Run_Stage70_V75_AJAX_R20.command --mode paired-diagnostic
```

Последняя команда ещё раз потребует новый `remote-audit` (включая `READONLY`), затем ручные `APPLY / 256 / 384 / LAB / SNAPSHOT / YES`. **При `R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE` оставайтесь в BLOCKED и восстановите оригинальный проверяемый R8 evidence, без обхода.**

GitHub не изменён. Все архивы строго <10 000 000 байт.
