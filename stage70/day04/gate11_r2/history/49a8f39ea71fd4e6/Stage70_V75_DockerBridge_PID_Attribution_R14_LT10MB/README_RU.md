# Cyber Security 2.0 — Stage70 V75 R14 — Docker Exec Bridge Return / PID / Firefox Independent Attribution

**BLOCKED/NO-GO · DAY-04 NOT_RUN · Stage71 NOT_OPENED · Production BLOCKED/NO-GO.**

R14 — только накопительная диагностическая надстройка. Точный R13 R9 CrossCheck сохранён через части `r13_exact.part00` (основной ZIP) и `r13_exact.part01` (QA ZIP). Побайтовое восстановление R13 и неизменённого R13 QA подтверждается SHA-256; внутри него R12→R11→R10→R9 со своими оригиналами и evidence. Оригинальный `EVIDENCE(20261127-183739).zip` сохранён без изменений.

## Что нового

1. Независимый локальный анализ **точного** последнего evidence (A=256, WebDriver PASS, успешный запуск AJAX, отказ `ajaxSpider.view.status` из-за `docker exec` exit 128, 8 фазовых PID-отказов и 9 итоговых; B=384 в последней паре не запущен).
2. В **временную проверенную копию** Ubuntu `zap_focus_vm.py` R13 добавляется пассивная запись **только** при ненулевом коде уже существующего Docker exec. В доказательства сохраняются: код возврата, безопасное имя операции, категория ошибки из фиксированного словаря, последняя существующая выборка R11 pids, последние существующие счётчики процессов R13. **Не** сохраняются raw stderr, аргументы процесса, запросы, URL, токены и содержимое ответов.
3. Сам отказ **не** классифицируется как доказанная PID-причина. Допустимые категории — `RESOURCE_TEMPORARILY_UNAVAILABLE`, `OCI_EXEC_FAILURE`, `PERMISSION_DENIED`, `CONTAINER_NOT_RUNNING`, `CONTAINER_MISSING`, `DOCKER_DAEMON_UNAVAILABLE`, `OTHER_UNVERIFIED`. Без исходного stderr прошлый R13 остаётся `NOT_CAPTURED_IN_R13`.
4. Старые `Blocked` исключения/exit codes, все бюджеты A=256/B=384, обязательные `READONLY/APPLY/256/384/LAB/SNAPSHOT/YES`, cgroup/sandbox/seccomp/NoNewPrivs, точный internal fixture scope, запрет Active Scan и полный fail-closed gate — без изменений. Никаких дополнительных команд Docker/сетевых вызовов.

**Крайне важно:** дополнительная read-only запись не заменяет WebDriver navigation, валидные AJAX URL, `core.view.message` resolution и второй Passive Scan. Никакое значение R14 не разрешает открытие DAY-04, Stage71 или production.

## Запуск на Mac

Поместите 3 ZIP релиза R14 в `~/Downloads` и выполните:

```bash
cd "$HOME/Downloads"
BASE="Stage70_V75_DockerBridge_PID_Attribution_R14_LT10MB"
unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c Stage70_V75_DockerBridge_PID_Attribution_R14_QA_AND_EVIDENCE.zip.sha256
unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_DockerBridge_PID_Attribution_R14_QA_AND_EVIDENCE.zip
cd "$BASE"
bash Run_Stage70_V75_DockerBridge_PID_R14.command --mode integrity
bash Run_Stage70_V75_DockerBridge_PID_R14.command --mode audit
bash Run_Stage70_V75_DockerBridge_PID_R14.command --mode review
```

Перед новым экспериментом (только read-only):

```bash
bash Run_Stage70_V75_DockerBridge_PID_R14.command --mode remote-audit
```

**Только** после `REMOTE_POINT_IN_TIME_QUIESCENCE_PASS`, snapshot, разрешения на внутреннюю лабораторию, отсутствия конкурентного запуска и проверки всех источников:

```bash
bash Run_Stage70_V75_DockerBridge_PID_R14.command --mode paired-diagnostic
```

Команда полностью наследует старый операторский интерактивный допуск. Не передавайте согласие автоматически и не применяйте на чужих/внешних целях. `remote-audit` и `paired-diagnostic` НЕ выполнялись при сборке; необходимо новое Ubuntu ARM64 evidence.

## Виды доказательств

- QA/REGRESSION: 3 независимых строгих локальных прогона R14 + наследуемые R13/R12 tests, stdout/stderr/exit codes.
- Последние evidence и точные родительские архивы сохранены в QA ZIP / вложенной истории.
- `R14_SOURCE_SHA256.json`, ZIP CRC, SHA256 checksum sidecars.
- Незавершённый или неуспешный этап остаётся BLOCKED/NO-GO.
