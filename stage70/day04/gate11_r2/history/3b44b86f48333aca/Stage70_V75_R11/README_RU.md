# Cyber Security 2.0 — Stage70 V75 R11: Host PID/AJAX Phase Attribution

**Статус: BLOCKED/NO-GO · DAY-04 NOT_RUN · Stage71 NOT_OPENED.** R11 — только диагностическая надстройка над неизменённым R10, а не новый Stage и не production release.

## Подтверждённая причина подготовки

`EVIDENCE(20261127-161539).zip` показывает `R1_A=BLOCKED` по `R10_NEGATIVE_PID_PROOF_UNVERIFIED_STOP_R1_A`. Внутри Ubuntu при A=256: `pids.max=256`, `pids.peak=261`, 18 отказов PID, `seccomp=2`, `NoNewPrivs=1`, **WebDriver fixture navigation PASS**, **0 AJAX results**, второй Passive Scan `NOT_RUN`, cleanup и quiescence PASS. Предыдущий B=384 (отдельный контроль) ранее проходил E2E, но это не завершённый R10 парный эксперимент. Приписывать отказ AJAX именно PID-лимиту пока нельзя.

Неоднозначность `pids.peak=261 > pids.max=256` не интерпретируется без фазовой шкалы, информации о времени применения лимита и границах одного cgroup. В частности, пиковый счётчик может относиться к иному интервалу, чем текущая граница; это требует измерения, а не предположения.

## Как работает R11

* Побайтово неизменённый R10 внутри `originals/`, SHA-256 `ec3085a3afc28e21fb9f20ef9a7854d129d174679af4b648b3b97824efa73d9f`, в свою очередь хранит R9→R8→R7→R6→R5→R3→V75→V74 и прежнюю историю.
* `r11_driver.py` проверяет SHA-256 оригинала, контрольные суммы собственных исходников и latest evidence. После этого извлекает R10 во **временную папку** и внедряет дополнительный монитор только в временную копию V75 после всех существующих патчей.
* Во время WebDriver/AJAX запускается thread **на хосте Ubuntu**, читающий только `/proc/<ZAP-host-pid>/cgroup` и соответствующий каталог `/sys/fs/cgroup/...`: числовые `pids.current`, `pids.peak`, `pids.max`, `pids.events.max`. Интервал 1 секунда, максимум 320 измерений. Стадии: `WEBDRIVER_PREFLIGHT`, `AJAX_START`, `AJAX_RUNNING`, `AJAX_RESULTS`, `AJAX_STOP`, `FINISH`.
* `docker inspect` используется **один раз для получения PID init-процесса**, не при каждой точке. Нет `docker exec` от этого монитора, записей в cgroup, изменений Compose, снятия sandbox/seccomp/NoNewPrivs, расширения ZAP scope или Active Scan. Новый монитор — диагностика, а **не** основание для принятия отсутствующих URL.
* Если host cgroup v2 недоступен, счётчик отсутствует, каталог подозрителен или метрики невалидны, доказательство монитора — `UNVERIFIED`. Это не отключает сохранённые исходные fail-closed gate.
* R10 остановится на первом A, не удовлетворяющем его прежнему строгому контракту; даже диагностически положительные результаты не открывают production.

## Установка на macOS

Основной архив распаковывается в папку `Stage70_V75_R11`; в ней точный R10 сохранён как `originals/r10.zip` (байты SHA-256 не изменены). README, QA и отдельные исходные evidence поставляются во втором ZIP; их необходимо распаковать до выполнения `--mode audit`.

Поместить рядом ZIP R11 и ZIP SHA-256 (а также отдельный QA ZIP). Команды из `~/Downloads`:

```bash
BASE=Stage70_V75_PID_AJAX_Phase_Attribution_R11_LT10MB
unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c Stage70_V75_PID_AJAX_Phase_Attribution_R11_QA_AND_EVIDENCE.zip.sha256
unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_PID_AJAX_Phase_Attribution_R11_QA_AND_EVIDENCE.zip
cd Stage70_V75_R11
bash Run_Stage70_V75_PID_AJAX_Phase_R11.command --mode integrity
bash Run_Stage70_V75_PID_AJAX_Phase_R11.command --mode audit
bash Run_Stage70_V75_PID_AJAX_Phase_R11.command --mode review
```

Перед SSH/повторным испытанием:

```bash
bash Run_Stage70_V75_PID_AJAX_Phase_R11.command --mode remote-audit
```

**Только** после `REMOTE_POINT_IN_TIME_QUIESCENCE_PASS`, snapshot, разрешённой внутренней лаборатории, проверки исходников и ручного подтверждения оператора:

```bash
bash Run_Stage70_V75_PID_AJAX_Phase_R11.command --mode paired-diagnostic
```

Команда не должна выполняться параллельно с другим ZAP/Day03 runner. Бюджеты A=256, B=384; явные `APPLY/LAB/SNAPSHOT/YES` сохраняются внутри исходного R10. Никакого production или внешних целей. Успешный local review не является Ubuntu end-to-end доказательством.

## Сбор доказательств

Отправьте новый накопительный `EVIDENCE(...).zip` с `ZAP_FOCUSED_STATUS.json`, где новый блок `checks.r11_pid_ajax_phase`. В этой структуре только метки стадий, времена и PID-счётчики; при `UNVERIFIED` никаких недостающих значений не подставлять.

## Пределы подтверждений

На среде подготовки выполнены локальные негативные тесты, 3 строгие совместные регрессии R11 (35 тестов) + R10 (20 тестов) и 3 локальных review. Ранее неуспешный smoke-журнал сохранён; все финальные прогоны завершились PASS. **Реальный Ubuntu R11 NOT_RUN.** Если R10 остановится на R1_A снова, это ожидаемо для неоднозначного отказа и не должно трактоваться как новый `PASS`.
