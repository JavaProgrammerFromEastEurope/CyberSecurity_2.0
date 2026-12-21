# Cyber Security 2.0 — Stage70 V75 R18

**PID Counter Boundary Consistency & AJAX Browser Verification (LAB ONLY).**

**Не production:** Stage70 BLOCKED/NO-GO; DAY-04 NOT_RUN; Stage71 NOT_OPENED; Production BLOCKED/NO-GO.

## Состав и преемственность

Накопительный R18 сохраняет **точный R17 ZIP**, содержащий точный R16 → R15 → R14 → R13 → R12 → R11 → R10 → R9 и раннюю историю. Отдельный QA ZIP содержит оригинальный R17 QA/EVIDENCE ZIP, исходное `EVIDENCE(20261127-210534).zip`, новые строгие регрессии, fail/negative и аудит. Никакой исходный evidence не редактируется.

## Диагностическое различие

В R17 evidence при A=256: WebDriver navigation PASS, AJAX scan API PASS, Firefox/geckodriver процессы наблюдались, подтверждённых AJAX URL — 0, второй Passive Scan NOT_RUN, Docker bridge exit128 не наблюдался, cleanup/quiescence PASS. В 55 samples `pids.events.max` вырос на 30: разность 1 во время preflight и 29 от `AJAX_START` до `FINISH`. В одном `AJAX_RUNNING` sample: `pids.current=259`, `pids.max=256` при `monotonic_ms=42118`, `pids.events.max=28`.

Исходный R15 inline и повторный R16 final classifier остаются **UNVERIFIED**. R18 не исправляет исходные данные и не ослабляет классификатор R16. Дополнительный локальный read-only анализатор сохраняет расхождение счетчиков отдельно и фиксирует арифметику фаз как **диагностические разности, не пройденный gate и не причинное доказательство**. Не подтверждается браузерная AJAX-навигация: наблюдение процессов и WebDriver fixture отдельно недостаточны. Нельзя считать 0 результатов корректным сканированием.

Для `pids.current > pids.max` возможна неатомарность чтений, конкурентное изменение cgroup или прочие временные эффекты, но ни одна из этих гипотез данным evidence не доказана.

Из 24 logical matrix cells в **последнем запуске**: PASS=1, FAIL=0, UNKNOWN=3, NOT_RUN=20. Два старых LAB_PASS при B=384 (по 3 in-scope URL, второму Passive Scan PASS, 0 PID-denials) остаются историческими и не подменяют непроверенные клетки.

## Запуск на Mac

Три архива в ~/Downloads:

```bash
cd "$HOME/Downloads"

BASE="Stage70_V75_PID_Counter_Boundary_AJAX_R18_LT10MB"

unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c \
  Stage70_V75_PID_Counter_Boundary_AJAX_R18_QA_AND_EVIDENCE.zip.sha256

unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_PID_Counter_Boundary_AJAX_R18_QA_AND_EVIDENCE.zip

cd "$BASE"

bash Run_Stage70_V75_AJAX_R18.command --mode integrity
bash Run_Stage70_V75_AJAX_R18.command --mode audit
bash Run_Stage70_V75_AJAX_R18.command --mode review
```

Перед экспериментом:

```bash
bash Run_Stage70_V75_AJAX_R18.command --mode remote-audit
```

Только при подтверждённой удалённой quiescence, наличии snapshot, разрешённой внутренней лаборатории, отсутствии параллельного запуска:

```bash
bash Run_Stage70_V75_AJAX_R18.command --mode paired-diagnostic
```

Бюджеты A=256 и B=384; исходные READONLY/APPLY/256/384/LAB/SNAPSHOT/YES — только ручные. Sandbox/seccomp/NoNewPrivs, изолированный scope, запрет Active Scan — без изменений. R18 не добавляет новые VM-команды и делегирует remote-audit/paired-diagnostic неизменённому R17→R16→R15 runner. Сохраняйте итоговые EVIDENCE ZIP вместе со всеми FAIL, SKIP, TIMEOUT и неуспешными запусками; не запускайте против внешних целей.

`git push` для R18 не выполнялся. Реальный Ubuntu R18 E2E — NOT_RUN.
