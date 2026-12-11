# Cyber Security 2.0 — Stage70 V75 R12: PID/AJAX Temporal Candidate

**BLOCKED/NO-GO · DAY-04 NOT_RUN · Stage71 NOT_OPENED.**

Содержание: точный накопительный R11 (оригинальный ZIP SHA-256 `1f51162be0d3c233652d2186417363baaf74a4e7ff9300ab91ba81bd276edb2d`), сжатый LZMA/XZ **без изменения исходных байтов после восстановления**; точечный R12 временный overlay для контролируемого диагностического A/B и строгий анализатор evidence. В оригинальный R11 изменений нет.

В `EVIDENCE(20261127-163907).zip`: A=256, WebDriver fixture PASS, AJAX 0 URL, 74 фазовые cgroup-v2 точки; 6 новых PID-denials при WebDriver и 3 при AJAX_RUNNING, cleanup PASS. **Временная связь не доказывает причинность.** Агрегатор R10 остановился корректно, B в этом запуске NOT_RUN.

R12 оставляет прежний контракт R10, но может считать A=256 с `AJAX_NO_RESULT_URLS_BROWSER_LAUNCH_UNPROVEN` диагностическим **кандидатом** (не доказанным отрицательным исходом) при полном строгом фазовом evidence: точная внутренняя цель, security/scope invariants, `pids.events.max` monotonic, положительный прирост именно во время AJAX_RUNNING при насыщении cgroup, совпадение итоговых числовых PID-denials, полный cleanup и `NoNewPrivs=1`, `seccomp=2`. Тогда разрешается следующий B=384 только для сравнения. Все другие неизвестные/несопоставимые/поддельные/внескоуповые результаты BLOCKED. B обязан пройти полный лабораторный E2E и иметь ноль PID-denials. Даже 6 испытаний и 24 записи не означают production PASS: итоговый код 4 по R10.

## macOS (из ~/Downloads)

Скачайте основной R12 ZIP, дополнительный R12 QA/EVIDENCE ZIP и контрольные суммы. Выполните:

```bash
BASE=Stage70_V75_PID_AJAX_Temporal_Candidate_R12_LT10MB
unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c Stage70_V75_PID_AJAX_Temporal_Candidate_R12_QA_AND_EVIDENCE.zip.sha256
unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_PID_AJAX_Temporal_Candidate_R12_QA_AND_EVIDENCE.zip
cd "$BASE"
bash Run_Stage70_V75_PID_AJAX_Causality_R12.command --mode integrity
bash Run_Stage70_V75_PID_AJAX_Causality_R12.command --mode audit
bash Run_Stage70_V75_PID_AJAX_Causality_R12.command --mode review
```

Перед реальной UTM-VM нужно получить точный read-only quiescence PASS и подтвердить snapshot/владение/согласие. R12 не запускает ничего при `--mode review`/`audit`/`integrity`.

```bash
bash Run_Stage70_V75_PID_AJAX_Causality_R12.command --mode remote-audit
bash Run_Stage70_V75_PID_AJAX_Causality_R12.command --mode paired-diagnostic
```

Не запускать параллельно с другим Day03/ZAP runner. Не использовать на внешних или production-целях. Не отключать sandbox/seccomp/NoNewPrivs. Не открывать Stage71 и DAY-04. Полная историческая регрессия не подтверждена; реальное Ubuntu R12 NOT_RUN до результатов пользователя.
