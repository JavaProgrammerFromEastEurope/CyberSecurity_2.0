# Cyber Security 2.0 — Stage70 V75 R17 — WebDriver/AJAX PID Failure Attribution

**Stage 70: BLOCKED/NO-GO. Production: BLOCKED/NO-GO. DAY-04: NOT_RUN. Stage 71: NOT_OPENED.**

R17 — независимый read-only анализ окончательно собранных Ubuntu evidence поверх побайтово сохранённого R16 (`r16_exact.zip`), включающего накопительную историю R9–R15 и более ранние исходники. В отдельном QA ZIP находятся без изменения оригинальный архив R16 QA/evidence и новый `EVIDENCE(20261127-204503).zip`. Исходные R16/R15 remote-runner и их fail-closed gate не переписаны.

## Результаты реального Ubuntu evidence (исторические; НЕ E2E R17)

- В опыте `20261127T203234Z`, `R1_A`, A=256: первый Passive Scan PASS, WebDriver newSession FAIL; 102 PID denials на preflight; AJAX не запускался, второй Passive Scan NOT_RUN; Docker bridge failures не наблюдалось.
- В опыте `20261127T204053Z`, `R1_A`, A=256: WebDriver preflight PASS, AJAX scan/start PASS, затем два `docker exec` exit 128 на `ajaxSpider.view.numberOfResults` и `ajaxSpider.action.stop`; 90 PID denials во время AJAX, 0 на preflight; `stderr_reason_enum=OTHER_UNVERIFIED`; URL не подтверждены, второй Passive Scan NOT_RUN.
- `pids.peak=262` при `pids.max=256` в более позднем опыте. Само значение peak (прошлый пик) не является доказательством подмены текущего лимита, причинность `NOT_PROVEN`.
- В обоих случаях sandbox/seccomp=2, NoNewPrivs=1, cleanup/quiescence PASS, production NO-GO.
- Исторические два LAB_PASS B=384 (по три разрешённых AJAX URL, второй Passive Scan, 0 PID-denials) остаются в R15 evidence, **но не заменяют отсутствующий B=384 контроль в новом испытании**.
- Оба новых запуска покрывают только 4 из 24 ячеек: в первом 4 FAIL, 20 NOT_RUN; во втором 1 PASS, 3 UNKNOWN, 20 NOT_RUN. Не объединять эти неполные попытки как единый 24-cell PASS.

## Механизм R17

`r17_evidence.py` без сетевых вызовов читает уже собранные JSON из хешированного ZIP и строит отдельный `R17_FINALIZED_EVIDENCE`: гарантирует неизменность старого `r15_pid_browser_phase_boundary=UNVERIFIED`, сохраняет проверку R16 post-finalized PID фаз и отдельно классифицирует два Docker bridge exit 128. Код не трактует `OTHER_UNVERIFIED` как системное сообщение о нехватке PID и не выдаёт ``0 URLs`` за успешный AJAX.

`r17_driver.py` проверяет SHA-256 R16 main/QA, нового evidence, источников, CRC ZIP и ограничения по размеру; далее передаёт `review`, `remote-audit`, `paired-diagnostic` байт-в-байт оригинальному R16→R15 runner, который сохраняет A=256/B=384, SNAPSHOT/LAB/операторские подтверждения, sandbox/seccomp/NoNewPrivs, изолированный scope, запрет Active Scan и исходный fail-closed gate. Не пытаться изменять бюджеты или автоматически отвечать на подтверждения ради завершения матрицы.

## Запуск на Mac

Поместите три скачанных ZIP в `Downloads`:

```bash
cd "$HOME/Downloads"

BASE="Stage70_V75_WebDriver_AJAX_PID_Failure_Attribution_R17_LT10MB"

unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c \
  Stage70_V75_WebDriver_AJAX_PID_Failure_Attribution_R17_QA_AND_EVIDENCE.zip.sha256

unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_WebDriver_AJAX_PID_Failure_Attribution_R17_QA_AND_EVIDENCE.zip

cd "$BASE"

bash Run_Stage70_V75_AJAX_R17.command --mode integrity
bash Run_Stage70_V75_AJAX_R17.command --mode audit
bash Run_Stage70_V75_AJAX_R17.command --mode review
```

Перед повторным экспериментом:

```bash
bash Run_Stage70_V75_AJAX_R17.command --mode remote-audit
```

Только при подтверждённой удалённой quiescence, наличии snapshot, разрешении на внутреннюю лабораторию и отсутствии параллельного запуска:

```bash
bash Run_Stage70_V75_AJAX_R17.command --mode paired-diagnostic
```

Сохраняются бюджеты A=256/B=384 и ручные `READONLY`, `APPLY`, `256`, `384`, `LAB`, `SNAPSHOT`, `YES`. **Новый R17 Ubuntu E2E NOT_RUN**; ни локальная QA, ни GitHub CI не дают допуск Production.

Требуется новый EVIDENCE ZIP с валидной парной матрицей, зарегистрированным реальным stderr enum Docker bridge и полноценными AJAX URL+вторым Passive Scan в каждом обязательном сценарии; при невозможности этого Stage70 остаётся BLOCKED.
