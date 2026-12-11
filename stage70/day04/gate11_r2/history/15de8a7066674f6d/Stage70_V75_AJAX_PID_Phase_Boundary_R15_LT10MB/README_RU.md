# Cyber Security 2.0 — Stage70 V75 R15 — AJAX Browser Saturation & PID Phase Boundary Verification

**Stage 70: BLOCKED/NO-GO · DAY-04 NOT_RUN · Stage 71 NOT_OPENED · Production BLOCKED/NO-GO.**

R15 — накопительная диагностическая надстройка **на точном архиве R14**. История R9–R14 и предыдущие evidence содержатся в неизменённом R14 и его неизменённом QA архиве. Новый `EVIDENCE(20261127-193133).zip` сохранён побайтово во втором ZIP. Неизменные исходники R14 восстанавливаются во временную папку, прежде чем вызывается существующий runner.

## Установленное по последнему Ubuntu R14 evidence

- A=256; WebDriver session/navigation PASS, AJAX API start/status/stop PASS, но **0 проверенных AJAX URL**; второй Passive Scan NOT_RUN.
- `pids.events.max` 0→72, в окне `WEBDRIVER_PREFLIGHT` +4, в окне `AJAX_START`→`FINISH` +68, `pids.max=256` и `pids.peak=256`.
- Firefox/GeckoDriver наблюдались как процессы, но это **не** доказательство исправной навигации AJAX или полноценного E2E.
- `r14_docker_exec_bridge` показал `NO_EXIT_OBSERVED`, поэтому `exit 128` **не возник** в этом прогоне; предыдущая ошибка R13 остаётся отдельно зафиксированной.
- B=384 в новом R14 запуске **NOT_RUN**, поэтому причинность нулевых AJAX URL не доказана.

## Отличия R15

1. Валидатор исходных PID-снимков (контроль согласованности `pids.max`, неубывающей шкалы и счётчиков, непротиворечивых границ).
2. Раздельные счётчики отказов WebDriver preflight и AJAX interval с учётом дискретной частоты сэмплирования: фазовые окна **не** равны точным временным меткам ошибок.
3. Независимая классификация наблюдения браузерных **процессов** и состояния API Docker bridge, без утверждений о здоровом браузере.
4. R15 при remote runner **только** вставляет результат классификации на момент формирования `checks` в проверенную **временную копию** уже установленного R14. **Нет новых сетевых запросов, Docker вызовов, повышений привилегий, изменений PID budget или scope**.
5. При отсутствии монитора/повреждённых данных пишет `UNVERIFIED`; при нарушении source contract — **BLOCKED**. Не принимает PASS только за счёт телеметрии.

## Mac — три ZIP в ~/Downloads

```bash
cd "$HOME/Downloads"

BASE="Stage70_V75_AJAX_PID_Phase_Boundary_R15_LT10MB"

unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c \
  Stage70_V75_AJAX_PID_Phase_Boundary_R15_QA_AND_EVIDENCE.zip.sha256

unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_AJAX_PID_Phase_Boundary_R15_QA_AND_EVIDENCE.zip

cd "$BASE"

bash Run_Stage70_V75_AJAX_PID_R15.command --mode integrity
bash Run_Stage70_V75_AJAX_PID_R15.command --mode audit
bash Run_Stage70_V75_AJAX_PID_R15.command --mode review
```

Перед повторным экспериментом (read-only SSH):

```bash
bash Run_Stage70_V75_AJAX_PID_R15.command --mode remote-audit
```

**Только при** `REMOTE_POINT_IN_TIME_QUIESCENCE_PASS`, snapshot, разрешённой изолированной лаборатории, отсутствии конкурентных запусков и личном операторском подтверждении:

```bash
bash Run_Stage70_V75_AJAX_PID_R15.command --mode paired-diagnostic
```

Не передавайте подтверждения `READONLY`, `APPLY`, `256`, `384`, `LAB`, `SNAPSHOT`, `YES` автоматически. Никаких внешних целей. Проверка A/B остаётся на оригинальном **R14→R13→R12→R10 gate**: R15 не продолжает автоматически B при неуспешном A.

## Приёмка

Три завершённые локальные строгие регрессии с `-W error::ResourceWarning -W error::DeprecationWarning`; полный stdout/stderr/exit codes и исторические неуспехи. Размер **каждого ZIP** менее 10 000 000 байт, ZIP CRC и SHA-256. Отдельно нужен реальный Ubuntu ARM64 E2E: URL resolution, непустой результат AJAX, второй Passive Scan и положительный допустимый контроль B=384 при сохранении fail-closed. **До получения evidence никакой GO.**
