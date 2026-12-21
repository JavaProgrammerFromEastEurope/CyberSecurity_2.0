# Cyber Security 2.0 — Stage70 R31 · возврат к подтверждённому R22

**База: точный архив R22, использованный в реальных лабораторных запусках с успешным B=384 AJAX.** В исполняемой цепочке R31 **не используются R23–R28, их SHA-проверки/временные R9 hook-патчи и R29/R30**. Оригинальные R8/R9 проверки и человеческие допуски внутри R22 не удалены: это часть исходной безопасной цепочки. Исторические ZIP не переписываются.

## Подтверждённое evidence

`EVIDENCE(20261128-151827).zip`: серия `ZAP_FOCUSED_MAC_V75_PID_AB_20261128T105339Z` содержит `R1_B` и `R2_B` с VM exit 0, Spider 100%, завершённым AJAX Firefox Headless, вторым Passive, Active Scan=false; негативные A=256 блокировались. Файлы evidence имеют SHA-sidecars. Наличие полноценной связи AJAX message-ID → scoped URL, 24-cell gate и побайтовой идентичности VM-кода с R22 этим архивом не доказано. DAY-04 не открыт.

## Mac

```bash
bash Run_Stage70_V75_AJAX_R31.command --mode integrity
bash Run_Stage70_V75_AJAX_R31.command --mode preflight
bash Run_Stage70_V75_AJAX_R31.command --mode audit-evidence
```

В разрешённой UTM-лаборатории только после preflight, с реальным TTY:

```bash
bash Run_Stage70_V75_AJAX_R31.command --mode remote-audit
bash Run_Stage70_V75_AJAX_R31.command --mode paired-diagnostic
bash Run_Stage70_V75_AJAX_R31.command --mode remote-audit
```

Требуется вручную: `READONLY` → подтверждённая remote quiescence → `APPLY` → `256` → `384` → `LAB` → `SNAPSHOT` → `YES`. Нет автоматического подтверждения, активного сканирования или пропуска original R8/R9 remote admission.

В новых результатах нужно сохранить полный Mac/Ubuntu ZIP и sidecars, в том числе неуспешные испытания. `R22` может вернуть exit 4 до завершения матрицы — это не доказательство завершения DAY-04.

**Статус:** Stage70 BLOCKED/NO-GO; DAY-04 NOT_RUN; Stage71 NOT_OPENED; production BLOCKED/NO-GO. Исторический R22 оригинал не изменён.
