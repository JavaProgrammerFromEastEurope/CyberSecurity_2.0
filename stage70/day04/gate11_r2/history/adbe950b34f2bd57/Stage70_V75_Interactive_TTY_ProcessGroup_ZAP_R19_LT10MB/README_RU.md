# Cyber Security 2.0 — Stage70 V75 R19 (LAB ONLY)

**Interactive YES Handoff / Owned Process Group Reaping / ZAP API Readiness Evidence Separation.**

Stage70 **BLOCKED/NO-GO**. DAY-04 **NOT_RUN**. Stage71 **NOT_OPENED**. Production **BLOCKED/NO-GO**.

## Преемственность

`r18_exact.zip` — точный побайтовый R18 с цепочкой R17→R9. Рядом в QA лежат точный R18 QA, `EVIDENCE(20261127-214736).zip`, приложенный терминальный Markdown, новые тесты, предыдущий audit. Исходные ZIP и журналы не переписаны. R19 добавлен только сверху.

## Факты нового evidence

- A=256, лабораторный R1_A: `ZAP_API_READINESS_TIMEOUT_API_URL_UNAVAILABLE`, 18 ошибок API за 180 секунд, ноль зарегистрированных PID-отказов. 35 targeted tests PASS, Docker Compose started, Spider/Passive/WebDriver/AJAX NOT_RUN, VM cleanup/quiescence PASS для *этого* завершённого опыта.
- Два Ctrl+C, exit=130, в том числе последний в 21:46:48 UTC. `ResourceWarning: subprocess 50404 is still running` является свидетельством неполного локального ожидания, но не подтверждает текущую живость PID.
- Последняя удалённая quiescence PASS — моментальный снимок ДО последнего Ctrl+C, поэтому актуальная quiescence UNVERIFIED.
- `R9_R8_EVIDENCE_REQUIRED_FOR_REMOTE` — **намеренное** fail-closed требование SHA-pinned R8 evidence от оригинального R9; R19 не подменяет этот документ, не ослабляет или не обходит защитный gate.

## Что реализовано

- Для `remote-audit` и `paired-diagnostic` используется настоящий foreground PTY для наследуемой цепочки R18→R15. Все `READONLY`, `APPLY`, `256`, `384`, `LAB`, `SNAPSHOT`, `YES` вводит **сам оператор** в терминале. R19 не имитирует ввод, не сохраняет его и не отправляет по сети ничего от своего имени.
- При Ctrl+C R19 отправляет SIGINT только **собственной** группе потомков, затем bounded SIGTERM/SIGKILL и waitpid. PID из исторического лога не используется для `kill`. Без доказательства текущей удалённой quiescence запуск запрещён; локальная очистка не доказывает состояние Ubuntu.
- `paired-diagnostic` сначала запускает новый read-only `remote-audit` с обязательным вводом `READONLY` и проверяет точный маркер `REMOTE_POINT_IN_TIME_QUIESCENCE_PASS`. Только после успешного исходного admission переходит к оригинальному `paired-diagnostic`, который повторно требует обычные подтверждения. Если R9 затребует исходное evidence R8, процесс блокируется.
- После тайм-аута ZAP API действует машиночитаемая политика `BLOCKED_FRESH_POST_INTERRUPT_REMOTE_QUIESCENCE_REQUIRED`: повторный запуск и автоматический перезапуск запрещены, пока не выполнен новый `remote-audit` с ручным подтверждением и оригинальный admission. Это **recovery protocol**, а не автоматическое исправление исходного ZAP.
- Проверка ZAP API timeout выполнена независимо от PID-насыщения: `18 URL errors / 180s / 0 PID-denials` → причина **UNVERIFIED**, не доказательство PID. Произвольные корректировки timeout, Docker/Firefox/env не производились. Никаких Active Scan, внешних целей или ослабления fail-closed.
- Python 3.9+ (macOS), без дополнительных библиотек. `review`/`audit` — локальные и без SSH.

## Запуск Mac

Сложите три ZIP в `$HOME/Downloads`:

```bash
cd "$HOME/Downloads"
BASE="Stage70_V75_Interactive_TTY_ProcessGroup_ZAP_R19_LT10MB"
unzip -oq "${BASE}_SHA256_CHECKSUM.zip"
shasum -a 256 -c "${BASE}.zip.sha256"
shasum -a 256 -c Stage70_V75_Interactive_TTY_ProcessGroup_ZAP_R19_QA_AND_EVIDENCE.zip.sha256
unzip -oq "${BASE}.zip"
unzip -oq Stage70_V75_Interactive_TTY_ProcessGroup_ZAP_R19_QA_AND_EVIDENCE.zip
cd "$BASE"
bash Run_Stage70_V75_AJAX_R19.command --mode integrity
bash Run_Stage70_V75_AJAX_R19.command --mode audit
bash Run_Stage70_V75_AJAX_R19.command --mode review
```

**Перед реальным тестом:**

```bash
bash Run_Stage70_V75_AJAX_R19.command --mode remote-audit
```

Вы обязаны ввести `READONLY` вручную; отсутствие исходного SHA-pinned evidence R8 сохраняет BLOCKED. После отказа не запускайте paired-diagnostic. Исторический PASS до Ctrl+C недостаточен.

**Только после положительной последней quiescence, snapshot, разрешения лаборатории и отсутствия параллельных запусков:**

```bash
bash Run_Stage70_V75_AJAX_R19.command --mode paired-diagnostic
```

Команда повторно выполняет отдельный read-only quiescence precheck и требует ручной `READONLY` до передачи управления оригинальному runner. Сохраняются бюджеты A=256/B=384, исходные admission, scope, sandbox, seccomp, NoNewPrivs и запрет Active Scan. Не используйте ввод через pipe/echo. При прерывании прекращайте тесты до нового read-only remote audit.

## Ограничения

Полноценный Ubuntu R19 E2E не выполнялся. Causality PID→AJAX NOT_PROVEN, все 24 matrix cells не закрыты. Реальный macOS/PTTY/SSH сценарий требует evidence после запуска и проверки отсутствия осиротевших потомков. Для R9 необходимо отдельно подтвердить оригинальное R8 evidence без подмены. Никаких GitHub изменений.
