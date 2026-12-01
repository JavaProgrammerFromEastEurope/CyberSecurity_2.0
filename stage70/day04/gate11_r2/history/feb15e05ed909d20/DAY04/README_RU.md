# Stage 70 DAY-04 — development candidate, NOT LAB ACCEPTANCE

Исходный план: `docs/planning/STAGE70_NINE_DAY_TZ_PLAN_2026-11-22.md`, commit `006b408acce88de0f95bb753192f59034222b92f`, blob `7ddd398794a10cebdda5f5d001d256ac0d74cbac`. Результат DAY-03: evidence commit `006b408acce88de0f95bb753192f59034222b92f`, blob `d3aded76005dcb9c901c3a48ad70422431d8c9c0`.

Три оригинальных R32 ZIP вложены побайтово; SHA-256 проверяется в `day04.py`. Исходный R32 и R21 не изменены. Успешный архив EVIDENCE(20261128-173953).zip вложен в QA. Два архива поставки распаковываются в один новый каталог. Python 3.9+ POSIX, macOS для UTM-аудита.

## Реализовано

- WP10: проверка строгой схемы черновика политики с единственным внутренним target, PID 384, ограничениями 60 секунд / 100 запросов / 1 concurrent, коротким сроком действия, разделением заявителя и проверяющего, SHA-256 базовой версии. Это предложенные консервативные границы для review; runtime enforcement отсутствует. Имена не удостоверяют identity. Никакой permit не выдаётся.
- WP11: локальная классификация ограниченного набора заголовков как неподтверждённых technology hints. Заголовки/секреты в результат не копируются. Инвентарь файлов шаблонов проверяет внешний pin манифеста, хеш каждого файла, уникальность и отсутствие посторонних файлов; классификация byte inventory, НЕ доверие к семантике шаблона. Выбор кандидатов только review. Реальные Nuclei templates и бинарник не включены, YAML семантика не проверяется. Исторический AJAX не содержит response headers, поэтому технологии фактической цели UNKNOWN.
- WP12: повторная независимая валидация настоящего evidence оригинальным R32/R21, проверка SHA-256, PID peak, отдельного post-run audit; обязательный отказ в live execution. Не заменяет реальный E2E.

## Команды

`bash DAY04/Run_DAY04.command audit` — офлайн audit и статус gate (exit 0 означает успешный аудит, НЕ допуск).

`bash DAY04/Run_DAY04.command preflight` — также исходный локальный R32 review.

`bash DAY04/Run_DAY04.command utm-audit` — на Mac с TTY после локального preflight вызывает исходный R31 read-only remote audit, ручное READONLY. Не сканирует и не запускает контейнеры. SSH/UTM в среде разработки не проверены.

`bash DAY04/Run_DAY04.command day04-lab` — намеренно exit 4, ни одного сканирования. Даже поддельные 12/12 не открывают путь исполнения. Для продолжения потребуется новый проверяемый runtime gate и реальные доказательства, а не правка флага.

Для review входных файлов: `python3 -B DAY04/day04.py --mode policy-review --input draft.json`; `--mode fingerprint --input observation.json`; `--mode inventory-review --input manifest.json --template-root ./reviewed --manifest-sha256 <separately_trusted_digest> [--observation observation.json]`. См. тесты для схем; синтетические данные не evidence. Pin должен предоставляться независимо доверенной стороной, текущая версия не проверяет её identity. Не копируйте реальные Cookie/Token в observation. Проверка файлов не обеспечивает TOCTOU-защиту исполнения; исполнения нет.

## Незакрытые ворота

DAY-03: 1/12 новых cells, 11 отсутствуют. Полная строгая регрессия не завершена. Независимая source-to-VM attestation отсутствует, хеш движка является самоотчётом. Нужны подтверждённая authority/одноразовый admission, runtime enforcement scope/requests/time/cancel, закреплённые Nuclei binary + независимый доверенный безопасный template set, интеграция с Finding и реальная изолированная WP12 проверка. Docker/ZAP/Nuclei не запускались в текущей сессии. Новые испытания 256/320 запрещены. Production BLOCKED/NO-GO; Stage 71 NOT_OPENED. GitHub не менялся.
