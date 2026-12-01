# DAY-04 — runtime reference candidate, not scanner acceptance

Оригинальные OFFLINE_CANDIDATE SOURCE, QA и CHECKSUM вложены без изменения. R32 и успешный реальный AJAX остаются внутри предыдущих архивов. Новый журнал Mac сохранён отдельно в QA. Не повторять старые PID 256/320. Production BLOCKED/NO-GO; Stage 71 NOT_OPENED.

## Что работает
- WP10: проверка двух Ed25519-подписей по закреплённому реестру, точная привязка baseline, одноразовый permit, SQLite BEGIN IMMEDIATE/FULL, устойчивость к повторному использованию после аварийного выхода, ограничение числа операций и проверка срока/конкурентности. ReferenceSession — только GET/HEAD на 127.0.0.1, порт включён в подписанное согласование; fixture не связан с реальным ZAP. Сетевой тайм-аут ограничен для отдельных операций, не является строгим абсолютным watchdog для произвольного сервера. PID 384 — поле политики, не OS cgroup enforcement в локальном тесте.
- WP11: один специально созданный безвредный шаблон статического маркера, pinned bytes, проверка оригинальным inventory validator. Не проверен фактическим парсером Nuclei, не является набором доверенных шаблонов уязвимостей.
- WP12: повторная проверка оригинального baseline, локальные reference HTTP и ledger тесты. Реальные Active Scan и Nuclei не запускались; полный приёмочный gate закрыт.

## Запуск
`bash DAY04_RUNTIME/Run_DAY04_RUNTIME.command audit` — проверка вложенных архивов, оригинальный DAY04 audit и template inventory. Только Python stdlib.
`bash DAY04_RUNTIME/Run_DAY04_RUNTIME.command inventory` — то же, затем с ручным READONLY инвентаризация зависимостей Ubuntu по существующему SSH адресу. Никаких установок, запуска сканеров или контейнеров, записи в VM. Локальный evidence сохраняется в Documents/CyberSecurity_2.0/EVIDENCE. Имя пользователя и адрес унаследованы из R31/R32. Данный новый маршрут SSH не исполнялся в текущей среде.
`bash DAY04_RUNTIME/Run_DAY04_RUNTIME.command reference-tests` — локальные тесты (Python с cryptography; проверено на 46.0.4). Не устанавливает зависимость автоматически.

## Ограничения
Ключи тестовые, ephemeral, нет независимого provisioning / UID / OS-MAC / защищённого монотонного anti-rollback root. Локальная SQLite не защищена от отката или изменения владельцем. Python-объекты не security boundary. Локальный порт не доказывает идентичность процесса, доверенность fixture ограничена тестовой средой. Данные не дают реальный admission. Незакрыта 11/12 матрица DAY-03, полная регрессия, внешний runtime enforcement, доверенные Nuclei шаблоны, реальные ZAP/Nuclei E2E. GitHub не изменён.
