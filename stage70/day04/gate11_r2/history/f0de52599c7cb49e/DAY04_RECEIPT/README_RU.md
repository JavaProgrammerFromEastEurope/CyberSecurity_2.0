# DAY-04 — native parser evidence receipt and marker preview

Неизменяемый NATIVE_PARSER_CANDIDATE сохранён в трёх исходных ZIP. Новый код не запускает сканеры и не выдаёт admission. Проверяет полученные `DAY04_NATIVE_PARSER_<uuid>.zip` и `.zip.sha256` (формат исходного launcher), точное множество записей, CRC, размер, SHA manifest, строгий JSON, exit codes, версию, marker, запрет active scan и production. Результат REPORTED_PASS — согласованность предоставленного evidence, не независимая аттестация. Подделка всего архива и sidecar без внешней доверенной подписи не исключена.

`python3 -B DAY04_RECEIPT/receipt.py /path/to/DAY04_NATIVE_PARSER_<uuid>.zip` — локальный импорт пары файлов. `marker_preview` — исключительно офлайн-контракт синтетической записи, не настоящий Nuclei JSONL и не проверка уязвимости. Порт 18080 выбран для примера; согласование фактического fixture и проверка native schema pending. Маркер не попадает в Finding и не повышает confidence. Сырые заголовки не копируются в результат.

На GitHub commit 006b408acce88de0f95bb753192f59034222b92f существующий `src/cybersec/scanners.py` blob 06f4ba64a658dd3cb14bb1800c6533db1aa754eb использует production admission и широкие теги, не точный закреплённый шаблон. Не ослаблять admission, не подменять исходный адаптер. `src/cybersec/models.py` blob 9efdae34e5d433ea37d3e8a759115a125ecd9f91 содержит Finding; маркер не является Finding. GitHub не изменён.

Следующий фактический шаг: запустить оригинальный Native Parser launcher validate на Mac, отправить архив и sidecar, проверить настоящую схему результата. Реальный Nuclei/ZAP scan NOT_RUN, DAY03 1/12, полная регрессия pending, OS confinement не подтверждён, Production BLOCKED/NO-GO; Stage71 NOT_OPENED.
