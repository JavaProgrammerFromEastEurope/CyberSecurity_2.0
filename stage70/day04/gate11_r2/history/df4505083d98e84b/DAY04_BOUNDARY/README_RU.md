# DAY-04 — ZAP Mandatory Execution Boundary candidate

Статус: BLOCKED/NO-GO. DAY-03 1/12; DAY-05 и Stage 71 не открыты.

## Что реализовано
- `boundary.py`: закрытая admission-функция без пути запуска. Точный Git blob `06f4ba64a658dd3cb14bb1800c6533db1aa754eb` преобразуется только в отдельную копию: тела `ZapPassiveAdapter.run` и `_api` заменяются безусловным PermissionError. Остальные строки/сигнатуры остаются прежними. Исторический Git tree не модифицируется.
- `launcher.py`: исходный WP12 restore/classify проверяет точный новый deadline receipt и всю наследуемую историю. Только фиксированный fixture, ручной TTY consent, SSH. Сканер не стартует.
- `remote.py`: читает `git show 9de9fe0c2fc4e31d695aa9f3bd4594a0a5ecf5dd:src/cybersec/scanners.py` из существующего `~/CyberSecurity_2.0_Day03_R6`. Не fetch/pull, не checkout, не commit. При отсутствии объекта — BLOCKED. Исходные байты включаются в receipt, кандидат проверяется локально повторно.
- `worker.py`: оригинальный системный transient service, UID cyberadmin, TasksMax=384, PrivateNetwork, seccomp, NNP, независимый RuntimeMaxSec 45s. Девять запретов на пути выполнения (6 coordinator operations, run, _api, registry run); оригинальный meter/watchdog выполняют два отрицательных контрольных HTTP сценария на loopback. Никаких внешних адресов и активных сканирований. Python audit hook фиксирует попытки I/O только в проверяемых вызовах. Восемь raw OS snapshots. Исходный systemd deadline 5s REAL PASS наследуется, не повторяется.
- `inventory.py`: эвристический статический перечень ZAP-related source files, без запуска. Это не полный call graph репозитория и не доказательство отсутствия обхода.

## Запуск Mac
Проверить SHA256 SOURCE, QA, QA_BOUNDARY/SHA256SUMS.txt из третьего ZIP; распаковать SOURCE и QA в тот же каталог. `bash DAY04_BOUNDARY/Run_DAY04_BOUNDARY.command fixture`. Ввести BOUNDARY, LAB, SNAPSHOT, YES, при запросе пароль Ubuntu sudo. Сохранить новый DAY04_BOUNDARY_*.zip и sidecar независимо от результата. Режим audit не выполняет SSH. startup/passive/active/resume/api/legacy возвращают exit 4 до SSH.

## Граница гарантий
Новый кандидат не установлен в VM/Git, прямой вызов API/старых скриптов вне кандидата не закрыт на уровне ОС. Нельзя считать Python audit hook независимой security boundary. Нет фактической интеграции meter с ZAP, независимой approval authority или MAC confinement; локальные тесты преобразования используют явно синтетический fixture. Реальный оригинальный Git blob, systemd отрицательные сценарии и cleanup предстоит проверить в UTM. Если отчёт потерян или прерван SSH, состояние удалённого сервиса остаётся неподтверждённым; не повторять до read-only audit. Старые ZAP/Nuclei результаты сохранены, новая оркестрация сканеров не выполнялась. Полная историческая R12–R22 регрессия не заменена быстрыми наборами.
