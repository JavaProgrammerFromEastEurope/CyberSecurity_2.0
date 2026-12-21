# DAY-04 WP11 native parser candidate
Исходный RUNTIME_REFERENCE_CANDIDATE сохранён побайтово. Единственный новый режим удалённого запуска: validate без URL/target, с ручным VALIDATE, -duc и -ni. Не меняет PATH, не устанавливает Nuclei, не запускает ZAP или сканирование. Проверяется абсолютный путь и SHA-256 бинарника из пользовательского журнала, закреплённый шаблон статического маркера, версия, exit code и точный маркер успешной валидации. Отдельный временный HOME. SSH с StrictHostKeyChecking=yes; существующий известный хост должен быть подтверждён заранее. Evidence ZIP и sidecar сохраняются в Documents/CyberSecurity_2.0/EVIDENCE. На Mac используется Python stdlib.

`bash DAY04_PARSER/Run_DAY04_PARSER.command audit` — проверка вложенных архивов и шаблона, без SSH.
`bash DAY04_PARSER/Run_DAY04_PARSER.command validate` — фактический parser preflight на UTM, не E2E.

Локальные тесты используют тестовые записи для классификации, фактические процессы Python для тайм-аута. Nuclei ARM64 в текущей среде не исполнен. Независимая аттестация, OS egress isolation, PID cgroup enforcement, remote quiescence, полноценный WP10/WP11/WP12 E2E не доказаны. Не изменять исходный R31/R32. DAY03 matrix 1/12, полная регрессия pending. Production BLOCKED/NO-GO; Stage71 NOT_OPENED. Не выполнять сканирование до обязательных gates.
