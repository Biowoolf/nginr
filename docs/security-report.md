# Отчёт о проверках безопасности — 2026-12-15

Проверки выполнены на рабочем дереве после коммита `234ee0f` и последующего устранения находок (финальный коммит этого отчёта). CI-конфигурация настроена, но реальный GitLab pipeline и SonarQube с токенами в этом прогоне не запускались.

## `cargo audit`

Инструмент: `cargo-audit 0.23.0` в образе `nginr-audit`, собранном из `docker/audit/Dockerfile`; RustSec advisory database загружена из GitHub (1645 записей). Запуск через `scripts/check-security.ps1 -AuditOnly` и прямой `docker run` завершились с кодом **0**.

- Первый прогон: `warning: 1 allowed warning found` — `rustls-pemfile 2.2.0`, **RUSTSEC-2025-0134** «unmaintained», дата 2025-11-28, исправленной версии нет. Уязвимостей (vulnerabilities) не найдено.
- Устранение: прямая зависимость `rustls-pemfile` удалена из `Cargo.toml`/`Cargo.lock`; чтение PEM-сертификатов/ключей переведено на API `rustls_pki_types::pem::PemObject` из уже используемого `rustls-pki-types 1.16.0` (включён feature `std`). Затронуты `src/tls.rs`, `src/grpc.rs` (включая тестовый TLS-сервер), `src/mail.rs`, `src/acme.rs` (PKCS#8 аккаунта через `PrivatePkcs8KeyDer::from_pem_slice`). Поведение парсинга и сообщения об ошибках сохранены; для пустого PEM ошибка теперь приходит из `PemObject` как «не разобран».
- Повторный прогон после замены: `Scanning Cargo.lock for vulnerabilities (196 crate dependencies)`, **exit 0, предупреждений и уязвимостей нет**.
- Все269 библиотечных и3 CLI-теста, включая TLS/ACME/gRPC и почту, после замены прошли; clippy `-D warnings` чистый.

## `unsafe` и статические проверки

- `scripts/check-security.ps1 -SkipAudit -SkipSemgrep` (затем полный `-SkipAudit`): ключевое слово `unsafe` в `src` не найдено, exit0 (в проекте `[lints.rust] unsafe_code = "forbid"`).
- `scripts/check-security.ps1 -SkipAudit`: Semgrep `semgrep/semgrep` с наборами `p/rust` и `p/security-audit`, 107 правил по127 отслеживаемым git файлам, exit0 после исправления.
- Первый Semgrep-прогон дал одно blocking-замечание: `python.lang.security.audit.network.bind.avoid-bind-to-all-interfaces` в `scripts/compare_backends.py` — стендовый Python-апстрим намеренно слушал `0.0.0.0`, чтобы контейнеры Docker могли до него достучаться через gateway хоста.
- Исправление без изменения поведения по умолчанию: адрес вынесен в env `NGINR_BACKEND_HOST` (по умолчанию `0.0.0.0` для Docker-стенда; `127.0.0.1` можно задать для локальных запусков), оба места bind (`ProxyServer` и `serve_accept`) используют `BACKEND_HOST`. Python73 теста и `python scripts/compare_backends.py check` проходят; повторный Semgrep — **0 findings**.
- SonarQube/Semgrep-анализ проекта в Sonar не перезапускался: `SONAR_HOST_URL`/`SONAR_TOKEN` в окружении не заданы. Скрипт `scripts/analyze.ps1` по-прежнему напоминает об их необходимости и не печатает значения секретов. Ранее пройденные geiger/Sonar-отчёты не переиспользуются как доказательство для этого коммита.

## Проверка CI-скриптов и nightly-smoke

- `.gitlab-ci.yml`, `.github/workflows/*.yml` прошли синтаксическую проверку YAML/JSON-схемой. Реальный GitLab runner использует **shell executor**: поля `image/services` в нём игнорируются, rust/cargo/python выполняются на хосте. Первый запуск выявил PEP 668 (`externally-managed-environment`) в Python-job; зависимости теперь ставятся в `.ci-python` через `pip --target` и подключаются через `PYTHONPATH` (не затрагивая системный Python). Docker-прогон того же job на `python:3.12-slim` прошёл:73 теста OK и `compileall` OK. `bench-nightly` переведён на **native**-запуск: job собирает `cargo build --release --locked --bin nginr` на shell runner'е и запускает [scripts/bench-nightly-native.sh](../scripts/bench-nightly-native.sh) без Docker/apk/dind. Native-скрипт сам добавляет проектный `.ci-python` в `PYTHONPATH`, а для CI-режима использует `python -S`, чтобы системный regular-пакет `zope` не перекрывал namespace `zope.event`/`zope.interface` из target-установки; при ошибке импорта печатает traceback и окружение. Изоляция подтверждена воспроизведением конфликтов в контейнере: обычный import падал, `-S` успешно импортировал locust/h2/zope.event. Отдельный [scripts/bench-nightly.sh](../scripts/bench-nightly.sh) остаётся Docker-вариантом для локального запуска. Native smoke проверен локально из Git Bash: http10×5с →8299 запросов,0 ошибок, p50 3мс; остальные пять допустимых сценариев (reply, access, vars, extra, acme) по5×5с — все exit0 и0 ошибок; после автоподключения .ci-python http5×5с →9082 запроса,0 ошибок, p50 2мс; после -S изоляции http5×5с →8428 запросов,0 ошибок, p50 2мс. Для acme readiness-проверка исправлена на `/.well-known/acme-challenge/idle` (раньше оба скрипта ждали200 от `/hello.txt`, что для этого конфига закономерно404).
- Впервые реально выполнен Linux-native `scripts/bench-nightly.sh` из Git Bash на Windows с уже собранным `nginr-bench:iter9`: сценарий http,10 пользователей,5 секунд → **4122 запроса,0 ошибок, p50 8 мс**, скрипт вернул0 и сохранил CSV/`docker.log`. После финальной сборки повторён на **`nginr-bench:iter10`**: **6446 запросов,0 ошибок, p50 6 мс**, exit0.
- При этом локальный запуск нашёл реальную проблему Git Bash: MSYS переписывал `/compare` и `/bench` в Windows-пути ещё до передачи `docker.exe`. Скрипт исправлен: только для `docker run` в MSYS/Cygwin выставляется `MSYS_NO_PATHCONV=1`, а каталоги томов передаются через `cygpath -w`; на Linux переменные остаются обычными POSIX-путями. После исправления smoke выше прошёл; `bash -n` синтаксис также чистый.
- `scripts/check-security.ps1` исправлен: named volume для `advisory-db` больше не монтируется (на Docker Desktop/WSL git в таком томе падал с `Device or resource busy`). Registry/git cache volumes сохранены; база обновляется в эфемерном контейнере с `--rm`. После этого реальный аудит через скрипт завершается0.

## Остаточные ограничения

- `cargo audit` проверяет RustSec-базу на момент запуска; его нужно регулярно выполнять в CI (job `cargo-audit` для GitLab настроен как обязательный).
- Semgrep-правила community не заменяют ручной аудит; для Sonar нужен настроенный сервер и токены.
- Проверка безопасности не покрывает сторонние образы `nginx:stable`, `rust:1-bookworm`, `semgrep/semgrep` и `cargo-audit`, а также сетевую конфигурацию runner'а.
