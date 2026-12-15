# Запуск

**План:** [этап 1](../../plan.md)
**Тесты:** `tests/cli.rs`, `cargo test`

## Назначение

Точка входа процесса и разбор CLI в `src/cli.rs`.

## Контракты

- `nginr [--] config` запускает сервер; `--` завершает опции и разрешает путь, начинающийся с `-`. `-h/--help` и `-V/--version` (версия и commit из `NGINR_BUILD_COMMIT`, только 7–64 hex) печатают в stdout и возвращают 0.
- `-t/--test config` только загружает конфиг: без runtime, tracing, metrics, сокетов и bind (может открыть настроенные логи). `--print-default-config` печатает минимальный комментированный конфиг в stdout. Ошибка аргументов (включая отсутствие аргументов) — код 2, ошибка конфигурации/запуска — код 1.
- Дальше только для обычного запуска процесс слушает, пока не придёт сигнал остановки; runtime и фоновые подсистемы стартуют лишь для `Run`.
- Журнал — `tracing` в stdout. Уровень из `RUST_LOG`, иначе `info`. Отдельная цель `access` — строки доступа.
- Для OTLP TLS доступен `NGINR_TRACE_CA_CERTIFICATE` (PEM-путь частного CA, заменяет webpki-roots; invalid/missing/пусто/мусор/>1MiB/каталог → tracing off); `NGINR_TRACE_EXPORT_RETRIES` default 0 clamp 0…10 и `NGINR_TRACE_EXPORT_BACKOFF_MS` default 100 clamp 1…60000 (exponential cap60s). `TIMEOUT` — на попытку; worker async и shutdown bounded; см. [tracing-task.md](../tracing-task.md).

## Зависимости

`nginr::load` и `nginr::Server`.

## Журнал

В stdout попадает то, что разрешили модули. Тела и секреты туда не добавляются.
