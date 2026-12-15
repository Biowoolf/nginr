# Входящие требования

## INC-001 — 2026-12-13

**Source:** user chat
**Text:** Файлы конфигов должны быть как у nginx, чтобы можно было использовать такие же конфиги.
**During:** этап 3 закрыт, этап 4 (прокси) не начат
**Class:** MVP+. Синтаксис nginx становится следующим этапом, до прокси. Незнакомая директива не даёт процессу стартовать.
**Status:** сделано. Конфиг читается как nginx, незнакомая директива и `if` не дают стартовать, цикл `include` отвергается. Прокси читает `proxy_pass` и `upstream` из этого же файла.

## INC-002 — 2026-12-13

**Source:** user chat
**Text:** Написать тесты по каждому компоненту, прогнать их в Locust под нагрузкой для nginx и nginr, сравнить, что быстрее. Если прогон даёт ошибку — список исправлений и правка.
**During:** этап 11 (gRPC) уже описан в плане, этапы 12–17 ещё не начаты
**Class:** этап 18, после открытого набора и до Plus
**Status:** выполнено. Сценарии Locust и стенд сравнения сделаны; парные Docker/release-прогоны и оптимизации итераций 1–8 — в [optimization-log.md](../optimization-log.md). Итог: gRPC — 0 ошибок на 90 981 запросе, pooled proxy — около 99–100% nginx, длинная статика — plain HTTP/1.1 около 94%, TLS около 88,5%, HTTP/2 около 101,5% nginx. Холодный `proxy` без keepalive остаётся ограничением Docker-стенда, а не ошибкой кода; штатный сравнительный сценарий — `proxy_pooled`. Plus не начат.

## INC-003 — 2026-12-14

**Source:** user chat
**Text:** То, что касается unix или запуска в Linux, проверять в контейнере Docker.
**During:** этап 15 (поток) запущен
**Class:** правило проверки текущего этапа. Сокет UNIX и поведение, которое есть только на Linux, не помечаются отказом из-за Windows-хоста. Их прогон — `scripts/test-linux.ps1` в контейнере Linux. Обычный `cargo test` на Windows остаётся для остального.
**Status:** сделано на этапе 15. `scripts/test-linux.ps1` в контейнере `rust:1-bookworm` прогнал 140 тестов библиотеки, включая сокет `unix:`.

## INC-004 — 2026-12-15

**Source:** user chat
**Text:** Нужна сквозная трассировка критичных операций: иерархические спаны с таймингами и исходами фаз, W3C Trace Context, экспорт OTLP, без секретов и с измеримым бюджетом накладных расходов.
**During:** этапы 1–18 и оптимизации 1–8 выполнены; Plus не начат
**Class:** следующая очередь, выше косметических оптимизаций; дополняет [code-health-plan.md](../code-health-plan.md) (K1) и [optimization-plan.md](../optimization-plan.md) (O1/O7). Полная постановка — [tracing-task.md](../tracing-task.md).
**Status:** выполнено (TRACE-001, 2026-12-15; финальные хвосты). Реализованы W3C `traceparent` версии 00, `tracestate`/`baggage` (валидация, нормализация, передача proxy/gRPC; без vendor-merge и декодирования baggage), иерархические спаны HTTP/proxy/gRPC/cache/TLS/ACME/stream/mail, точные спаны фильтров тела, доступа (`access.check`, `limit.active`/`limit.rate`/`limit.key_kind` одной зоны), приложений (`app.*`, включая `app.response_headers`/`app.response_body`) и исходящего TLS gRPC (`tls.handshake` под `grpc.connect`), `trace_id`/`span_id` в access log. Экспорт — OTLP/HTTP JSON (по умолчанию), protobuf или OTLP/gRPC (`NGINR_TRACE_PROTOCOL=grpc`); `NGINR_TRACE_TAIL=errors|off` (default `errors`); `NGINR_TRACE_SAMPLE_PERCENT=0` по умолчанию полностью выключает сбор. `GET /metrics/prometheus` отдаёт Prometheus text exposition с той же Bearer-авторизацией. Фактические env, спаны и известные ограничения — в [tracing-task.md](../tracing-task.md); замеры и приёмка — в [optimization-log.md](../optimization-log.md).
