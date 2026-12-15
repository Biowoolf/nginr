# Контекст работы

Обновлено: 2026-12-15. Этот файл — первая страница для человека и для субагента. Не перечитывать весь репозиторий и прошлые чаты, если ответ уже есть здесь или в текущем разделе [plan.md](../plan.md).

В конце своего этапа обнови раздел «Сейчас» и строку модуля в [components/_index.md](components/_index.md). Не копируй сюда весь план.

## Сейчас

Открытый набор этапов 1–18 функционально реализован: каркас, файлы, location, текст nginx, прокси и балансировка, TLS и ACME (HTTP-01), сжатие и диапазоны, доступ, переменные, HTTP/2, кэш, зеркало и нарезка, gRPC, FastCGI, SCGI, uwsgi, memcached и CONNECT, правка тела (`sub_filter`, вставка файла, `charset utf-8`, урезанный SSI), HTTP/3, поток TCP и UDP, почта (IMAP, POP3, SMTP, STARTTLS), открытый набор (каталог, статус, Referer, ссылка, кука, WebDAV, FLV, MP4, картинки, XSLT, MaxMind и OpenTelemetry), сравнение с nginx. Последний прогон на Windows: **371 библиотечный тест и 3 CLI-теста**, **79 Python-тестов** стенда, `cargo fmt --all -- --check` и `cargo clippy --all-targets --locked -- -D warnings` зелёные. Сокет `unix:` проверяет `scripts/test-linux.ps1`, не этот прогон. Финальный release-образ — `nginr-bench:iter13`.

Функциональные и оптимизационные задачи этапа 18 закрыты. Итоги оптимизаций, финализации и CI, замеры и условия — в [optimization-log.md](optimization-log.md). После iter10 прошли TRACE-001 (JSON/protobuf OTLP, точные спаны фильтров/доступа/apps/TLS), гистограммы и защищённый HTTP-эндпоинт метрик, vectored write/ленивые таймеры LimitedIo. `cargo audit` чистый; реальный pipeline на shell runner настроен и зелёный на этапе, где это подтверждено логом; отчёт — [security-report.md](security-report.md). Холодный `proxy` без keepalive после исправления стенда (asyncio-апстрим в Docker-сети) стал валидным: iter12 — nginx1808,7/0 ошибок, nginr1772,0/0; apps и stream также валидны с нулём ошибок у обоих. Повторная приёмка http/reply/grpc/extra/mail на iter13 — все восемь ранее проблемных строк валидны (mail nginx быстрее~1%, proxy/stream nginx, apps/http/reply/grpc/extra nginr). Plus не начат.

Что дали оптимизации (подробности — в журнале):

- gRPC-пул HTTP/2-соединений: release iter3 — **90 981 запрос, 0 ошибок** (у nginx 27 285); iter5 — 91 393 запроса, 0 ошибок.
- Pooled proxy: около **99–100% nginx** по goodput (iter5 — 99,4%, 101 186 против 101 795, ошибок 0).
- Кэш: асинхронный дисковый ввод-вывод и горячий RAM-слой. Hot RAM дал +6,2% RPS против disk-only (50 977 против 48 202, ошибок 0); потоковая запись больших и chunked-ответов снизила пиковый RSS холодного miss примерно в 4,5 раза; большие попадания читаются с диска потоком.
- Длинная статика 32 МиБ, один клиент: plain HTTP/1.1 — около **94,1%** nginx (98,90 против 105,03 МБ/с; рост в 6 раз к iter4), TLS HTTP/1.1 — **88,5%** (71,22 против 80,47), HTTPS HTTP/2 — **101,5%** (103,31 против 101,83; рост в 3,5 раза после `FileChunks`). `sendfile` не реализован; остаток ~6% только на plain HTTP/1.1 признан нецелесообразным приоритетом.
- Наблюдаемость: access log H1/H2/H3 после завершения тела, OTel-спан с длительностью до конца тела, opt-in метрики `NGINR_METRICS_INTERVAL_MS` (JSON, target `metrics`, только счётчики), встроенная трассировка TRACE-001.

TRACE-001 реализован (2026-12-15), пункт 2 — итерация 18. Новый модуль `src/trace.rs` добавляет иерархические спаны HTTP/proxy/gRPC/cache/TLS/ACME/stream/mail; точные спаны фильтров тела (`http.body_filter`, `body.sub_filter`, `body.ssi`, `body.insert_file`, `http.gzip`, `http.image_filter`, `http.xslt_transform`), доступа (`access.check`, `access.limit_conn`, `access.limit_req`, `access.auth_request`), приложений (`app.<kind>.attempt`, `app.connect`/`send_request`/`response`/`release_connection`, `app.forward` без адресов) и исходящего TLS gRPC (`tls.handshake` под `grpc.connect` для TLS); строгий входящий `traceparent` версии 00 и исходящий `traceparent` для proxy/gRPC. `trace_id` и `span_id` добавлены в access log. Экспорт — асинхронный OTLP/HTTP JSON (по умолчанию, `application/json`) или бинарный protobuf (`NGINR_TRACE_PROTOCOL=protobuf`, `application/x-protobuf`); это не OTLP/gRPC. Трассировка по умолчанию выключена: `NGINR_TRACE_SAMPLE_PERCENT=0` полностью отключает сбор, включая tail; при `>0` сохраняются head-сэмплы и tail-трейсы с исходом не `complete`, длительностью ≥ `NGINR_TRACE_SLOW_MS` или 5xx корня. Остальные env: `NGINR_TRACE_MAX_SPANS_PER_TRACE=64` (включая root, 2…4096), `NGINR_TRACE_QUEUE_CAPACITY=1024` (16…65536), `NGINR_TRACE_TIMEOUT_MS=2000`, `NGINR_TRACE_ENDPOINT` (без него сеть не используется, последние 64 батча — во внутреннем буфере), `NGINR_TRACE_SERVICE_NAME=nginr`, `NGINR_TRACE_PROTOCOL=json|protobuf` (по умолчанию `json`, строго нижний регистр). Некорректное значение пишет ERROR в target `trace` и отключает трассировку; числовые лимиты вне диапазона ограничиваются. Ограниченная очередь `mpsc` с `try_send`, батчи до 64 спанов/100 мс, счётчики потерь в `trace::stats()` (выводятся в метриках как top-level `trace`), graceful shutdown до 2 с. Фактические спаны, env и ограничения — в [tracing-task.md](tracing-task.md); замеры накладных расходов — в [optimization-log.md](optimization-log.md), итерация 19: при 1% throughput −2,0…−2,9% (в пределах 3%), но p95 +3–4 мс (6–8%), цель по p95 не подтверждена; при 100% очередь теряет часть спанов. Ограничения: нет `tracestate`/`baggage`; `app.response` не разделён на read_header/read_body, его `response.bytes` — payload; `stream.udp.worker` завершается только при остановке; в `access.check` не логируются active count/key_kind/rate; входящий TLS-handshake — отдельный root, HTTP-запросы на нём не в том же trace; OTLP/gRPC нет; без custom CA/insecure и без ретраев коллектора; недоступный/медленный коллектор, graceful shutdown и 30-мин soak ещё не завершены; атрибуты — ответственность инструментатора.

Пункт 4 (итерация 20): добавлен `src/hist.rs` — 15 глобальных гистограмм длительностей (HTTP общая и по классам, proxy/gRPC connect/headers/body, cache lookup/store) с фиксированными корзинами и приближёнными перцентилями. Снимок метрик получил top-level `histograms` и `trace` (`enabled`, `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans`). Появился отдельный HTTP-эндпоинт: `NGINR_METRICS_LISTEN` (default off) и опциональный `NGINR_METRICS_TOKEN` (Bearer 1…4096 видимых ASCII; без токена только loopback; non-loopback без токена, invalid или bind error → ERROR и эндпоинт off, основной сервер жив). `GET /healthz` публичный; `GET /metrics` — `application/json`, `Cache-Control: no-store`, только с корректным Bearer (иначе 401 + `WWW-Authenticate`); HEAD без тела, 404/405/431/408, 64 соединения, plain HTTP/1.1 без TLS/keep-alive, `Connection: close`. Подробности — в [user.md](user.md) и [architecture.md](architecture.md).

Пункт 6, low-risk часть: `http::LimitedIo` реализует `poll_write_vectored`/`is_write_vectored`, чтобы hyper HTTP/1 мог использовать Queue/writev (plain TCP и rustls) без промежуточной копии каждого 64-КиБ чанка; `Sleep`-таймеры чтения/записи создаются лениво только при реальном ожидании, а не на каждом poll. Семантика inactivity-таймаутов сохранена тестами, HTTP/2 и HTTP/3 не затронуты; `http::tests` — 53. A/B-замер накладных расходов — см. [optimization-log.md](optimization-log.md).

Дальнейшие кандидаты (не начаты): завершить нагрузочную приёмку TRACE-001 (недоступный/медленный коллектор, graceful shutdown, 30-минутный soak, повтор gRPC A/B); пункт 5 — async backend и повторная приёмка proxy/apps/stream/mail; пункт 6 — TLS/multi-client профиль, hot-tier, sendfile/access-log; опционально `tracestate`/`baggage` и OTLP/gRPC; расширенные soak-тесты. Plus не начат.

На этапе 18 анализаторы прошли: Semgrep, cargo-geiger и SonarQube, `scripts/analyze.ps1` завершился с кодом 0. MD5 оставлен только в `secure_link`, потому что так задан алгоритм nginx. Секреты Sonar в репозиторий и в чат не попадают.

## Что это

`nginr` слушает адреса из конфига nginx и отвечает по правилам, которые уже описаны в `plan.md`. Незнакомая директива не даёт процессу стартовать: молча пропускать `proxy_pass`, `ssl` или `gzip` нельзя. `if` принимается только в узком виде этапа 8.

Стек: tokio, hyper (HTTP/1 и HTTP/2), rustls, quinn и h3. Свой разбор кадров HTTP, HTTP/2, HPACK и QUIC не пишем.

## Куда смотреть

| Вопрос | Файл |
|---|---|
| как запустить и что уже работает | [user.md](user.md) |
| схемы, модули, функции | [architecture.md](architecture.md) |
| куда вшивать код, имена функций | [wiring.md](wiring.md) |
| критерий готовности этапа | `plan.md`, один раздел |
| синтаксис директивы nginx | `inventory.md` |
| что сознательно не делаем | `dropped.md` |
| поведение модуля | [components/_index.md](components/_index.md) |
| пример запуска | `config.example.conf` |
| итоги оптимизаций и замеры | [optimization-log.md](optimization-log.md) |
| трассировка TRACE-001 (реализовано) | [tracing-task.md](tracing-task.md) |

## Правила, которые уже ломали сборку и тесты

- В своём коде нет `unsafe`. В `Cargo.toml` это `forbid`.
- Ошибки конфига — русские строки, как в соседнем коде. Процесс при плохом запросе не падает.
- В журнал не попадают тела, пароли, `Authorization`, `Cookie`, ключи, токены ACME и значения секретных заголовков. Access log, OTel-спаны, метрики и трассировка следуют тому же правилу: только перечисленные безопасные поля и счётчики; в метриках нет адресов апстримов, ключей кэша, заголовков и тел.
- Таймаут, если он задан, от 1 до 600 секунд. Исключение: `keepalive_timeout 0` выключает keepalive. По умолчанию keepalive 75 секунд.
- Тесты, которые читают ответ до EOF, посылают `Connection: close`. Иначе чтение ждёт 2 секунды и падает.
- На этой Windows закрытый `127.0.0.1` часто не отказывает сразу. Для быстрой ошибки апстрим должен принять соединение и сбросить его. Ответ шлюза тогда 502 или 504.
- Сокет `unix:` и поведение, которое есть только на Linux, проверяются в контейнере Docker скриптом `scripts/test-linux.ps1`. Хост Windows их не отменяет и не помечает отказом «на этой системе». `cargo test` на хосте по-прежнему обязателен. Каталог `target` хоста в контейнер не монтируется: у контейнера свой `CARGO_TARGET_DIR`.
- `proxy_pass` с переменной отвергается. Переменные не подставляются в `root`, `alias` и пути сертификатов. Подстановка не исполняется как конфиг и не выходит из каталога.
- `flate2` только с `rust_backend`. Зону лимита не выделяем размером из конфига: это карта, не буфер на гигабайт. `keys_zone` у кэша — ленивый payload-бюджет горячего RAM-слоя, не карта ключей (см. ниже).
- HTTP/2 выключен, пока нет `http2 on` или `listen … http2`. Быстрый сброс ограничен в hyper: 20 ожидающих сбросов и 10 локальных. `None` в эти лимиты не передаём.
- Клиент прокси к обычному апстриму остаётся HTTP/1.1. HTTP/2 к апстриму — только у gRPC.
- Кольцо `ring` для rustls собрано с предупреждением о постквантовых группах. `aws-lc` на этой машине не собираем. Провайдер помечен `allow(deprecated)`.
- Коммит и push только по явной просьбе. В сообщение коммита не добавлять `Co-authored-by`.
- `keys_zone=N` в `proxy_cache_path` — ленивый бюджет payload горячего RAM-слоя: до N байт, одна запись ≤ `min(N, 1 МиБ)`; память заранее не выделяется. LRU-вытеснение из RAM не удаляет файл на диске, disk-hit прогревает RAM. `max_size` ограничивает диск.
- Тела больше лимита горячей записи (`min(keys_zone, 1 МиБ)`), а также chunked/без `Content-Length` пишутся в кэш потоково; тела >1 МиБ в RAM не кладутся.
- Метрики — opt-in: `NGINR_METRICS_INTERVAL_MS` (1000…600000 мс) даёт периодический JSON в target `metrics`; HTTP-эндпоинт отдельный opt-in: `NGINR_METRICS_LISTEN` (SocketAddr, по умолчанию выключен) и `NGINR_METRICS_TOKEN` (Bearer 1…4096 видимых ASCII; без токена только loopback; non-loopback без токена/invalid/bind → ERROR, эндпоинт off, основной сервер жив). `GET /healthz` публичный; `GET /metrics` — JSON `Cache-Control: no-store` только с корректным Bearer (401 + `WWW-Authenticate`), HEAD — те же заголовки без тела, 404/405/431/408; 64 соединения, timeout 5 с, заголовки 8 КиБ, plain HTTP/1.1 без TLS/keep-alive. Снимок: `http`, `caches`, `grpc_pools`, `proxy_upstreams`, `histograms`, `trace`; `trace`: `enabled`, `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans`.
- Гистограммы всегда включены (атомики, без env и меток): 15 глобальных — `http_request_duration_ms` + `_1xx`…`_other`, `proxy_connect/headers/body_duration_ms`, `grpc_connect/headers/body_duration_ms`, `cache_lookup_duration_ms`, `cache_store_duration_ms`. Корзины мс: 1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000, +Inf; JSON `{count, sum_ms, buckets:[{le,count}], p50_ms,p95_ms,p99_ms}`, корзины кумулятивные (`le:null` для +Inf), перцентили приближённые (верхняя граница корзины; для +Inf — наблюдённый max; null при count 0). Фазы тела proxy/gRPC могут включать обратное давление потребителя/кэша; `cache.lookup` не наблюдает bypass до `CacheZone`, ошибки кодирования до `cache.store` не входят; снимок Relaxed/неатомарный.
- Трассировка — opt-in: `NGINR_TRACE_SAMPLE_PERCENT=0` по умолчанию полностью выключает сбор; при `>0` работают head-сэмплирование и tail (ошибка/обрыв/таймаут, длительность ≥ `NGINR_TRACE_SLOW_MS`, 5xx корня). Env читаются один раз в `trace::init()`; некорректное значение — ERROR target `trace` и трассировка выключена. Экспорт только OTLP/HTTP: JSON по умолчанию или protobuf при `NGINR_TRACE_PROTOCOL=protobuf` (`application/x-protobuf`); OTLP/gRPC нет. Без endpoint сеть не используется, последние 64 батча — внутренний буфер. Счётчики `trace::stats()` доступны в снимке метрик как top-level `trace` (лог и `/metrics`). Новые спаны создаются через `trace::start_root`/`start_child`/`start_child_with`; незавершённый `Span` при Drop получает `aborted`, секреты и тела в атрибуты не передавать.
- Компонент закрывается вместе со страницей `docs/components/<имя>.md`: назначение, входы и выходы, зависимости, журнал. Указатель `docs/components/_index.md` на неё ссылается. В конце этапа страница обновляется, если поведение модуля изменилось.

## Проверка

Из `K:\PROJECTS\NGINR`:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

Все команды должны закончиться с кодом 0. Предупреждение clippy — ошибка. Python-тесты стенда: `python -m unittest scripts.test_compare_backends scripts.test_locust_common -v` (79 тестов). Этап в `plan.md` отмечается только после этого. Страница затронутого модуля в `docs/components/` обновляется в том же изменении.

## Как ставить следующий этап

Один этап за раз. Субагент читает этот файл, [wiring.md](wiring.md) и один раздел `plan.md`. По ним уже есть имена функций и место ветки в `route`. `src/nginx_conf.rs`, `src/http.rs` и `src/proxy.rs` целиком не читаются: открывается только функция, имя которой названо в карте. Следующий этап сам не открывает. Если тесты не зелёные, следующий этап не начинается.
