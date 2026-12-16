# Карта кода `src`

Навигационная карта фактической раскладки модулей. Это не ADR и не план: архитектурные схемы
и принятые решения — в [architecture.md](architecture.md), история оптимизаций — в
[optimization-log.md](optimization-log.md), долгосрочные кандидаты на декомпозицию — в
[code-health-plan.md](code-health-plan.md). Размеры ниже — снимок на 15.12.2026, строки
приведены вместе с комментариями и тестами и могут немного меняться при правках.

## Верхний уровень

| Модуль | Ответственность | Размер |
|---|---|---|
| [lib.rs](../src/lib.rs) | Корень библиотеки: объявления `mod`/`pub mod`, экспорт `load`, `Config`, `Server`; имена `mod trace` и `mod metrics` не меняются. | 22 строки |
| [main.rs](../src/main.rs) | Точка входа: разбор аргументов, загрузка конфига, runtime/логи, сигналы, код выхода. | ~180 строк |
| [config/mod.rs](../src/config/mod.rs) | Модель `Config` и директив, значения по умолчанию, проверка/доступ к конфигу; каталог уже разбит на `model`, `logs`, `legacy`, `tests`, подключает парсер nginx; подробности ниже. | ~1,6 тыс. строк в каталоге |
| [nginx_conf.rs](../src/nginx_conf.rs) | Лексер/парсер и сборка nginx-конфига: `Parser`, `Stmt`, include, контексты, все `parse_*`/`apply_*`. | ~11,5 тыс. строк, ~419 КБ |
| [server/mod.rs](../src/server/mod.rs) | Приём соединений TCP/UDP/QUIC, привязка дверей, классификация протокола, TLS/ALPN, запуск HTTP/1/2/3, почта/поток, фоновые задачи и остановка; каталог уже разбит на подмодули, подробности ниже. | ~3,2 тыс. строк в каталоге (из них ~2,2 тыс. — тесты) |
| [http.rs](../src/http.rs) | HTTP/1, HTTP/2 и HTTP/3: обслуживание соединения, разбор запроса, маршрутизация (ROUTE-03 try_files/index internal redirect в app-location), HTTP-CORE-01 (server_tokens/etag/IMS/redirect finalizer/merge_slashes/headers/chunked_disabled/error pages/symlinks), BODY-01 (chunked limit drain/Expect100/response cap decoupling/shared client_body), лимиты, тело ответа, access log/трассировка. | ~8,3 тыс. строк, ~304 КБ |
| [client_body.rs](../src/client_body.rs) | BODY-01 shared helper: memory→temp ring, client_body_buffer_size/temp defaults, random16/create_new/0600 Unix/canonical base+per-level symlink checks/Drop cleanup/async retry Windows; used proxy request buffering (not response) and all apps. | 327 |
| [reply/mod.rs](../src/reply/mod.rs) | Постобработка ответа: заголовки/expires, диапазоны, правки тела (sub_filter, SSI, charset, add_before/after_body), gzip/gunzip и ограничение скорости отдачи; каталог уже разбит на подмодули, подробности ниже. | ~3,3 тыс. строк в каталоге |
| [proxy/mod.rs](../src/proxy/mod.rs) | Оркестрация обратного прокси и буферизация запроса/ответа (`buffer.rs`, PROXY-04); каталог уже разбит на `cache`, `protocol`, `transport`, `upstream`, `rewrite`, `tests` (тесты — фасад `tests.rs` и тематические файлы `tests/`, см. ниже). | ~10,9 тыс. строк в каталоге |
| [grpc/mod.rs](../src/grpc/mod.rs) | gRPC-апстрим: публичный API/оркестрация, пул HTTP/2-соединений, транспорт/TLS, метаданные, тела/трейлеры, спаны и тесты; каталог уже разбит на подмодули, подробности ниже. | ~4,1 тыс. строк в каталоге |
| [apps/mod.rs](../src/apps/mod.rs) | Адаптеры FastCGI, SCGI, uwsgi, memcached и туннель CONNECT к прокси; каталог уже разбит на подмодули, подробности ниже. | ~3,3 тыс. строк в каталоге |
| [extra/mod.rs](../src/extra/mod.rs) | Независимые дополнения: `Live`, referer, userid, WebDAV, autoindex/stub_status, image/XSLT, secure link, FLV/MP4 и OTel-спаны; каталог уже разбит на подмодули, подробности ниже. | ~4,6 тыс. строк в каталоге |
| [tls/mod.rs](../src/tls/mod.rs) | Профили rustls: серверный конфиг, сертификаты/SNI, CRL, mTLS, сессии, клиентский TLS и QUIC; каталог уже разбит на подмодули, подробности ниже. | ~2,2 тыс. строк в каталоге |
| [acme/mod.rs](../src/acme/mod.rs) | ACME-клиент: заказы, проверки владения, получение и продление сертификатов; каталог уже разбит на подмодули, подробности ниже. | ~2,1 тыс. строк в каталоге |
| [dns/mod.rs](../src/dns/mod.rs) | async DNS-ядро и интеграция DNS-01/02/03 + DNS-03-R: `Resolver`/`ResolverConfig`, A/AAAA, failover, TTL/negative cache, singleflight; resolver и proxy_pass hostname, upstream hostname с `resolve` TTL dynamic (last-known/DynamicPeer), без resolve — startup. | ~2,4 тыс. строк в каталоге (26 тестов) |
| [mail/mod.rs](../src/mail/mod.rs) | Почтовый прокси IMAP/POP3/SMTP и STARTTLS; каталог уже разбит на подмодули, подробности ниже. | ~2,0 тыс. строк в каталоге |
| [stream/mod.rs](../src/stream/mod.rs) | Потоковый TCP/UDP-прокси и `ssl_preread` без HTTP-разбора; каталог уже разбит на подмодули, подробности ниже. | ~1,7 тыс. строк в каталоге |
| [vars/mod.rs](../src/vars/mod.rs) | Переменные запроса: подстановка в шаблоны, rewrite/if, runtime `Req`/builtins, `map`/`geo`/`split_clients`, access log, `secure_link` и FastCGI; каталог уже разбит на подмодули, подробности ниже. | ~2,9 тыс. строк в каталоге (18 тестов) |
| [access.rs](../src/access.rs) | Доступ: адреса, Basic (`src/access/{bcrypt,blowfish,password}.rs`), лимиты соединений/частоты (LIMITS-01 generic key templates, burst/nodelay/delayN, multi-zone max, dry-run/log levels, limit.key_kind/limit.dry_run spans), подмена адреса клиента (EDGE-REALIP-01 header real_ip_recursive + trusted proxy_protocol source/binary_remote_addr/remote_port, untrusted ignore). | 1 691 |
| [hist.rs](../src/hist.rs) | Лёгкие атомарные гистограммы длительностей и их снимки. | ~280 строк |
| [trace/mod.rs](../src/trace/mod.rs) | Трассировка: W3C Context, спаны, OTLP-экспорт; подробности ниже. | 4 439 строк в каталоге |
| [metrics/mod.rs](../src/metrics/mod.rs) | Снимок счётчиков, Prometheus-рендер и HTTP-эндпоинт; подробности ниже. | 2 923 строки в каталоге |

## Каталог `config/`

Подмодули приватны; прежние публичные и `pub(crate)` пути `crate::config::*` сохранены
реэкспортами в [config/mod.rs](../src/config/mod.rs), включая `Config`, `ConfigError`, `load`,
типы модели и логирования. `nginx_conf.rs` подключается из `config/mod.rs` через
`#[path = "../nginx_conf.rs"] mod nginx_conf;`, поэтому путь `config::nginx_conf` и тесты
`config::nginx_conf::tests` не меняются. `config::tests` остаётся модулем модульных тестов
(13 тестов, сценарии перенесены без изменений).

| Файл | Ответственность | Строк |
|---|---|---:|
| [mod.rs](../src/config/mod.rs) | Документация, объявления подмодулей, реэкспорты прежних путей; публичный API `Config`, `ConfigError`, `load`, реэкспорт `parse`; подключение парсера nginx. | 85 |
| [model.rs](../src/config/model.rs) | Модель конфигурации и значения по умолчанию: `Endpoint`, `Http2`/`Http3`, `Site`, `Location`, `Reply`, `ContentTypes`/`FALLBACK_CONTENT_TYPE`, `Expires`, `Gzip`/`GzipStatic`, `AddHeader`, `BodyEdit`/`BodyJail`, `LocationKind`, `Files`/`FileBase`/`TryItem`; реэкспорт `TlsSetup`/`ReturnTo`. | 351 |
| [logs.rs](../src/config/logs.rs) | Конфигурация журналирования: LogLevel, LogFile, ErrorLog/ErrorLogTarget, LogFormat, AccessLogSink, COMBINED_LOG_FORMAT, with_request_error_log, ErrorLogLayer, Config::error_log_layer; P2-06a LogFile per-path shared buffer/gzip/flush/if sink/flush_access_logs; P2-06b syslog access_log parser/params/tag/nohostname/server DNS once/lazy UDP+UNIX DGRAM sender/RFC3164-ish format; P2-06c error_log syslog shared SyslogSink/parse_syslog_sink, ErrorLogTarget::Syslog, target+level list/multi-accumulate/off sentinel, severity ignored at config but event severity drives PRI, per-target ErrorLogLayer fan-out. | 1070 |
| [legacy.rs](../src/config/legacy.rs) | Устаревший TOML-формат: `RawConfig`/`RawServer`/`RawLocation`, `parse`, `TryFrom<RawConfig>`, проверки лимитов/путей/регэкспов и сборка `Site`/`Files`. | 576 |
| [tests.rs](../src/config/tests.rs) | Модульные тесты `config::tests` (13 тестов, сценарии перенесены без изменений). | 236 |

## Каталог `vars/`

Подмодули приватны; прежние публичные и `pub(crate)` пути `crate::vars::*` сохранены
реэкспортами в [vars/mod.rs](../src/vars/mod.rs). `vars::tests` остаётся модулем модульных
тестов (17 тестов, сценарии перенесены из `src/vars.rs` без изменений). Каталог разбит по
реальным обязанностям, а не по номерам строк: шаблоны, разбор, runtime/builtins, вычисление
`map`/`geo`/`split_clients`, скрипты rewrite/if, лог-фаза и общие декодеры запроса.

| Файл | Ответственность | Строк |
|---|---|---:|
| [mod.rs](../src/vars/mod.rs) | Документация, объявления приватных подмодулей, реэкспорты прежних путей `crate::vars::*`, `mod tests`; общие лимиты `MAX_EXPAND`/`MAX_URI`/`MAX_DEPTH`. | 40 |
| [template.rs](../src/vars/template.rs) | `Template`/`Piece`: литералы, `$var`, `${var}`, `$1..$9`; generic `parse_template` для LIMITS-01 ключей (text/vars/map/geo/set/header); static value/redirect validation. | 76 |
| [parser.rs](../src/vars/parser.rs) | Разбор шаблонов `parse_template`/`parse_auth_template`, известные имена (`var_known`, `is_builtin`), `def_name`, компиляция regex (`compile_pattern`, отказ от PCRE backrefs) и доли `split_clients` (`parse_share`). | 240 |
| [runtime.rs](../src/vars/runtime.rs) | Runtime запроса: `HttpVars`, `GeoIp`, `OtelExport`/`OtelAttr`/`OtelUrl`, `Parts`, `FastcgiPolicy`, `Req`, `from_parts`, `bind`/`auth_request_set`, `secure_link`, `get` и request/response builtins, `expand`, `$document_root`/`$request_filename`. | 763 |
| [eval.rs](../src/vars/eval.rs) | Rules map/geo/split_clients: Map/MapRegex/Geo/Split; VARS-01 hostnames/case-insensitive exact/wildcards/dot suffix/volatile cache/phase/geo ranges/nested split/longest-prefix/include; P2-04b extracted shared select_map/select_geo used by HTTP Req and StreamVarsCatalog. | 266 |
| [script.rs](../src/vars/script.rs) | Модель скриптов (`ReturnTo`, `HeaderAdd`, `Op`, `RewriteFlag`, `Cond`, `FileTest`, `Effect`) и исполнение: `run_ops`, rewrite/if/return/set/add_header, условия, файловые проверки, захваты, `accept_rewritten`, `redirect_target`. | 406 |
| [log.rs](../src/vars/log.rs) | Лог-фаза: `AccessValues`, `LogSnapshot`, `LogEscape`, `expand_log`, `expand_for_log` с редакцией секретов, `sanitize_log_path`, `escape_log`, `$time_local` и `$remote_user` (Basic). | 275 |
| [helpers.rs](../src/vars/helpers.rs) | Общие декодеры и доступ к данным запроса: `percent_decode`, `arg_value`/`decode_query`, `header_value`, `cookie_value`. | 97 |
| [tests.rs](../src/vars/tests.rs) | Модульные тесты `vars::tests` (18 тестов: шаблоны/валидация, builtins, лог, secure_link, FastCGI, rewrite/if, файловые проверки; P1 vars). | 843 |

## Каталог `trace/`

Подмодули приватны; публичные и `pub(crate)` пути сохраняются реэкспортами в
[trace/mod.rs](../src/trace/mod.rs). `trace::tests` остаётся доступным как модуль
модульных тестов.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/trace/mod.rs) | Документация, объявления подмодулей, реэкспорт прежнего API; public `is_allowed_attribute`/`ALLOWED_ATTRIBUTE_KEYS` via attributes. | 138 |
| [attributes.rs](../src/trace/attributes.rs) | TRACE-EDGE-01a: `ALLOWED_ATTRIBUTE_KEYS`122 (120 production literals + request_id + historical http.status_code), public `is_allowed_attribute`; sensitive-name/unsafe-string filtering, centralized attr constructors/secret audit. | 332 |
| [config.rs](../src/trace/config.rs) | Переменные `NGINR_TRACE_*`, значения по умолчанию/пределы, `TraceConfig`, `TraceEndpoint`, `TraceProtocol`, `TraceTail`; `NGINR_TRACE_CA_CERTIFICATE`, `EXPORT_RETRIES`/`BACKOFF_MS`, `NGINR_TRACE_TRACESTATE_VENDOR`. | 544 |
| [propagation.rs](../src/trace/propagation.rs) | Строгий разбор/валидация W3C `traceparent`, `tracestate`, `baggage`; `RemoteState`; TRACE-PROP-01 baggage_iter/baggage_value/decode_baggage_value, vendor merge/eviction. | 436 |
| [model.rs](../src/trace/model.rs) | `TraceContext`, атрибуты, `SpanKind`, `SpanData`, `TraceBatch`, `Recorder`, жизненный цикл `Span`, task-local `in_context`/`current`, `start_*`, сэмплирование; merged vendor tracestate в root context; centralized attribute constructors. | 824 |
| [otlp.rs](../src/trace/otlp.rs) | Чистые кодировщики OTLP: JSON и ручной protobuf wire-encoder; defense-in-depth attribute filtering even direct SpanData. | 230 |
| [transport.rs](../src/trace/transport.rs) | Сетевой слой OTLP: custom CA PEM для HTTPS/gRPC h2, TCP/TLS, HTTP/1.1 POST, gRPC поверх HTTP/2. | 329 |
| [export.rs](../src/trace/export.rs) | Счётчики/`TraceStats`, очередь, worker и батчинг, bounded retry/backoff с per-attempt timeout и `export_retries`/`export_retry_exhausted`, `init`/`shutdown`, внутренний буфер; baggage/vendor-контекст. | 743 |
| [util.rs](../src/trace/util.rs) | Внутренние помощники: мьютекс без паники, hex/разбор идентификаторов. | 44 |
| [tests.rs](../src/trace/tests.rs) | Модульные тесты трассировки (61 тест; +18 TRACE-EXPORT-01, +10 TRACE-PROP-01, +5 TRACE-EDGE-01a: allowlist/secret audit). | 4 134 |

## Каталог `metrics/`

Подмодули приватны, прежние `crate::metrics::...` имена доступны через реэкспорты в
[metrics/mod.rs](../src/metrics/mod.rs); `metrics::tests` сохранён.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/metrics/mod.rs) | Документация, реэкспорты, периодический снимок в `tracing` (`run_periodic`, `emit`). | 72 |
| [config.rs](../src/metrics/config.rs) | Переменные `NGINR_METRICS_*`, разбор интервала и `EndpointConfig` (адрес/токен). | 152 |
| [snapshot.rs](../src/metrics/snapshot.rs) | `HistogramKind`, реестр гистограмм, `observe_*`, `PhaseTimer`, модель `Snapshot` (включая `export_retries`/`export_retry_exhausted`) и `snapshot_json`. | 328 |
| [prometheus.rs](../src/metrics/prometheus.rs) | Рендер Prometheus 0.0.4: HELP/TYPE, метки, гистограммы и приближённые перцентили; `nginr_trace_export_retries_total`/`nginr_trace_export_retry_exhausted_total`. | 685 |
| [endpoint.rs](../src/metrics/endpoint.rs) | Loopback/TCP HTTP-эндпоинт: чтение заголовков, bearer-auth, маршруты `/metrics`, `/metrics/prometheus`, `/healthz`. | 401 |
| [tests.rs](../src/metrics/tests.rs) | Модульные тесты метрик (23 теста); пути `include_str!` указывают на `configs/monitoring`. | 1 491 |

## Каталог `server/`

Подмодули приватны; публичный контракт `Server` и `ServeError` остаётся в
[server/mod.rs](../src/server/mod.rs), а `Server::serve` — тем же публичным методом
(реализация вынесена в `serve.rs`). `server::tests` сохранён как модуль модульных тестов
(30 тестов, имена и сценарии перенесены без изменений).

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/server/mod.rs) | Документация, объявления подмодулей, `ServeError`, `Server`, `bind`, `local_addr`/`local_addrs`, `active`; привязка HTTP-дверей. | 150 |
| [serve.rs](../src/server/serve.rs) | `Server::serve`: цикл приёма TCP/QUIC/потока/почты, лимит соединений, запуск задач соединений, отмена/остановка; P2-06a graceful Config::flush_access_logs after requests drain. | 171 |
| [listener.rs](../src/server/listener.rs) | `Door`/`QuicDoor`/`Accepted`, привязка TCP-двери и QUIC-endpoint, `bind_door`, `accept_any`, `accept_quic`. | 119 |
| [tcp.rs](../src/server/tcp.rs) | TCP-соединение: `TcpServe`/`drive`, TLS-рукопожатие и выбор ALPN, классификация H1/H2 (`classify`, `Prefixed`), запуск `http::serve_connection`/`serve_h2`. | 275 |
| [proxy_protocol.rs](../src/server/proxy_protocol.rs) | EDGE-REALIP-01: PROXY v1 TCP4/TCP6/UNKNOWN и v2 бинарный разбор LOCAL/PROXY/AF_INET|INET6|UNIX|UNSPEC ports/address/TLV structural; лимиты v1≤107B/v2≤16KiB, deadlines, strict reject, Prefixed leftover. | 426 |
| [quic.rs](../src/server/quic.rs) | QUIC/HTTP/3: `quic_endpoint`, QUIC-рукопожатие в `drive_quic`, запуск `http::serve_h3`, `close_quic`, лимит uni-потоков. | 127 |
| [background.rs](../src/server/background.rs) | Фоновые задачи: периодические метрики и HTTP-эндпоинт, ACME `maintain`, UDP-worker потокового прокси. | 94 |
| [dispatch.rs](../src/server/dispatch.rs) | Диспетчеризация принятых соединений почты и потока: учёт `live`, `permit`, запуск `stream::drive`/`mail::drive`. | 38 |
| [shutdown.rs](../src/server/shutdown.rs) | `ActiveGuard` (счётчик активных соединений) и `drain`: ожидание задач до `shutdown_timeout`, затем `abort_all`. | 36 |
| [tests.rs](../src/server/tests.rs) | Модульные тесты сервера (47 тестов: базовые, HTTP core/body, EDGE-REALIP-01 PROXY protocol parser/resolver/H2c/trusted/untrusted/timeout). | 3 346 |

## Каталог `grpc/`

Подмодули приватны; прежние пути `crate::grpc::{Grpc, Spec, Ctx, open, forward, PoolSnapshot}`
сохранены определениями и реэкспортами в [grpc/mod.rs](../src/grpc/mod.rs). `grpc::tests`
остаётся модулем модульных тестов (32 теста, сценарии перенесены без изменений). HTTP/2-кадры
по-прежнему разбирает hyper; отдельного protobuf-кодека в модуле нет.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/grpc/mod.rs) | Документация, объявления подмодулей, реэкспорт `PoolSnapshot`; `Grpc`, `Spec`, `Ctx`, `open` и `forward` — публичный API, сборка TLS-профиля gRPC и перебор адресов с ретраями. | 203 |
| [pool.rs](../src/grpc/pool.rs) | `GrpcPool`/`AddrPool`: аренда и повторное использование HTTP/2-соединений, поколения, idle TTL, evict, счётчики и гистограммы пула. | 365 |
| [transport.rs](../src/grpc/transport.rs) | `TlsUp`, TCP/TLS-подключение, HTTP/2 handshake/проверка живости, `Io`/`Watched`; GRPC-01 bind/socket_keepalive through connect_upstream, TLS через shared `tls::client::build_client_config`. | 251 |
| [metadata.rs](../src/grpc/metadata.rs) | Заголовки и метаданные: `Ask`, `request_target`/`upstream_uri`, исходящие заголовки и `SetHeader`, `strip`/hop-by-hop, `content_length`, `grpc-status`, сборка ответа клиенту. | 232 |
| [body.rs](../src/grpc/body.rs) | Потоковые тела: `ReqBody` с лимитом, таймаутом и replay-буфером, `UpBody` с трейлерами/таймаутом и трассировкой, `Share` для повтора. | 323 |
| [attempt.rs](../src/grpc/attempt.rs) | Одна попытка `try_one`: `Fail`/`Miss`, классификация неуспеха, `status_of`/`may_retry`, `fail_from`/`settle`. | 225 |
| [spans.rs](../src/grpc/spans.rs) | Наблюдаемость: `TraceOutcome`, `finish_span`, `phase_span*`, `outcome_for_fail`, классификация ошибок TLS/HTTP/2 и `record_reset`. | 102 |
| [tests.rs](../src/grpc/tests.rs) | Модульные тесты gRPC (44 tests: базовые + GRPC-01 parser/bind/SO_KEEPALIVE/intercept/default hide-hide-pass/set_header vars/mTLS/verify off/SNI/dynamic ssl_name/CRL/cipher/session/default ssl_name). | 3 275 |

## Каталог `tls/`

Подмодули приватны; прежние пути `crate::tls::...` сохранены определениями и реэкспортами в
[tls/mod.rs](../src/tls/mod.rs). `tls::tests` остаётся модулем модульных тестов (14 тестов,
сценарии перенесены без изменений).

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/tls/mod.rs) | Документация, объявления подмодулей, реэкспорты; общие типы политики (`ClientVerify`, `CipherPolicy`, `Curve*`, `Session*`), `TlsSetup`, `TlsRequest`, `Identity`, `ring_provider`, `build*`, `version_name`/`alpn_name`. | 229 |
| [server.rs](../src/tls/server.rs) | Серверный `ServerConfig`: finish, CertSlots/NamedCerts SNI-resolver, server_provider ciphers/curves, build_client_verifier mTLS/CRL, PEM cert/key/roots/CRL; P2-04a shared HTTP/stream builder. | 320 |
| [session.rs](../src/tls/session.rs) | Сессии: TtlSessionStore/TtlCache, NoTickets, policy_fingerprint, shared_session_store, apply_sessions TTL/shared-зоны/tickets; P2-04a session fingerprint includes ALPN. | 377 |
| [client.rs](../src/tls/client.rs) | Клиентский профиль proxy+gRPC: ClientTlsRequest, TlsClientProfile, build_client_config/build_client_profile, valid_client_name, NoCertificateVerification; GRPC-01 mTLS/CRL/ciphers TLS1.2 allowlist/verify off warning/session reuse/SNI/name; P2-04a TlsClientOwner::Stream/alpn TlsRequest/ClientTlsRequest, ALPN fingerprint; P2-04f TlsClientOwner::Mail diagnostic prefix proxy_ssl/shared ClientConfig, ALPN empty mail. | 280 |
| [quic.rs](../src/tls/quic.rs) | `quic_rustls`: `ServerConfig` только TLSv1.3 и ALPN `h3` поверх серверного профиля. | 24 |
| [tests.rs](../src/tls/tests.rs) | Модульные тесты TLS (сценарии и количество перенесены из старого файла). | 1 119 |

## Каталог `acme/`

Подмодули приватны; прежние пути `crate::acme::{ChallengeBoard, Job, maintain}`
сохранены определениями в [acme/mod.rs](../src/acme/mod.rs), а `pub(crate)`-помощники
`challenge`, `loopback_directory` и `due` — там же. Внутренние помощники подмодулей видны
соседям только внутри каталога. `acme::tests` остаётся модулем модульных тестов (6 тестов,
сценарии перенесены без изменений).

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/acme/mod.rs) | Объявления подмодулей и реэкспорты; публичный API `ChallengeBoard`, `Job`, `maintain`; `challenge`/`Posted`, `loopback_directory`, `due`; жизненный цикл продления (`maintain`, `ensure`, `renew_wait`), классификация ошибок и атрибуты span (`error_kind`, `set_domains`, `finish_acme_result`). | 275 |
| [account.rs](../src/acme/account.rs) | Аккаунт ACME: ключ P-256 (`generate_pkcs8`, `load_pkcs8`, `AccountMaterial`, JWK thumbprint), `fresh_nonce`, `register`, подпись JWS (`signed_json`/`signed_body`/`signed_post`/`signed_post_once`), повтор при `badNonce` и разбор problem. | 204 |
| [order.rs](../src/acme/order.rs) | Заказ и проверки: `Issued`, `Directory`, `place_order`/`place_order_inner`, http-01-challenge, опрос `wait_status`/`wait_certificate`, выпуск и скачивание сертификата, CSR `certificate_request`, `fetch_directory`. | 252 |
| [http.rs](../src/acme/http.rs) | HTTP-клиент ACME: `HttpReply`, `Target`/`parse_target`, `http_exchange` с таймаутом и спанами, TCP/TLS-соединение и `https_config`, HTTP/1.1-запрос и чтение ответа. | 203 |
| [cert.rs](../src/acme/cert.rs) | Сертификаты и состояние на диске: установка в `CertSlots`, срок действия из X.509, чтение/запись `Issued`, пути и атомарная запись файлов, PEM/base64 (включая test-only декодеры), `unix_now`. | 185 |
| [tests.rs](../src/acme/tests.rs) | Модульные тесты ACME (6 тестов, включая локальный fake CA; сценарии перенесены без изменений). | 951 |

## Каталог `dns/`

Async DNS-модуль DNS-01/02/03: `resolver`/`resolver_timeout` в parser, per-request resolve в proxy_pass, hostname в upstream при старте; `src/lib.rs` подключает `mod dns`. Подмодули:

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/dns/mod.rs) | `Resolver`/`ResolverConfig`/`ResolveError`: shared cache/round-robin, absolute timeout, A/AAAA concurrent, UDP→TCP fallback, CNAME, TTL/`valid`/negative cache, bounded LRU, singleflight до 64; интеграция resolver/proxy. | 788 |
| [wire.rs](../src/dns/wire.rs) | DNS wire: нормализация имени, encode query, разбор response/records A/AAAA/CNAME/SOA, compression pointers/loop limits. | 340 |
| [tests.rs](../src/dns/tests.rs) | 26 модульных тестов с fake UDP+TCP: TTL/valid/negative/NODATA/NXDOMAIN/failover/timeout/malformed/TC TCP/CNAME/loop/concurrent/bounded/ipv4=false. | 1 206 |

DNS-03-R: upstream hostname с `resolve` делает TTL dynamic re-resolution (см. новый блок ниже); без `resolve` — ОС при старте; `proxy_pass` с `$` не поддержан; CONNECT только startup addrs; dynamic upstream не подключён к grpc_pass/stream (gRPC config-time live_addrs); apps получают live_addrs через upstream group; EDNS0/DNSSEC/SRV/search/persistent cache отсутствуют.

## Каталог `mail/`

Подмодули приватны; прежние публичные и `pub(crate)`-пути `crate::mail::...` сохранены
реэкспортами в [mail/mod.rs](../src/mail/mod.rs): `Protocol`, `StartTls`, `Session`, `Door`,
`Runtime`, `Bound`, `BindFail`, `Incoming`, `bind_doors`, `accept_conn`, `drive`, `server_tls`.
`mail::tests` остаётся модулем модульных тестов (12 тестов, сценарии перенесены без изменений).

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/mail/mod.rs) | Документация модуля, объявления подмодулей и реэкспорты прежнего API; P2-04d mail implicit TLS exports/wiring. | 37 |
| [session.rs](../src/mail/session.rs) | End/apply_end, Protocol/StartTls/Session, Door/Runtime/Bound/BindFail/Incoming/Busy; TCP bind/accept; P2-04d per-listener implicit TLS; P2-04e Session.capabilities default per protocol; P2-04f stores shared ClientConfig once per mail server/Session TLS backend proxy_ssl/resumption. | 227 |
| [auth.rs](../src/mail/auth.rs) | Проверка логина внешним HTTP: `Attempt`, `AuthOutcome`, `auth_exchange`, `auth_request`, `read_http_head`, `parse_status`, `header_value`; санитизация и декодирование креденшлов (`header_safe`, `utf8_clean`, `decode_plain`, `MAX_HEAD`). | 218 |
| [backend.rs](../src/mail/backend.rs) | After auth: login, connect chosen backend with timeout/cancel, send prelude and byte tunnel (splice/Counted/TunnelReport/ConnectAttempt); P2-04f after auth_http success+TCP connect before protocol prelude backend rustls handshake configured name/SNI/verify/mTLS/CRL/ciphers/protocols wraps all SMTP/POP3/IMAP proxied connections, handshake error protocol reject if writable else close, timeout/cancel, no prelude/no auth fallback on failure, mail.backend_tls span verify/sni/mtls/version/alpn/error, plaintext tunnel unchanged. | 263 |
| [protocol.rs](../src/mail/protocol.rs) | Общий цикл команд: `State`/`Command`/`Talk`/`Action`, `talk`, `dispatch`, `send`, `fail_line`, `read_command`, `split_cmd`, `MAX_COMMAND`. | 177 |
| [imap.rs](../src/mail/imap.rs) | IMAP commands LOGIN/STARTTLS/NOOP/LOGOUT tag/token/quote parse; P2-04e CAPABILITY dynamic response defaults/custom/case/no extra args, STARTTLS plaintext on|only, LOGINDISABLED only-only, no over TLS, greeting unchanged. | 162 |
| [pop3.rs](../src/mail/pop3.rs) | POP3 commands USER/PASS/STLS/NOOP/QUIT; P2-04e CAPA +OK list/custom caps/STLS/. before/after USER, no STLS after USER or TLS/implicit, starttls-only hides USER. | 102 |
| [smtp.rs](../src/mail/smtp.rs) | SMTP greeting/EHLO/HELO/STARTTLS/AUTH LOGIN/PLAIN/NOOP/RSET/QUIT; P2-04e custom capabilities, EHLO 250-server_name/custom/AUTH/STARTTLS, HELO single250 name, starttls-only omits AUTH, no auto PIPELINING/8BITMIME/ENHANCEDSTATUSCODES, existing 250 AUTH LOGIN PLAIN order. | 223 |
| [tls.rs](../src/mail/tls.rs) | P2-04d shared crate::tls::build(TlsRequest), mail/server SslDraft inherit/override/duplicates, full ssl_* profile/Config.warnings/STARTTLS/mTLS fail-closed; P2-04f mail proxy_ssl on|off default off certificate/key/crl/name/protocols/server_name/session_reuse/trusted_certificate/verify/ciphers, mail→server inherit/override/duplicates, paths relative/vars reject, verify ON/off warning/SNI OFF/resumption ON/TLS1.2+1.3/cipher allowlist+DHE warnings, shared ClientConfig per session, ALPN empty, reject verify_depth/password_file/conf_command/certificate_cache/key_log/alpn/invalid. | 228 |
| [tests.rs](../src/mail/tests.rs) | Модульные тесты почты (54 теста: 12 перенесённых + 13 P2-04d + 14 P2-04e + 15 P2-04f parser defaults/off/inherit/override/warnings/dups/unsupported/CRL/DHE; runtime SMTP/POP3/IMAP TLS backend after auth prelude/tunnel; default IP SAN/SNI/wrong CA-name reject no plaintext credentials/verify off/mTLS fail-closed/session resumed vs full/CRL revoked/TLS1.2 cipher exact/no downgrade/IMAP implicit+backend TLS/SMTP STARTTLS+backend TLS). | 3 110 |

## Каталог `stream/`

Подмодули приватны; прежние пути `crate::stream::...` сохранены реэкспортами в
[stream/mod.rs](../src/stream/mod.rs): `BindAddr`, `Pass`, `Virt`, `Seat`, `Spec`, `Runtime`,
`Meta`, `Bound`, `BindFail`, `Incoming`, `bind_doors`, `accept_conn`, `drive`, `run_udp`.
`stream::tests` остаётся модулем модульных тестов (23 теста: 15 перенесённых + STREAM-01).
TLS-терминации и отдельного TLS-модуля здесь нет: есть только `ssl_preread` (разбор SNI
из ClientHello) в `preread.rs`. STREAM-01 `return` реализован в `reply.rs`; routing/доступ
живут в `route.rs`.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/stream/mod.rs) | Документация, объявления подмодулей/реэкспорты; BindAddr/Pass/Virt/Seat/Spec/Runtime/Meta/Bound/BindFail/Incoming; Virt.pass Option<Pass>/Virt.reply Option<ReturnText>; TCP/UDP/Unix bind_doors/bind_one/bind_unix/accept_conn/Bound; P2-04c stream proxy fields defaults proxy_bind None/socket_keepalive off/connect_timeout60s/timeout600s/rates0/half_close off; stream-only parser models. | 310 |
| [tcp.rs](../src/stream/tcp.rs) | P2-04a stream listen ssl TLS termination/SNI fallback/post-handshake selection, proxy_ssl, shared TLS client profile/Stream owner, each-peer TLS/next_upstream handshake retry; P2-04c proxy_bind static TCP/TLS before proxy_ssl, SO_KEEPALIVE, connect_timeout default60s ms cap365d/TLS handshake, proxy_timeout600s inactivity reset/0 off, TCP token bucket16KiB buffer backpressure upload/download rates, half_close on/off default off FIN direction shutdown/reverse EOF/idle cleanup, TLS close_notify; drive/drive_session/Busy/Ahead/Counted/splice/counts/local reply. | 984 |
| [variables.rs](../src/stream/variables.rs) | P2-04b StreamVars: lazy map/geo, nonvolatile cache, volatile recompute, capture scoping, six builtins (remote_addr/remote_port/server_addr/server_port/server_name/ssl_preread_server_name), UDP per datagram. | 181 |
| [udp.rs](../src/stream/udp.rs) | UDP worker run_udp/run_udp_worker/forward_udp/send_udp, STREAM-01 per-datagram local reply send_to, UdpReport, MAX_DATAGRAM/bind selection; P2-04c per-upstream socket incl dynamic proxy_bind static local IP/port family mismatch skip, connect_timeout UDP bind/connect/send, proxy_timeout reply wait, per-datagram rate pacing, proxy_half_close off close/on reverse to own EOF. | 259 |
| [reply.rs](../src/stream/reply.rs) | STREAM-01 stream-local `return` template: шесть `$remote_addr`/`$remote_port`/`$server_addr`/`$server_port`/`$server_name`/`$ssl_preread_server_name` (incl `${}`), primary server_name, unknown HTTP/`$1`/broken `$` rejected, bytewise UTF8. | 139 |
| [route.rs](../src/stream/route.rs) | Маршрутизация по SNI/умолчанию (`select_seat`), доверие PROXY-адресу (`peer_trusted`) и допуск доступа (`admit`, `protocol_wait`). | 30 |
| [preread.rs](../src/stream/preread.rs) | `ssl_preread` без потери байт: чтение ClientHello и разбор SNI (`preread`, `look`, `sni_in`, `host_name`); разбор PROXY v1 (`read_proxy`, `parse_v1`). | 174 |
| [tests.rs](../src/stream/tests.rs) | Модульные тесты потока (59 тестов: 15 перенесённых + STREAM-01 + 12 P2-04a stream TLS/proxy_ssl + 9 P2-04b vars + 15 P2-04c proxy controls: parser/bind/TLS-upstream/SO_KEEPALIVE/zero connect timeout/backlog timeout/inactivity reset/rates24KiB16KiB/s/UDP pacing/half_close cases). | 3 118 |

## Каталог `reply/`

Подмодули приватны; прежние публичные и `pub(crate)` пути `crate::reply::...` сохранены
реэкспортами в [reply/mod.rs](../src/reply/mod.rs): `OutMeta`, `Ranges`, `polish`,
`classify_range`, `accepts_gzip`, `add_vary`. `reply::tests` остаётся модулем модульных
тестов (27 тестов, сценарии и количество перенесены из старого файла).

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/reply/mod.rs) | Документация, объявления подмодулей, реэкспорты; `HttpCore` (HTTP-CORE-01), `OutMeta`, оркестратор `polish` (expires → add_header → gunzip → правки тела → gzip → rate → central Location finalizer). | 56 |
| [ranges.rs](../src/reply/ranges.rs) | Разбор `Range`: `Ranges`, `classify_range`, одиночный диапазон/suffix/unsatisfiable/ignored, `One`/`parse_one`. | 86 |
| [headers.rs](../src/reply/headers.rs) | Заголовочные политики: `Expires` (`apply_expires`, `expires_headers`, `http_date`/`parse_http_date`), `add_header`, HTTP-CORE-01 server_tokens/etag/if_modified_since/finalizer. | 219 |
| [body.rs](../src/reply/body.rs) | P2-02a+P2-02b `edit_body`/headers: ssi_types/addition_types default text/html via merge_body_types (inherit/append/`*`/default), ssi_value_length default255 real reduced include param length limit, addition_types gates insertion status200/MIME; P2-02a headers: add_header_inherit on|off|merge merge order; Vec<SubFilter> multiple, variables in pattern+replacement, first-pair-wins left-right scan no rescan/once/off/case-insens/255, sub_filter_types * / inherited, sub_filter_last_modified eager validators on/off/weak/unquoted; existing charset/add_before/add_after/Glue/span. | 417 |
| [files.rs](../src/reply/files.rs) | Файловый jail для вставок и SSI: `insert_side`, `read_side`/`read_capped`, `locate_uri`/`locate_ssi_file`, `opened_file`, `map_uri`/`join_inside`, `percent_decode`. | 165 |
| [ssi.rs](../src/reply/ssi.rs) | Обработка SSI (`#include` с `file`/`virtual`): `ssi_bytes`, `SsiStats`, `ssi_include`, атрибуты директив. | 117 |
| [gzip.rs](../src/reply/gzip.rs) | `gzip`/`gunzip`: `maybe_gunzip`, `maybe_gzip`, `gzip_choice`, `accepts_gzip`/`add_vary`, `EncodeGzip` и заголовки/спаны сжатия. | 500 |
| [rate.rs](../src/reply/rate.rs) | Ограничение скорости потоковой отдачи: `Rated` и `RATE_CHUNK`. | 103 |
| [util.rs](../src/reply/util.rs) | Общие помощники тела/заголовков: `content_length`, `set_len`, `full_body`, `find_bytes`, `attr_i64`. | 34 |
| [tests.rs](../src/reply/tests.rs) | Модульные тесты ответа (34 теста: 27 перенесённых + P2-02a + P2-02b ssi_types/addition_types defaults/inherit/append/rejects/live MIME html/txt/json/bin/default/*, ssi_value_length boundary20/21 explicit/default255/256). | 2 254 |

## Каталог `apps/`

Подмодули приватны; прежние публичные и `pub(crate)` пути `crate::apps::...` сохранены
определениями/реэкспортами в [apps/mod.rs](../src/apps/mod.rs): `Kind`, `Param`, `App`,
`Spec`, `open`, `forward`, `connect` и `App::fastcgi_policy`. `apps::tests` остаётся
модулем модульных тестов (89 тестов: 25 перенесённых + FCGI-01 pool + FCGI-02/03 + PHP P1 + APPS-01 SCGI/uWSGI parity + MEMCACHED-01 + UPSTREAM-01a FCGI health + DNS-03-R + FastCGI P2 slice).

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/apps/mod.rs) | Документация, объявления подмодулей, реэкспорт `connect`; публичные типы `Kind`/`Param`/`App`/`Spec`, `open`, `App::fastcgi_policy` и оркестратор `forward` (лимит и чтение тела, сборка запроса, перебор адресов/повторы). | 201 |
| [policy.rs](../src/apps/policy.rs) | Политика параметров запроса: `build_outgoing`, `merged_params`, `default_params` (FastCGI/SCGI/uwsgi) и `memcached_key`. | 114 |
| [observe.rs](../src/apps/observe.rs) | Трассировка приложений: `AppOutcome`, `AttemptTrace`, `ResponseTrace`, `finish_traced`, классификация ошибок/таймаутов и атрибуты спанов. | 231 |
| [transport.rs](../src/apps/transport.rs) | Транспорт и попытки: `Fail`/`Miss`/`Outgoing`, приём тела (`content_length`, `read_body`), `try_one`, дедлайны чтения/записи, решение о повторе (`may_retry`), `ReadFailure`. | 374 |
| [pool.rs](../src/apps/pool.rs) | Пул idle FastCGI-соединений в `Group.fcgi_pool`: ключ `Kind::Fastcgi`+peer, FIFO/LRU до `keepalive`, lazy expiry timeout/time/requests (UPSTREAM-01a), очистка чужих байт/EOF, `fcgi_acquire`/`fcgi_release`. | 127 |
| [fastcgi.rs](../src/apps/fastcgi.rs) | FastCGI: константы записей, кодирование `BEGIN`/`PARAMS`/`STDIN` (`build_fastcgi`, `fcgi_record`), чтение `FCGI_STDOUT` (`read_fcgi`) и разбор ответа (`fastcgi_response`). | 203 |
| [scgi.rs](../src/apps/scgi.rs) | SCGI: кодирование запроса (`build_scgi`). | 26 |
| [uwsgi.rs](../src/apps/uwsgi.rs) | uwsgi: бинарное кодирование параметров и запроса (`build_uwsgi`). | 28 |
| [memcached.rs](../src/apps/memcached.rs) | memcached: чтение ответа `VALUE`/`END` (`read_memcached`), `value_size` и построчный `read_line`. | 88 |
| [response.rs](../src/apps/response.rs) | Общий разбор ответа FastCGI/SCGI/uwsgi: `find_split`, `parse_response_head`/`push_header`, чтение HTTP-подобного ответа (`read_http`), `bytes_response`/`full_body`. | 183 |
| [tunnel.rs](../src/apps/tunnel.rs) | Туннель CONNECT к адресу настроенного прокси: `connect`, `proxy_addrs` и двусторонний `pipe` с таймаутами. | 87 |
| [tests.rs](../src/apps/tests.rs) | Модульные тесты приложений (89 тестов; 25 перенесённых, FCGI-01 pool, FCGI-02/03, PHP P1 vars/direct/Unix, APPS-01, MEMCACHED-01, UPSTREAM-01a, DNS-03-R, FastCGI P2 slice invalid_header/Unix pool). | 6 258 |

## Каталог `extra/`

Подмодули приватны; прежние публичные и `pub(crate)` пути `crate::extra::*` сохранены
реэкспортами в [extra/mod.rs](../src/extra/mod.rs). `extra::tests` остаётся модулем
модульных тестов (61 тест; 34 перенесённых + 13 autoindex P2-05a + 10 P2-05b + 4 P2-05c WebDAV dav_access/chunked PUT). В
[extra/mod.rs](../src/extra/mod.rs) оставлены модель и публичный API (`Extra`, `Trace`,
`Live`, `Listed`, `IndexFormat`, `Referers`, `Userid*`, `DavMethods`, `ImageFilter`,
`XsltParam`, `SecureLink`); подсистемы разнесены по обязанностям, а не по номерам строк.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/extra/mod.rs) | Документация, объявления подмодулей, модель публичного API и реэкспорты прежних путей `crate::extra::*`. | 349 |
| [referer.rs](../src/extra/referer.rs) | P2-05b `valid_referers`: none/blocked/server_names/exact/*.suffix/.suffix/example.*/URI prefix/regex; host/port/userinfo/short11, server/location inherit/override, conflict keys, $invalid_referer, static/DAV implicit403; Rust regex bytes subset. | 141 |
| [browser.rs](../src/extra/browser.rs) | P2-05b browser module: modern/ancient_browser/_value built-ins nginx masks opera/msie/gecko/safari/konqueror, version parsing/Opera-first/auto4001000000/unlisted/netscape4, inheritance values/rules, $modern_browser/$ancient_browser/$msie. | 282 |
| [empty_gif.rs](../src/extra/empty_gif.rs) | P2-05b empty_gif: location-only 43-byte GIF/headers, GET/HEAD, conditional304/412, access/auth order, no file read/try_files/index. | 34 |
| [secure_link.rs](../src/extra/secure_link.rs) | `secure_link`/`secure_link_md5`: `unlock_uri`, `link_token`, MD5 (`md5_digest`, `md5_base64url`) и строгий base64url (`base64url`, `base64url_decode`). | 104 |
| [stub_status.rs](../src/extra/stub_status.rs) | Текстовый ответ `stub_status` по счётчикам `Live` (`stub_body`). | 15 |
| [autoindex.rs](../src/extra/autoindex.rs) | Автоиндекс: HTML default/JSON/JSONP/XML; `autoindex_exact_size` HTML-only nginx rounding, `autoindex_localtime` HTML-only request gmtoff+UTC fallback; JSONP callback validation/wrapper/400; JSON/XML byte-accurate nginx1.27.4/exact UTC/exact numeric sizes, escaping, directories-first sort; jsonp supported; `random_regular`, human_size/stamp. | 718 |
| [userid.rs](../src/extra/userid.rs) | Кука `userid`: `userid_cookie`, проверка уже пришедшей куки, Path/Domain/Expires/Secure. | 50 |
| [media.rs](../src/extra/media.rs) | FLV/MP4 range: `FLV_PREFIX`, `MP4_SCAN`, `Mp4Fail`, разбор `start` и времени, `mp4_offset` по `moov`/трекам/ключевым кадрам. | 439 |
| [dav.rs](../src/extra/dav.rs) | WebDAV в jail: P2-05c dav_access DavAccess modes (file/dir bits/default0600/0700/inherit/duplicate rules), PendingPut::commit chmod temp before rename, create_full_put_path/MKCOL dir modes, chunked PUT H1.1/H2 DATA via client_body::buffer_request spill+atomic rename+cleanup preserving target; existing delete/mkcol/copy/move/propfind/destination path. | 678 |
| [image_filter.rs](../src/extra/image_filter.rs) | `ImageFilter`: `filter_image`, `filter_image_blocking`, `ImageOut`/`ImageFail`, разбор PNG/JPEG/GIF, rotate/resize/crop и JPEG-кодирование. | 305 |
| [xslt.rs](../src/extra/xslt.rs) | XSLT: `xslt_values`, `transform_xml`/`transform_xml_blocking`, `XsltOut`/`XsltFail`, запрет внешних DOCTYPE/include/document() и список media type. | 398 |
| [span.rs](../src/extra/span.rs) | OTel-спаны: `SpanNote`, `emit_span`, JSON (`span_json`) и POST на endpoint (`post_span`, `https_client`, `send_post`), общий `trace_len`. | 148 |
| [tests.rs](../src/extra/tests.rs) | Модульные тесты `extra::tests` (61 тест; 34 перенесённых + autoindex + P2-05b + P2-05c dav_access parser/inherit/errors/default/duplicates, H1 chunked small+300000 spill, abort preserves target/cleanup, 413+Expect100, H2 DATA no CL; cfg(unix) mode test pending Linux verification). | 3 746 |

PROXY-03 (`tests/request_controls.rs` new 19; proxy181): `proxy_method` literal/template after auth, invalid after expand→500/no upstream, only upstream request-line changes vs original for limit_except/access/cache/cache_methods/$request_method/retry, cache_convert_head priority; `proxy_set_body` template after access, CL=len/empty CL0/binary/overrides pass_body off, drained client body bounded buffer/client_max_body_size/timeouts, replay next_upstream. `proxy_pass_request_headers off` no client copy/default Host $proxy_host (cancel via `proxy_set_header Host ""`)/explicit set_header always/autogenerated CL+Connection remain/$http_* original/hop-by-hop filtered. `proxy_pass_request_body off` no body/auto CL+TE; explicit CL wins, set_body wins, unread body hyper drains; nginx difference auto CL original (document); chunked max_body not checked off. `proxy_pass_header`/`proxy_hide_header` default hide list Date,Server,X-Pad,X-Accel-*; explicit pass removes default/hide wins/own arrays replace inherited. `proxy_ignore_headers` all9 fields: Set-Cookie/Vary* uncacheable; Cache-Control no-cache/no-store/private uncacheable/max-age/s-maxage TTL; X-Accel-Expires seconds/@epoch/0 priority; Expires HTTP-date; X-Accel-Buffering no switches buffering+cache; ignore clears; Vary beyond* not key; stale-while-revalidate unsupported; X-Accel-Redirect/Limit-Rate/Charset accepted ignore no-op. `proxy_set_header` after auth resolved after access/auth incl auth_request_set (http resolve_proxy_request, mirror context); unknown vars config error; Host "" removes Host; legacy-only vars cannot mix with text; upstream_http only through auth_request_set; auth values not log/trace unless explicit. Limit auth_request internal proxy SetHeader templates skipped.

PROXY-06 (`tests/bind_keepalive.rs` new 12 runtime + parser; proxy204): `proxy_bind address[:port]|off` static literal IPv4/IPv6 bracket optional port0..65535 (hostname/variables/dynamic/bare IPv6/unsupported params transparent/notransparent/accept_filter/ipv6only/freebind reject), `proxy_socket_keepalive on|off` default off — http/server/location inherit/override/off/duplicates. Proxy.bind/socket_keepalive; connect_upstream TcpSocket new_v4/v6 bind local before connect; same proxy_connect_timeout covers bind+TCP+TLS; family mismatch per-attempt502/retry other peer/no panic; SO_KEEPALIVE safe socket2 SockRef before TLS; PoolKey bind Option+socket_keepalive. CONNECT tunnel uses connect_upstream under timeout (bind/keepalive apply), still first address no retry (mixed-family first mismatch→502 limitation); mixed groups/hostname retry reach matching family/no proactive filter. +13 tests parser/source127.0.0.2 upstream/source port/occupied502/wrong family502/mixed retry200/group/hostname/async resolver/pool profiles3 accept+reuse/SockRef keepalive+local_addr/HTTPS bind CA/CONNECT bind+peer. Dynamic bind & extra socket params reject.

PROXY-05 (`tests/error_policy.rs` new 11 runtime; proxy231 current): `proxy_intercept_errors` default off / only effective error_page match status>=300 / file original status / 401 only WWW-Authenticate / no match original / connect502/504 intercepted / proxy_pass with error_page+root+alias+index+try_files now allowed like app-locations; `proxy_ignore_client_abort` default off/on drains body background owned task to EOF, cache StoreBody completes/keepalive returned, off cancels, timeouts/buffers bound; RetryBudget timeout from first attempt active not interrupted, tries total incl first, applies all flags/statuses and stale keepalive retry (stale retry respects method/flags/attempts/retries), invalid_header separate default-off (error not implies), http_* 300..599, last_status not resurrect old; `proxy_limit_rate` default0 off static k/m/g bytes/s only token-bucket upstream body/delivery/backpressure only effective buffering on (X-Accel-Buffering considered), off/buffering off no effect, vars reject; `proxy_force_ranges` default off, upstream200 known CL + client Range streaming206 Content-Range/Length suffix/open/malformed/multi-range/416/HEAD, forwards Range, native upstream206 unchanged, encoded/chunked unknown-length pass as-is, multipart range full200 like static classify(max_ranges); +parser tests; limits limit_rate static only/force_ranges unknown-length+encoded no apply.

PROXY-04 (`src/proxy/buffer.rs`, 829 строк): `ProxyBuffers` и response buffering — parser http/server/location defaults/merge validation, response memory `proxy_buffers*size`, temp `proxy_temp_path` levels, response withholding/busy threshold/cyclic temp/backpressure, cache store off при `proxy_buffering off`; request buffering BODY-01 uses shared client_body buffer/temp (not proxy buffers), replay exact memory/temp; protocol/mod/transport изменены для buffered stream; parser-тесты +3, buffering +16. `proxy::tests` теперь 204 теста. Limits: busy scheduler approximate; headers hyper parser; request temp ограничен client_max_body_size, не max_temp; client_body_temp_path/client_body_buffer_size implemented in BODY-01; temp path canonical/symlink/random16B/mode0600 Unix, TOCTOU trusted-admin; cache store separate/max_temp not applied.

UPSTREAM-01a slice: upstream-only parser keepalive_time default1h accepts0/ms cap365d; keepalive_requests default1000 u32 0 rejected duplicate/invalid; keepalive_timeout HTTP now enforced default60s convention0=infinite + existing FCGI; fail_timeout nginx msec 0/250ms cap365d default10s; max_fails default1. Group fields; HTTP pool per-connection created-at/requests-used/idle-since Pooled→Delivered→Recycle; lazy purge pre-checkout timeout/time/requests; release closes lifetime/requests; FCGI same metadata/lifetime/requests; Group+peer key unchanged; HTTP pool full reject new not LRU. Passive health half-open single probe after fail_timeout with RAII HealthGuard (cancel/drop cancels probe only), failure count retained while ejected, success resets count/time, max_fails=0 disables accounting, fail_timeout=0 immediate probe, single-primary ignores max_fails/fail_timeout nginx source, removed old relaxed all-failed retry; FastCGI upstream groups health skip ejected/mark final errors/reset success; stale pooled retry transparent not counted; HTTP status only configured next_status; no active health. +18 tests (→864 lib, proxy218, apps80). Remaining UPSTREAM-01: zone/resolver/resolver_timeout upstream, sticky route/learn/DNS; passive health only FastCGI among apps (not SCGI/uWSGI/memcached); Plus excluded.

DNS-03-R: http upstream-only parser resolver address... [valid=..][ipv4=..][ipv6=..] reuse parse_resolver + resolver_timeout; local own Resolver или inherited http-level nginx1.27.3; override timeout clone/shared Arc; stream upstream reject. `server host:port ... resolve`: dynamic hostname slot no OS startup; numeric IP+resolve static; without resolve OS startup even resolver; resolve no resolver config error; weight/max_fails/fail_timeout/backup/down/route preserved. DynamicPeer {host,port,resolver,Mutex<last-known sorted addrs+cursor>}; pre-request async DNS core boxed+timeout TTL/negative/singleflight; any refresh error preserves last-known incl NXDOMAIN/NODATA (differs nginx1.27.3 removes peers — robustness); Timeout504/other502 only no live addrs; update removes health removed addr; selection per slot, dynamic slot cursor rotation, tried=(slot,actual addr) next_upstream all addrs, passive health per(slot,addr), no single-primary exemption dynamic, sticky/consistent hash identity host:port stable; keepalive key actual SocketAddr old removed not selected/new own; TLS/SNI/Host unchanged. Apps FastCGI/SCGI/uWSGI/memcached via upstream group per-request live_addrs after refresh; fastcgi_pool_group has_addr(actual); params unchanged. Limits lazy refresh per request not background; last-known ANY error; no zone and resolve accepted without zone (nginx OSS shared memory requirement — known deviation); no service/SRV; apps multiple A ordered failover no weighted rotation; dynamic not wired grpc_pass/stream (gRPC config-time live_addrs). +12 tests (864→876; proxy227; apps81): parser2; proxy9 TTL/2A rotation/per-address failover .1/.2/TTL-expired timeout NXDOMAIN last-known/first fail504-502/singleflight8→1query/ipv4=off IPv6-502/keepalive old removed-new pooled/static no-resolve startup OS no DNS; apps FastCGI mock two loopback fake UDP DNS TTL1→new addr. src/proxy/upstream.rs now 1210 lines (FastCGI P2 slice); src/proxy/tests/dns.rs 914/16; apps/tests.rs 5687/81.

FastCGI P2 slice: parser *_next_upstream invalid_header bit accepted fastcgi+scgi+uwsgi (memcached rejects; uses invalid_response), default off; first local replaces inherited bitmask; repeated accumulate; off clears; off mixed tokens error. Runtime Fail::InvalidHeader separate Error/Timeout/InvalidResponse; may_retry requires next_invalid_header + headers-not-accepted + (body not sent || non_idempotent). bad FCGI record version/request-id/type before headers accepted, zero-length FCGI_STDOUT before CGI header complete, FCGI_END_REQUEST before header complete, malformed CGI head missing colon/invalid Status/HTTP code, oversized header >64KiB => invalid_header; EOF/truncated before header complete => Error (only error flag retries, NOT invalid_header); timeout only timeout. After valid CGI header accepted attempt committed: later EOF/protocol error/timeout no retry/conn never pooled; bad END_REQUEST len!=8/protocolStatus!=0 after headers protocol Error no retry; headerless stdout no raw200 (502 invalid_header). SCGI/uWSGI malformed head InvalidHeader; old scgi parser reject test accept. Unix keepalive: parser server unix:/abs/path in http upstream (case-insens unix:, abs, no NUL/control; reject resolve/invalid/non-http/stream); Peer.unix Option<PathBuf> placeholder addr; Group::live_endpoints app config order TCP+Unix primary then backup dynamic expanded; live_addrs/has_addr/HTTP selection skip Unix peers; fastcgi_pool_group accepts Unix if keep_conn on+group keepalive>0+has_unix; PoolKey kind+Endpoint distinct Unix/TCP/protocol per Group; shared metadata timeout/time/requests; only full valid CGI head+END_REQUEST v1 id1 body8 COMPLETE pooled, errors/timeouts never; direct fastcgi_pass unix:+keep_conn on does NOT pool. cfg(unix) real UnixListener reuse2req/1accept, keep_conn off2accepts, keepalive_requests1→2accepts, direct unix no pool2accepts; Linux Docker 889 lib there; cross-platform parser/pool key; Windows885 lib +9 (apps tests89). Wire tests BadHeaderNoColon/invalid status/HTTP code retry invalid_header only, default/error-only502 healthy peer untouched, tries1 no retry, POST invalid_header+non_idempotent, headers accepted truncation all flags→502 peer2 0 accepts, malformed record version/empty STDOUT/early END/oversized→retry invalid_header not error, EOF-before-header error only, SCGI/uWSGI malformed head. Limits fastcgi_buffering NOT implemented still reject; P2-03 open buffering/cache. HTTP proxy/grpc/stream ignore Unix peers (only FastCGI dials; only-Unix group→502 there); passive health max_fails/fail_timeout not accounted Unix peers (apps health TCP only); Unix Windows config accepted runtime502 unchanged; FCGI header cap64KiB→invalid_header; UPSTREAM-01 stays open.

CACHE-04 range + CACHE-04b use_temp_path runtime (CACHE-04 remains open): proxy_cache_max_range_offset http/server/location TAKE1 size K/M/G1024 inherit/override/duplicate vars reject >i64::MAX reject; nginx1.27 gate disables SAVING not READING; fresh HIT before threshold; range start>=threshold proxies upstream with Range stripped/response not saved; cache_bypass bypasses; threshold0 rejects any Range; bytes= case-insens/short<7 OK/suffix bytes=-500/bytes=- not saved/spaces after bytes= skipped/multi-range first start/abc or outside i64 cacheable (ngx_atoof -1); i64 parse/cap corrections; unit20+ threshold0/case/suffix/space/boundary/leading zeros/multi/abc/overflow/i64MAX, parser inheritance1k=1024/0/2m/i64MAX/defaultNone/negatives, integration HIT beyond cached/cold not saved/below saved/suffix not saved/abc saved/bypass. `use_temp_path on|off` default on now real: on temp files under proxy_temp_path (default OS temp/nginr-proxy-temp), NOT beside cache file; off directly cache zone path. CacheZone.use_temp_path AtomicBool default true; temp_dir Mutex<Option<(PathBuf,Vec<usize>)>>; setters set_use_temp_path/set_temp_dir/temp_dir_config; parser stores on/off and proxy_temp_path path [levels], build_proxy wires temp dir. Both prepare_stream_store and full-buffered store_encoded_inner use correct root. Publication rename; cross-device fallback copy+rename; is_cross_device fixed from unstable ErrorKind::CrossesDirectories to raw OS codes Windows16/17 Unix EXDEV18. No partial cache visible/temp cleanup. Existing two streaming abort tmp tests now explicit use_temp_path=off observe tmp under cache dir. New integration use_temp_path_on_publishes_streamed_entry_and_cleans_temp: 2MiB+123 ASCII streamed write temp under proxy_temp_path, cleanup, served from cache. Remaining CACHE-04 open only min_free/manager_*/loader_*/cache_purge; range offset/use_temp_path now done; proxy_store unchanged. +1 test 888→889 lib; proxy231; own serial full889 passed; parallel full flakes route02/delayed_req_limit/grpcs_ciphers/5QUIC confirmed preexisting via A/B stash. Last actually built image iter50 (Docker unavailable).

Autoindex complete (P2-05a remainder 2026-12-16): autoindex_exact_size on|off default on — HTML only; nginx rounding: <=9999 bytes raw, beyond K/M/G round up when remainder>=half; dirs `-`; size field aligned 19 exact/7 rounded. autoindex_localtime on|off default off — HTML only; mtime + request gmtoff (nginx tp->gmtoff) via UtcOffset::current_local_offset with UTC fallback on error. autoindex_format html|json|jsonp|xml; JSON/XML exact numeric sizes/UTC unaffected by HTML-only options. JSONP: IndexFormat::Jsonp; query callback case-insens first occurrence, value not percent-decoded; allowed ASCII letters/digits/_/. length<=128; missing/empty callback => ordinary JSON application/json no wrapper; valid => application/javascript body `/* callback */\r\nNAME(JSON);`; invalid/too long =>400 before opening dir. JSON/XML/JSONP use same JSON. Parser http/server/location defaults/inherit/override, duplicates in one block rejected, value/arity errors preserved; format error lists html,json,jsonp,xml. +8 tests 894→902: boundaries0/1/1023/1024/1536/1MiB dirs HTML exact on/off, fixed offsets +03/-05/-03:30/+14 day/year boundary, JSON/XML UTC/exact with HTML-only options, JSONP valid/invalid/128/129/case/duplicate/missing-empty/empty dir/HEAD/content-length real files, parser defaults/inheritance/override/duplicates/errors. **P2-05 remains `[ ]` for other edge modules** (WebDAV/image_filter/MMDB/GeoIP/empty_gif/browser/referer etc); autoindex options/format now all done. Last built image iter50; own serial902 passes.

P2-05b edge slice: empty_gif location-only (http/server reject), exact43 bytes base64 R0lGODlhAQABAIABAAAAAP///yH5BAEAAAEALAAAAAABAAEAAAICTAEAOw==, 200 image/gif CL43 Last-Modified Mon,28Sep1970 06:00:00 GMT, no ETag/Range/Accept-Ranges; GET/HEAD only other405; conditional IMS/INM304, If-Match/If-Unmodified-Since412; no root/file read; after access/internal/limit_except/auth_basic; rewrite last internal; repeated empty_gif location accepted; combinations proxy/grpc/app reject; try_files/index not executed. Browser modern_browser/ancient_browser/modern_browser_value/ancient_browser_value http/server/location; built-in masks exactly nginx opera,msie,gecko,safari,konqueror (firefox/chrome NOT masks reject unknown); versions X/X.X/X.X.X/X.X.X.X, sorting Opera first, auto Opera version4001000000, unlisted,netscape4; values default1; inheritance own modern/ancient set replaces inherited values inherited separately; unlisted without explicit rules not inherit parent modern list. Vars $modern_browser,$ancient_browser,$msie only (no $gecko); $msie ngx_process_user_agent "MSIE "+char no Opera case-sensitive. Work in rewrite/if/return/add_header/proxy/fastcgi/access_log; server-level if Site.extra. Referer valid_referers none|blocked|server_names|exact|*.example.com (only subdomains)|.example.com (apex+sub)|example.*|example.com/ok URI prefix|regex ~...; caseless search after scheme; lowercase host/port dropped/userinfo invalid; path from first / after host[:port] case-sensitive; shorter11 bytes not recognized scheme→blocked; regex-only allowed. Config server/location only (http error), multiple same level accumulate, own location replaces inherited, none/blocked without host rule reject, conflicting keys reject, server_names uses enclosing server names finalize. $invalid_referer "1" invalid else empty; rewrite/if/return/add_header/server if/access_log; implicit403 for static/DAV existing project extension preserved; proxy locations do not auto-block like nginx. referer_hash_bucket_size/max unknown per directives.tsv memory/buffers. Site.extra + LogSnapshot.extra wiring/Site literals updated. Limits regex Rust bytes PCRE subset (backrefs config error); access-log snapshot location by original decoded URI (internal redirect other rules may log original); empty_gif try_files/index not executed. +10 tests 902→912 (extra57, proxy231, apps89): exact GIF/headers/HEAD/405/304/412/access/auth/internal, all browser boundaries/unlisted/inherit/values, referer none/blocked/server_names/wildcards/regex/path/port/userinfo/short, invalid_referer phases/log, errors/inheritance. P2-05 remains open WebDAV/image_filter/MMDB/MP4/FLV/GeoIP etc. Last built image iter50.

P2-02a headers/sub_filter slice: add_header_inherit on|off|merge enum nginx1.29.3+ default on, scalar inherited/overridden http/server/location; merge OWN-level headers first then parent effective (nginx source), off drops parent even child none, explicit on child none inherits, local replace no longer accepted, duplicate/invalid/context errors, add_trailer_inherit not added. sub_filter Vec<SubFilter> multiple limit255, vars in BOTH pattern+replacement since nginx1.9.4, raw pattern lowercased config/expanded request, empty expanded skipped; one left-right scan original body first configured matching pair wins, replacements not rescanned, once default each pair at most once, duplicates separate, off all, case-insens; local list replaces inherited, scalars once/last_modified/types inherited separately; sub_filter_types * any nonempty MIME, repeated types accumulate, local list replaces inherited. sub_filter_last_modified on|off default off eager header filter when engaged (pairs nonempty CL!=0 matching type) regardless body matches: off removes ETag+Last-Modified; on preserves LM, strong ETag→W/ weak unchanged unquoted deleted; conditional INM/IMS304 before filter keeps original strong ETag/LM; parser duplicates once/last_modified reject. +11 tests 912→923 (reply32; http91; extra57 unchanged): parser/inheritance/modes/order, unit multi pairs/order/once/no rescan/case, validators all modes, live vars request/map, live validators+conditional, H1/H2 duplicate header order merge. Limits add_header/inherit inside if in location parser reject; buffered body only known CL under limit; streaming/unknown/large not transformed; CL recomputed vs nginx no CL architectural; validators altered even HEAD/oversized/body no match per nginx; sub_filter vars upstream_cache_status/upstream_http_* expand existing bake_reply before upstream response (request/map work; expansion error skips pair fail-open); HeaderMap wire duplicate names first occurrence grouping inter-name order may differ, value order preserved. P2-02 remains open SSI/charset/addition/XSLT etc. Last built image iter50.

P2-06a access_log options: access_log path [format] [buffer=size] [gzip[=level]] [flush=time] [if=condition], params any order after format; buffer bytes/k/m, zero/negative/overflow/malformed reject; flush nginx durations incl ms/compound1h30m, flush without buffer reject; gzip default level1 explicit1..9 validated, gzip without buffer implicit64KiB; duplicates last wins, unknown params/formats reject; if compiled log-known vars $status,$uri,$request_time,map/geo/auth-snapshot, unknown config error; syslog reject. Per-path shared LogFile buffering: same path/format multiple directives, identical settings accepted, conflicting buffer/flush/gzip rejected like nginx; flush overflow/timer/explicit shutdown/Drop last handle; Tokio async/plain thread outside runtime timers; shared writer mutex whole lines concurrent; gzip complete members concatenated valid; per-sink if from LogSnapshot/AccessValues empty and exactly "0" suppress independently else logs (00/yes log). Config::flush_access_logs wired graceful Server::serve shutdown after requests drain. File writes/compression synchronous per-path mutex (buffering avoids per-line IO no worker offload). Buffering per file path shared open file; later buffered directive changes earlier sinks same path. No syslog/OTel/error_log params. +5 lib tests 923→928 (config110; http95; server48; reply32; extra57; proxy231): parser/inherit/flush/gzip/buffer/if etc. P2-06 remains open syslog/OTel/error_log. Last built image iter50.

P2-05c WebDAV slice: dav_access nginx1.28 DavAccess/Extra.dav_access syntax1..3 args user:/group:/all: http/server/location default file0600, duplicate same level error, inherit/override levels, prefixes case-sensitive, permissions exactly r|rw (no w/x/zero), missing user leaves owner0600, explicit user resets owner bits, order any repeated class OR. File mode bits, dir mode=mode|((mode&0444)>>2) adds execute class with read; default dir0700; group:rw all:r=>0664/0775; user:r all:r=>0404/0505. PUT temp chmod before rename -> overwrite existing file CHANGES mode to new dav_access; existing dirs unchanged; PendingPut::commit; private temp0600 then target mode supports read-only final; create_full_put_path missing dirs dir-mode; MKCOL dir-mode; chmod after create/mkdir umask-independent exact; COPY/MOVE unchanged. Chunked PUT H1.1 TE chunked or H2 DATA no CL via shared client_body::buffer_request with location client_body config/read_timeout, actual-byte max, BodyError→413/408/400/500; large spills client_body_temp_path not memory then destination temp+atomic rename; target untouched before commit; abort/413/error cleans both temps StoredBody::Temp+PendingPut Drop. Content-Length streaming unchanged except chmod; H1 no CL/TE413 existing; H3 unknown-length unsupported; H2 DATA no CL covered. +4 Windows lib tests928→932 (extra61; http95): parser/inherit/errors/default/duplicates; H1 chunked small+300000 spill exact/no leftovers; abort after first chunk preserves old target/cleans temps; 413 preserves target/not create+Expect100 chunked; H2 DATA no CL. Unix-only cfg(unix) test dav_access_sets_exact_unix_modes_for_dav_creation checks file0600/0664/0404/0606 dirs0700/0775/0505/0707 overwrite/existing dir unchanged/create_full_put_path; NOT executed Windows, Docker unavailable, WSL ERROR_NO_SYSTEM_RESOURCES, cross check no gcc/ring; Linux pending verification. old dav_access reject test replaced mp4-only. P2-05 remains open WebDAV properties/image/MMDB etc. Last built image iter50.

P2-02b SSI/addition types и ssi_value_length: BodyEdit ssi_types/addition_types default text/html; ssi_value_length default255 (DEFAULT_SSI_VALUE_LENGTH; nginx source255 vs docs256 includes terminator/buffer). Parser http/server/location; merge_body_types same ngx_http_types_slot all three: first local replaces inherited, later same-level append unique, * absorbs list ignores later entries level; default text/html always. ssi_value_length ngx_conf_set_size_slot digits optional k/K/m/M only; g/G/sign/fraction/garbage reject; zero accepted; scalar inherit/override duplicate same level error. ssi_types actually controls SSI filter MIME engagement via media_ok (not HTML-only); addition_types gates add_before/after (only status200, configured mime; nonmatch untouched). * matches any non-empty MIME per existing project; nginx wildcard also matches missing/empty MIME — existing difference. ssi_value_length real effect reduced SSI include param values file/virtual/wait/set/stub backslash-decoded measured bytes: <=limit processed; >limit whole directive rejected include not executed/no partial truncation/no file read; nginx rejects source not truncates. Reduced SSI only include file/virtual; other commands still dropped. HEAD existing addition Content-Length bump unchanged MIME-gated; full nginx addition header filter clearing CL/Accept-Ranges/weak ETag not implemented slice. +4 tests 932→936 (reply34; http95): parser inherit/override/accumulate/default/rejects; live MIME html/txt/json/bin default/explicit/* for SSI/addition; value length boundary20/21 explicit default255/256; removed obsolete ssi_types rejected expectation. P2-02 remains open full SSI/charset/source_charset/XSLT etc. Last built image iter50.

P2-04a stream TLS slice: stream server listen ... ssl TCP; cert list per addr SNI selection by server_name fallback default_server; after handshake SNI participates in server selection like ssl_preread; reuses HTTP SslDraft/apply_ssl/tls::build. stream/server inherit/override per directive ssl_*: ssl_certificate, ssl_certificate_key, ssl_protocols, ssl_verify_client on|off|optional, ssl_client_certificate, ssl_trusted_certificate, ssl_crl, ssl_ciphers, ssl_prefer_server_ciphers, ssl_ecdh_curve, ssl_session_cache, ssl_session_timeout, ssl_session_tickets, ssl_alpn, ssl_handshake_timeout default60s ms allowed. same-address shared TLS policy via same_value cert/key may differ by server. Handshake before routing/return/backend; error/timeout/plaintext closes no backend; return sends string after handshake then closes. ssl_password_file reject like HTTP; verify_client on|optional without trusted CA error; trusted/crl without verify error; paths static only. Reject listen ssl with udp/unix/proxy_protocol/ssl_preread; optional_no_ca/dhparam/verify_depth/OCSP/ssl_conf_command unsupported; cert reload not added. proxy_ssl on|off default off, certificate/key/crl/name/protocols/server_name/session_reuse/trusted_certificate/verify/ciphers/alpn. Reuses tls::build_client_profile/ClientTlsRequest; TlsClientOwner::Stream and alpn TlsRequest/ClientTlsRequest; HTTP/gRPC alpn None unchanged; shared session fingerprint includes ALPN. TLS handshake after TCP connect before app bytes; proxy_ssl_name default host from proxy_pass or upstream group name; SNI only server_name on. Upstream group each peer TLS; proxy_next_upstream on handshake error tries next peer payload not sent. proxy_ssl_verify default ON secure HTTP proxy project convention (nginx default off); explicit off warning. Reject proxy_ssl_verify_depth/password_file/conf_command/certificate_cache/key_log; proxy_ssl on + proxy_pass unix or UDP listen reject. Stream proxy_pass still no arbitrary DNS names (literal IP/localhost/upstream group only) existing. +12 stream tests: TLS roundtrip, plaintext rejected no backend, TLS return, SNI cert/server/fallback, mTLS on/optional/invalid CA/CRL, handshake timeout, proxy_ssl verify+SNI, wrong name/CA/verify off, mTLS+ALPN, alpn negotiated/none, parser defaults/inherit/dup/errors, peers retry failed handshake; old unready directive test switched proxy_ssl→proxy_download_rate. P2-04 remains open stream logs + other mail auth/realip/resolver etc (P2-04d/e/f slices реализованы); P2-04d mail TLS реализован отдельно. Last built image iter50.

P2-04b stream vars: extracted shared HTTP/stream matchers src/vars/eval.rs select_map/select_geo; HTTP Req uses them too unchanged tests. Stream top-level map/geo only (server-local reject), scoped parser helpers existing parsers, same map semantics hostnames/volatile/include/regex captures/priority; geo CIDR/ranges/default/volatile; separate StreamVarsCatalog not mix HTTP. Stream server set ordered per-connection before return/proxy_pass; repeated set allowed; conflicts set/map/geo/redefining six builtins rejected; refs pre-collected forward/lazy allowed; unknown/HTTP builtins reject in stream templates. New src/stream/variables.rs StreamVars lazy map/geo get, nonvolatile cache, volatile recompute, capture scoping; six builtins remote_addr,remote_port,server_addr,server_port,server_name,ssl_preread_server_name; UDP evaluates per datagram. return uses generic Template+StreamVars; ReturnText retains existing. Dynamic proxy_pass expansion TCP/UDP after set: literal SocketAddr IPv4/[IPv6]:port or unix:path only; empty/invalid/hostname/upstream-group logs debug closes End::error("upstream"), NO DNS/upstream group resolution. Static proxy_pass/upstream unchanged. Dynamic unix+proxy_ssl rejected runtime; dynamic proxy_pass+proxy_ssl requires explicit proxy_ssl_name existing TLS builder enforces. Limits only baseline six builtins, no $protocol/$ssl_server_name/protocol/cipher; ssl_preread SNI works TLS-terminated SNI; no stream access-log exists, no trace attrs; no rates/bind/half-close/mail. +9 tests 948→957 (stream44; vars18): parser acceptance/conflicts/reserved, real TCP SNI map exact/wildcard/suffix/regex captures/hostnames/default, geo CIDR/ranges/default, set order/chaining/volatile vs nonvolatile map+geo cache, dynamic proxy_pass map→set→live echo, invalid hostname closes, UDP return map/geo/set, UDP dynamic proxy_pass, include+forward refs; old variables-in-proxy_pass rejection expectation updated. P2-04 remains open stream logs + other mail auth/realip/resolver etc (P2-04d/e/f slices реализованы); P2-04d mail TLS реализован отдельно. Last built image iter50.

P2-06b access_log syslog: actual nginx1.27 source access_log first arg syslog: parser HTTP access_log only this slice (nginx stream access_log also supports syslog not here). server= required host/IPv4/IPv6[addr]:port/hostname:port default514; DNS resolved once config load first addr; Unix unix:/path Unix only cfg. facility all24 nginx names incl intern/clock/authpriv/ntp/audit/alert/cron/local0..7 default local7; severity emerg..debug names default info; tag ASCII alnum+underscore <=32 default nginx; nohostname repeatable flag. comma params any order, duplicate server/facility/severity/tag reject, unknown incl nofail/escape/nohostname=1 reject. Format arg after syslog defaults combined; existing if works. buffer/gzip with syslog error logs to syslog cannot be buffered; flush/buffer likewise. Multiple/mixed file+syslog sinks/inheritance/off preserved. error_log syslog реализован P2-06c. Output UDP/UNIX SOCK_DGRAM only (no TCP/RFC6587 per nginx); sockets lazily created first write, connected, nonblocking; no DNS/connect wait queue request path; send failure eprintln never fails request; WouldBlock/send error may drop, socket dropped/reconnect next line; no retry queue/dedupe repeated same directive. Format `<PRI>Mmm %2d HH:MM:SS hostname tag: message` local time English month day space-padded, PRI=facility*8+severity, nohostname omits hostname, access line without trailing newline, existing log_format escape unchanged. Hostname config load /proc/sys/kernel/hostname→HOSTNAME→COMPUTERNAME→/etc/hostname→localhost. DNS startup may block config load; delivery error stderr not configured error_log. Unix path max108 Linux. Syslog no shutdown drain immediate send. +9 tests 957→966 (config118; http98; server48; stream44): parser URL forms Windows unix rejected/cfg unix accepted, facilities/severities/header, parser defaults/inherit/multisinks, ~40 invalid params buffering/extensions, real UDP loopback default/custom/nohostname/if/file coexist/delivery error request200, cfg(unix) AF_UNIX DGRAM receive test written but NOT executed Windows/Linux unavailable (pending Linux test). No TCP/nofail/escape. P2-06 remains open OTel etc; error_log syslog реализован P2-06c. Last built image iter50.

P2-06c error_log syslog: reuses P2-06b SyslogSink/shared parse_syslog_sink. Syntax error_log syslog:server=...[,facility][,severity][,tag][,nohostname] [level]. Server required host/IPv4/hostname/IPv6bracket default514 DNS once config first address/unix cfg unix. Facility24 default local7, severity8 default info accepted/stored BUT IGNORED for error_log per nginx source (ngx_syslog_writer overwrites peer severity=level-1; runtime PRI facility*8+event severity emerg0..debug7). Tag ASCII alnum underscore<=32 default nginx; nohostname repeatable. Params comma separated; space after server= parsed as extra error_log arg reject matching nginx tokenization. Duplicates server/facility/severity/tag, unknown incl tcp/nofail/escape/buffer/gzip/flush/if, malformed URL/ports/tag/facility/severity, extra args reject. Level names exactly debug/info/notice/warn/error/crit/alert/emerg; removed old non-nginx warning alias; default error. Bare syslog now file path (old special reject removed). Multiple error_log same level accumulate nginx>=1.5.2 each target own level; first own directive context replaces inherited list entirely; main/http/server/location inherit preserved. ErrorLog list entries target+level, Config/Reply keep Option<ErrorLog>; old off compatibility sentinel resets previous targets and later active clears off (differs nginx treating off filename). ErrorLogTarget::Syslog. Existing line formatted once YYYY/MM/DD HH:MM:SS [level] pid#0: message; syslog adds one RFC3164 <PRI>Mmm dd hh:mm:ss hostname tag: local month/day; sends line no trailing newline; nohostname omits. SyslogSink render/send access unchanged; per-event severity path shares lazy nonblocking UDP/Unix-DGRAM sender, delivery error stderr never request failure/no retry queue. ErrorLogLayer computes most verbose threshold across entries and fans each tracing event to each target whose own threshold accepts; target access excluded; file/stderr/syslog coexist. Limits error_log contexts existing main/http/server/location; no stream/mail error_log; debug_* subsystem levels/newer json error_log arg unimplemented rejected; DNS config load may block; send sync nonblocking no retry; task-local error_log task visibility unchanged. +7 Windows lib tests966→973 (config123; http100; server48; stream44): parser defaults/inherit/off/multi; ~50 invalid incl TCP/nofail/escape/buffer/gzip duplicates space format; config real UDP all8 levels exact PRI/single header/nohostname/level filter/multi-target file+syslog; ErrorLogLayer real UDP filter info/debug/access/custom facility/tag; http real server UDP rewrite debug PRI175 cycle error PRI171; dead UDP port requests200 file coexist. cfg(unix) AF_UNIX DGRAM tests written NOT executed Windows/Linux pending. Test caveat: agent full tests973 lib+16bin+2auth+12cli+9compat; own full serial run969 passed+4 failed on Windows-excluded UDP ports WSAEACCES10013 (ports59505 etc; isolated http3 retry also port60031), not product defects. P2-06 remains open OTel/$otel_* etc. Last built image iter50.

P2-04c stream proxy controls: stream/server proxy_bind static IPv4/[IPv6][:port]|off; proxy_socket_keepalive on|off default off TCP SO_KEEPALIVE; proxy_connect_timeout default60s accepts ms and0=no timer cap365d, TCP connect/TLS handshake and UDP bind/connect/send; proxy_timeout default600s real inactivity timer reset on each successful read/write any direction,0 disables, UDP reply wait; proxy_upload_rate/proxy_download_rate nginx k/K,m/M,g/G,0 unlimited invalid reject; TCP token bucket fixed16KiB buffer backpressure, UDP per-datagram pacing; proxy_half_close on|off default off: off first EOF closes both, on EOF one direction shutdown write to receiver only, reverse direction lives to own EOF, idle timeout works; TLS shutdown close_notify no separate runtime test. proxy_bind/rates static only reject variables/hostname/transparent etc. Inherit/override/off/0 clears inherited/duplicate at same level errors; stream-only reject http/mail; removed from stream_unready. Defaults bind None,keepalive off,connect60s,timeout600s,rates0,half_close off. proxy_bind TCP+SO_KEEPALIVE before proxy_ssl handshake; UDP each upstream socket incl dynamic binds local IP/port family mismatch skip. +15 stream tests973→988 (stream59; config123/http100; other counts unchanged): parser defaults/inherit/override/dup/invalid contexts; bind TCP/UDP/off-reset/TLS-upstream; SO_KEEPALIVE and zero connect timeout; connect timeout saturated backlog; inactivity reset vs deadline; rates timeout0 disable; real upload/download throttle24KiB at16KiB/s; UDP pacing; half_close on client FIN+reply, default off close, on upstream FIN+client write, on idle cleanup. Limits rates/bind static only, no transparent, keepalive TCP only, safety cap365d, UDP per-datagram existing, TLS half-close no dedicated test. Clippy fix884b229 already pushed: Unix-only symlink generic borrows explicit as_path in src/http.rs/src/vars/tests.rs; Linux-only lint verification pending due Docker/WSL; CHANGELOG [Unreleased] Fixed bullet untouched. P2-04 remains open stream logs + other mail auth/realip/resolver etc (P2-04d/e/f slices реализованы). Last built image iter50.

P2-04d mail implicit TLS: mail server listen address:port [ssl] per-listener implicit TLS Door→Bound→Incoming; handshake before protocol greeting uses mail timeout+shutdown cancellation. SMTP/POP3/IMAP greetings/auth verified real TLS: SMTP EHLO omits STARTTLS, AUTH LOGIN backend/auth; POP3 STLS refused after implicit TLS USER/PASS works; IMAP STARTTLS refused after implicit TLS LOGIN works. Plaintext implicit TLS port closes no greeting/backend; listener healthy. Mixed listeners one ssl one plain STARTTLS-only flow unchanged. Replaced old mail-local TLS builder with shared crate::tls::build(TlsRequest); mail/server SslDraft inheritance/per-directive override/same-level duplicate rejection. Supported ssl_*: certificate,key,protocols(TLS1.2/1.3),ciphers existing exact allowlist/DHE warn,prefer_server_ciphers,ecdh_curve,session_cache/timeout/tickets,verify_client off|on|optional,client_certificate,trusted_certificate,crl. Warnings propagate Config.warnings. STARTTLS uses same expanded profile builder existing wire flow. mTLS trusted succeeds absent/untrusted verify on rejects absent optional allowed; mandatory mTLS rustls handshake alert no greeting vs nginx protocol auth error line fail-closed. Rejected explicit optional_no_ca,verify_depth,dhparam,password_file,conf_command,session_ticket_key,certificate_compression; repeated ssl_certificate one chain per server only no multi RSA/ECDSA; listen ssl ssl duplicate; Unix mail listeners unsupported; other mail listen options rejected only ssl accepted; duplicate address:port across mail servers reject existing mail core so no SNI selection; mail no separate ssl_handshake_timeout uses mail timeout; ALPN empty; existing mail CAPA/CAPABILITY not added (prior absent,out scope); existing EHLO/STLS/STARTTLS surfaces preserved. +13 tests988→1001 lib (mail25; stream59/config123/http100): parser defaults/inheritance/override/missing cert key/dup options/directives/unsupported; real TLS SMTP/POP3/IMAP auth; plaintext rejection; TLS1.3-only; mTLS on/optional; mixed implicitTLS+STARTTLS listeners. Agent noted transient HTTP3 port conflicts one run isolated/full rerun passed; own final serial1001 passed. P2-04 remains open other mail capabilities/auth/realip/resolver/proxy_ssl + stream logs. Last built image iter50.

P2-04e mail capabilities: modern nginx source verified NO [auto] handling: *_capabilities pushes every arg verbatim; syntax *_capabilities extension ...; defaults smtp none,pop3 TOP USER UIDL,imap IMAP4 IMAP4rev1 UIDPLUS. auto emitted literal capability token, no SSL-dependent auto list. Quoted whitespace e.g. "SIZE 10485760" preserved one token. Repeats same level append; first child directive replaces inherited list. New Session.capabilities default per protocol. Wrong contexts reject, zero args/empty/whitespace-only/any control char (<0x20,DEL incl decoded CR/LF/TAB) reject injection; no count cap. SMTP adds only AUTH methods from smtp_auth + STARTTLS last; no automatic PIPELINING/8BITMIME/ENHANCEDSTATUSCODES. EHLO order 250-server_name, custom caps, AUTH, STARTTLS; starttls only before TLS omits AUTH; after TLS/implicit no STARTTLS; HELO single250 name. SMTP AUTH exactly existing `250 AUTH LOGIN PLAIN` (existing order difference vs nginx default PLAIN LOGIN); server_name now used EHLO/HELO fallback nginr. POP3 CAPA: +OK Capability list follows,caps,STLS,`.`; STLS only plaintext+starttls on|only+before USER (after USER no STLS), starttls-only hides USER, after TLS/implicit no STLS; CAPA before/after USER. IMAP: * CAPABILITY ...\r\n<tag> OK\r\n; appends STARTTLS plaintext on|only; LOGINDISABLED only starttls-only; none over TLS/implicit; greeting untouched no [CAPABILITY]. POP3 SASL/IMAP AUTHENTICATE intentionally not advertised (not implemented; *_auth still reject). CAPA/CAPABILITY extra args return existing -ERR/tag BAD strict repo convention (nginx ignores args). After auth commands tunneled backend as before. +14 mail tests25→39 lib1001→1015 (mail39; stream59/config123/http100): parser defaults/protocol/inherit/override/repeat/quoted/auto-literal/empty/control/outside-mail; real SMTP EHLO custom+STARTTLS on|only|default/custom implicit/HELO; POP3 CAPA defaults/custom/USER-state/starttls on|only/implicit noSTLS; IMAP CAPABILITY defaults/custom/case/args BAD/STARTTLS/LOGINDISABLED/implicit; auth after capabilities. No mail auth/realip/resolver work in this slice; P2-04f proxy_ssl later implemented. P2-04 remains open other mail auth/realip/resolver + stream logs (P2-04d/e/f slices реализованы). Last built image iter50.

P2-04f mail proxy_ssl: mail/server proxy_ssl on|off default off, certificate/key,crl,name,protocols,server_name,session_reuse,trusted_certificate,verify,ciphers. Per-directive inheritance mail→server/server override/same-level duplicates reject, paths relative config, variables reject. Defaults verify ON secure nginr convention explicit off warning; SNI OFF; resumption ON; TLS1.2+TLS1.3; cipher exact allowlist/DHE warnings. Reuses shared tls::ClientTlsRequest/build_client_config, TlsClientOwner::Mail diagnostic prefix proxy_ssl; ALPN explicitly empty mail; ClientConfig once per mail server stored Session shared resumption. Nginx docs/source do NOT define proxy_ssl in mail: nginr extension modeled on stream semantics. There is no mail proxy_pass; backend chosen dynamically from auth_http Auth-Server/Auth-Port IP. Default TLS name when proxy_ssl_name omitted = backend IP literal per connection; explicit literal name overrides; dynamic DNS names unsupported/Auth-Server existing IpAddr only. proxy_ssl_server_name on sends SNI only DNS names (rustls omits for IP). Runtime after auth_http success+TCP connect, before protocol prelude written, backend rustls handshake configured name/SNI/verify/mTLS/CRL/ciphers/protocols; all SMTP/POP3/IMAP proxied connections wrapped. Handshake error protocol-appropriate reject when writable else close; timeout existing timeout end; cancel aborted; upstream dropped prelude never written on failure no auth fallback. New trace child mail.backend_tls Client span verify/sni/mtls/version/alpn/error. Shared authenticated_tunnel plaintext branch unchanged. TLS1.3 missing client cert rustls may see close not protocol reject but server rejects/no backend app data/no READY fail-closed. Reject verify_depth/password_file/conf_command/certificate_cache/key_log/alpn; invalid on/off/name/vars/protocols/ciphers/duplicates/cert-without-key etc; verify off+trusted/crl reject shared builder. +15 mail tests1015→1030 (total1069=lib1030+integration39): parser defaults/off/inherit/override/warnings/dups/bad/unsupported/certkey/trustedverify/CRL/DHE; runtime SMTP/POP3/IMAP TLS backend after auth prelude+tunnel; default name IP SAN; SNI on/off; wrong CA/name rejected raw wire starts0x16 contains no plaintext credentials; verify off accepts/warns; mTLS without cert failclosed with cert backend sees; session Full→Resumed vs off Full→Full; CRL revoked; TLS1.2 cipher exact/TLS1.2vs1.3/RSA list ECDSA cert reject no downgrade; IMAP implicitTLS+TLSbackend; SMTP STARTTLS+TLSbackend. Existing plaintext tests pass. P2-04 remains open other mail auth/realip/resolver + stream logs. Last built image iter50. Linux container build passed rust:1.100.1-bookworm cargo build --all-targets --locked + cargo clippy --all-targets --locked -- -D warnings exit0. Clippy fix80f4612 already committed.

## Каталог `proxy/tests/`

Тесты `proxy::tests` разнесены по тематическим файлам без изменения сценариев.
[tests.rs](../src/proxy/tests.rs) остался фасадом: общие `use` и `include!("tests/<group>.rs")`.
Фрагменты включаются в тот же модуль, поэтому путь `proxy::tests` и полные имена всех
231 тест сохранён/добавлен. `common.rs` содержит общие помощники (`Mock`, `Running`, `conf`, `ask`,
`read_message`), остальные файлы — тесты и их локальные помощники.

| Файл | Ответственность | Строк | Тестов |
|---|---|---|---:|---:|
| [tests.rs](../src/proxy/tests.rs) | Фасад модуля `proxy::tests`: общие импорты и `include!` тематических файлов. | 35 | — |
| [common.rs](../src/proxy/tests/common.rs) | Общие помощники: `Mock`/`Running`, `conf`, `ask`, `read_message`. | 232 | — |
| [buffering.rs](../src/proxy/tests/buffering.rs) | PROXY-04: parser defaults/inherit/validation; request buffering/replay/temp/413/chunked/HTTP1.0; response buffering/busy threshold/temp/backpressure/cleanup/off/101/slice. | 938 | 16 |
| [request_controls.rs](../src/proxy/tests/request_controls.rs) | PROXY-03: proxy_method/set_body/pass_request headers+body/proxy_pass_header/proxy_hide_header/proxy_ignore_headers/proxy_set_header after auth, replay/chunked/hop-by-hop/cache/header effects and limits. | 1 075 | 19 |
| [error_policy.rs](../src/proxy/tests/error_policy.rs) | PROXY-05: intercept_errors/ignore_client_abort/RetryBudget+invalid_header/limit_rate/force_ranges, parser/runtime tests and limits. | 1 045 | 11 |
| [bind_keepalive.rs](../src/proxy/tests/bind_keepalive.rs) | PROXY-06: parser/Proxy bind/socket_keepalive; real source127.0.0.2/port, occupied/wrong-family502, mixed-family retry, pool profiles, SockRef keepalive/local_addr, HTTPS bind, CONNECT bind/peer. | 749 | 12 |
| [upstream.rs](../src/proxy/tests/upstream.rs) | Базовое поведение upstream, ретраи, websocket, `https_proxy_pass`; балансировка hash/ip_hash/least_conn/random/least_time/sticky; UPSTREAM-01a keepalive_time/requests/passive health half-open/max_fails/fail_timeout/stale retry. | 907 | 28 |
| [cache_basics.rs](../src/proxy/tests/cache_basics.rs) | Базовые хиты кэша и `max_size`; некэшируемые ответы, HEAD из GET, ревалидация без валидаторов. | 269 | 4 |
| [mirror_slice.rs](../src/proxy/tests/mirror_slice.rs) | Зеркалирование (в том числе drop body) и slice-диапазоны. | 295 | 4 |
| [cache_stale.rs](../src/proxy/tests/cache_stale.rs) | `use_stale` по статусам/`off`, stale error и inactive. | 271 | 2 |
| [cache_lock_config.rs](../src/proxy/tests/cache_lock_config.rs) | Разбор/наследование/значения по умолчанию/валидация `proxy_cache_lock` и `proxy_cache_refresh`. | 354 | 2 |
| [cache_lock.rs](../src/proxy/tests/cache_lock.rs) | Поведение lock: cold stampede, таймаут, age takeover, ошибки держателя, ключи/bypass, min_uses, отмена/обрыв. | 665 | 10 |
| [timeouts_pool.rs](../src/proxy/tests/timeouts_pool.rs) | Таймауты connect/read/send, обрыв клиента и half-close, переиспользование keep-alive и таймауты тела. | 545 | 10 |
| [cache_storage.rs](../src/proxy/tests/cache_storage.rs) | `CacheZone`: async store/lookup, конкурентность, скан существующих файлов, большие/потоковые выдачи. | 671 | 10 |
| [cache_hot_tier.rs](../src/proxy/tests/cache_hot_tier.rs) | Hot-tier: LRU, бюджеты и лимиты, перезапись, HEAD, истечение, конкурентный учёт. | 708 | 11 |
| [cache_streaming_store.rs](../src/proxy/tests/cache_streaming_store.rs) | Потоковая запись больших miss: commit/abort/truncate, лимит размера, конкурентность. | 403 | 6 |
| [cache_streaming_chunked.rs](../src/proxy/tests/cache_streaming_chunked.rs) | Chunked-miss: переписывание Content-Length, большие/малые тела, усечение/обрыв/лимит/конкурентность. | 484 | 7 |
| [phase_stats.rs](../src/proxy/tests/phase_stats.rs) | Статистика фаз proxy и её отражение в metrics JSON. | 217 | 4 |
| [trace.rs](../src/proxy/tests/trace.rs) | Трассировка cache lookup/store и upstream-попыток/заголовков/таймаутов. | 785 | 9 |
| [tls_upstream.rs](../src/proxy/tests/tls_upstream.rs) | HTTPS-upstream: CA/verify, SNI и Host, TLS-имя группы, mTLS, ALPN, handshake timeout, пул профилей и resumption. | 845 | 11 |
| [rewrite.rs](../src/proxy/tests/rewrite.rs) | Host для plain HTTP, `proxy_redirect`/Refresh, cookie domain/path/flags, наследование/валидация, rewrite заголовков в HTTP/2. | 684 | 13 |
| [cache_policy.rs](../src/proxy/tests/cache_policy.rs) | Политика кэша: разбор, bypass/no-cache, методы и HEAD→GET, min_uses, статус кэша; CACHE-04 range threshold unit20+/parser inheritance/negatives/integration HIT beyond threshold/cold not saved/abc/suffix/bypass. | 944 | 14 |
| [cache_refresh.rs](../src/proxy/tests/cache_refresh.rs) | Ревалидация 304/200, background update/use_stale updating, single-flight, refresh-слоты, HEAD. | 871 | 8 |
| [dns.rs](../src/proxy/tests/dns.rs) | DNS-01/02/03 + DNS-03-R: fake DNS TTL1 change/RR, dead адрес fallback, slow DNS, NXDOMAIN, upstream все OS A/AAAA, localhost startup; TTL change no restart, 2A rotation, per-address failover, TTL-expired timeout/NXDOMAIN last-known, first fail504/502, singleflight8→1query, ipv4=off IPv6/502, keepalive old removed/new pooled, static no-resolve startup OS no DNS. | 914 | 16 |

## Куда добавлять код

- **Трассировка:** грамматика/валидация W3C и `RemoteState` — в `propagation.rs`; env и типы
  конфигурации — в `trace/config.rs`; спаны, контекст, recorder и сэмплирование — в `model.rs`;
  проводной формат — в `otlp.rs`; сеть — в `transport.rs`; очередь, worker, `init`/`shutdown`
  и тестовые хуки — в `export.rs`; общие низкоуровневые помощники — в `util.rs`.
- **Метрики:** новое поле/счётчик снимка и гистограмма — в `snapshot.rs`; новая семья или
  правило Prometheus — только в `prometheus.rs`; маршрут, auth или лимит HTTP-эндпоинта — в
  `endpoint.rs`; переменная окружения и её проверка — в `metrics/config.rs`.
- **Конфигурация:** публичный API (`Config`, `ConfigError`, `load`) и реэкспорты — в
  `config/mod.rs`; общие типы и значения по умолчанию — в `config/model.rs`; error/access-логи —
  в `config/logs.rs`; устаревший TOML-разбор и проверки — в `config/legacy.rs`. Парсер nginx
  по-прежнему в `nginx_conf.rs` (подключён из `config/mod.rs`).
- **Переменные запроса:** модель шаблонов и `Piece` — в `vars/template.rs`; разбор шаблонов,
  имён и regex — в `vars/parser.rs`; `HttpVars`/`Req`/builtins/`secure_link`/`$document_root` —
  в `vars/runtime.rs`; `map`/`geo`/`split_clients` — в `vars/eval.rs`; модель и исполнение
  `rewrite`/`if`/`return`/файловых проверок — в `vars/script.rs`; `LogSnapshot`/`log_format`/
  экранирование — в `vars/log.rs`; общие декодеры запроса — в `vars/helpers.rs`; тесты — в
  `vars/tests.rs`. Публичные и `pub(crate)` пути — через `vars/mod.rs`.
- **Переписывание заголовков upstream:** `proxy_redirect`, `proxy_cookie_domain`, `proxy_cookie_path`
  и `proxy_cookie_flags` — в `proxy/rewrite.rs`; оркестрация/pass-through — в `proxy/mod.rs`.
  Правила применяются до кэша; regex replacement captures не поддерживаются.
- **gRPC:** публичный API и цикл по адресам — в `grpc/mod.rs`; пул/аренда и их счётчики — в
  `grpc/pool.rs`; TCP/TLS/HTTP2-handshake и обёртки потока — в `grpc/transport.rs`;
  заголовки/URI/ответ — в `grpc/metadata.rs`; потоковые тела, лимиты и replay — в
  `grpc/body.rs`; попытка, классификация неуспеха и решение о повторе — в `grpc/attempt.rs`;
  спаны и атрибуты ошибок — в `grpc/spans.rs`.
- **TLS:** публичные типы и `build*`/`ring_provider`/имена версий — в `tls/mod.rs`; серверный
  `ServerConfig`, сертификаты/SNI, mTLS-verifier, CRL, ciphers/curves — в `tls/server.rs`;
  кэш сессий, shared-зоны и tickets — в `tls/session.rs`; клиентский профиль HTTPS/gRPC — в
  `tls/client.rs`; QUIC/ALPN `h3` — в `tls/quic.rs`.
- **ACME:** публичный API, `ChallengeBoard`/`Posted`, `Job`, `maintain`/`ensure` и атрибуты
  спанов — в `acme/mod.rs`; ключ аккаунта, регистрация, nonce, JWS-подпись и problem — в
  `acme/account.rs`; заказ, http-01-challenge, опрос статусов, CSR и скачивание сертификата —
  в `acme/order.rs`; HTTP/TLS-клиент и разбор `Target`/`HttpReply` — в `acme/http.rs`;
  установка сертификата, срок действия, файлы состояния, PEM/base64 — в `acme/cert.rs`.
- **Почта:** типы сессии/протокола, привязка и приём дверей — в `mail/session.rs`; HTTP-проверка
  логина и декодирование креденшлов — в `mail/auth.rs`; подключение к backend и байтовый
  туннель — в `mail/backend.rs`; общий цикл команд — в `mail/protocol.rs`; команды конкретного
  протокола — в `mail/imap.rs`, `mail/pop3.rs`, `mail/smtp.rs`; TLS-профиль и STARTTLS-драйвер
  сессии — в `mail/tls.rs`.
- **Поток:** публичные типы и привязка дверей — в `stream/mod.rs`; TCP/Unix-прокси, splice и
  открытие upstream — в `stream/tcp.rs`; UDP worker — в `stream/udp.rs`; выбор seat и доступ —
  в `stream/route.rs`; PROXY v1 и `ssl_preread` — в `stream/preread.rs`. Отдельного TLS и
  директивы `return` в stream нет.
- **Сервер:** публичный API (`Server`, `ServeError`, `bind` и адреса) — в `server/mod.rs`;
  цикл приёма и диспетчеризация TCP/QUIC/почты/потока — в `server/serve.rs`; двери и
  accept-хелперы — в `server/listener.rs`; TCP/TLS/HTTP/1/2 — в `server/tcp.rs`;
  QUIC/HTTP/3 — в `server/quic.rs`; фоновые метрики, ACME и UDP-worker — в
  `server/background.rs`; запуск почты/потока — в `server/dispatch.rs`; счётчик активных и
  graceful drain — в `server/shutdown.rs`.
- **Ответ:** публичный API (`OutMeta`, `Ranges`, `polish`, `classify_range`, `accepts_gzip`,
  `add_vary`) и оркестрация — в `reply/mod.rs`; разбор `Range` — в `reply/ranges.rs`;
  `expires`/`add_header` — в `reply/headers.rs`; `sub_filter`/`charset`/вставки тела — в
  `reply/body.rs`; файловый jail вставок и SSI — в `reply/files.rs`, сама SSI — в
  `reply/ssi.rs`; `gzip`/`gunzip` — в `reply/gzip.rs`; ограничение скорости — в
  `reply/rate.rs`.
- **Приложения:** публичный API и `forward` — в `apps/mod.rs`; параметры FastCGI/SCGI/uwsgi и
  ключ memcached — в `apps/policy.rs`; трассировка попыток/ответов — в `apps/observe.rs`;
  соединение, дедлайны и ретраи — в `apps/transport.rs`; кодирование/чтение конкретного
  протокола — в `apps/fastcgi.rs`, `apps/scgi.rs`, `apps/uwsgi.rs`, `apps/memcached.rs`;
  общий разбор заголовков ответа — в `apps/response.rs`; CONNECT-туннель — в `apps/tunnel.rs`.
- **Дополнения (`extra`):** модель `Extra` и общие типы — в `extra/mod.rs`; проверка `Referer` —
  в `extra/referer.rs`; подписи и base64url `secure_link` — в `extra/secure_link.rs`;
  `stub_status` — в `extra/stub_status.rs`; автоиндекс — в `extra/autoindex.rs`; кука `userid` —
  в `extra/userid.rs`; FLV/MP4 — в `extra/media.rs`; WebDAV — в `extra/dav.rs`;
  `image_filter` — в `extra/image_filter.rs`; XSLT — в `extra/xslt.rs`; OTel-спаны — в
  `extra/span.rs`.
- **Границы:** не смешивать парсер, транспорт, формат и тесты. Парсер/валидатор не ходит в
  сеть; кодировщик OTLP — чистая функция модели; транспорт не знает формат OTLP; HTTP-эндпоинт
  метрик только вызывает снимок/рендер и не дублирует их логику. В gRPC пул не разбирает
  заголовки и тела, подключение/TLS живёт в `transport.rs`; тела только собирают replay, а
  решение о повторе принимает `attempt.rs`; метаданные не знают о пуле. В TLS сборка
  серверного профиля, клиентский профиль, сессии и QUIC не смешиваются. Тесты держать в
  `tests.rs` соответствующего каталога (в proxy — фасад `tests.rs` и группы `tests/*.rs`), а не
  в соседних производственных файлах. В ACME
  HTTP-клиент не знает про заказ, а account/order не ходят в сеть напрямую; в почте протоколы
  не открывают auth- или backend-соединения сами; в stream `ssl_preread` только возвращает
  прочитанные байты, а UDP/TCP не смешиваются с выбором seat и доступом. В reply заголовочные
  политики, правки тела, gzip и ограничение скорости разделены, а файловый jail не ходит в
  сеть; в apps общие попытки/таймауты и трассировка отделены от кодировщиков протоколов,
  policy формирует параметры, а CONNECT-туннель живёт отдельно. В server привязка дверей и
  accept-цикл не смешиваются с обработкой соединений: TCP/TLS/HTTP/1/2 — в `tcp.rs`,
  QUIC/HTTP/3 — в `quic.rs`, фоновые задачи — в `background.rs`, а drain и учёт активных —
  в `shutdown.rs`; почта и поток только диспетчеризуются в `dispatch.rs`, их протоколы
  остаются в своих каталогах. В extra проверка `Referer`, `secure_link`, автоиндекс/stub_status,
  `userid`, WebDAV, FLV/MP4, `image_filter`, XSLT и OTel-спаны разнесены по отдельным
  подмодулям; общая модель и реэкспорты живут только в `extra/mod.rs`, а `trace_len` —
  общий маленький помощник в `extra/span.rs`.
- Новые внутренние детали не делать публичными без необходимости. Если элемент должен быть
  виден как `crate::trace::...`, `crate::metrics::...`, `crate::grpc::...` или
  `crate::tls::...`, добавляйте реэкспорт в `mod.rs`; подмодули оставляйте приватными. При
  переносе допустимы только правки путей, импортов и видимости; логика, строки форматов, имена
  env/полей и pub-контракт не меняются.

## Крупные файлы: следующие кандидаты

Порядок и сроки здесь не обещаются; это кандидаты по размеру и связанности. Перед переносом
нужны характеризующие тесты и отдельный шаг «только перемещение + импорты/видимость».

| Файл | Сейчас | Роль и вероятные границы |
|---|---|---|
| [nginx_conf.rs](../src/nginx_conf.rs) | ~11,5 тыс. строк, ~419 КБ | Самый крупный файл: парсер и сборка конфига. Естественны `nginx_conf/` с тонким диспетчером `build` и группами по контекстам/семействам директив (http/upstream, mail, stream, reply/static, access/tls/acme/extra). |
| [http.rs](../src/http.rs) | ~8,3 тыс. строк, ~304 КБ | Обслуживание HTTP/1/2/3 и путь запроса. Кандидаты на выделение: диспетчер версий/соединений, конвейер запроса и location, тело/потоковая отдача, access-log/трейсинг-обвязка. |

`server/`, `extra/`, `reply/`, `apps/`, `grpc/`, `tls/`, `acme/`, `mail/`, `stream/`, `vars/` и
`config/`, а также тесты `proxy/tests/` уже разбиты на каталоги (см. выше), поэтому в списке
оставшихся крупных файлов их больше нет. В таблице выше по-прежнему остаются крупные
`nginx_conf.rs` и `http.rs` — это следующие кандидаты.

## Рекомендации по следующим шагам

1. Начать с `nginx_conf.rs` как самого крупного и уже описанного в
   [code-health-plan.md](code-health-plan.md); выносить по одной группе директив, оставляя
   `build` диспетчером и сохраняя характеризующие тесты.
2. Для `http.rs` сначала зафиксировать границы по ответственностям
   (запрос/транспорт/формат/побочные эффекты), затем переносить небольшими партиями;
   `extra/` уже разбит по этому принципу (см. `extra/`).
3. После каждого переноса: точечные тесты модуля, полный офлайн-прогон, clippy с `-D warnings`,
   проверка `fmt` и `git diff --check`; обновлять эту карту. Ссылки на старые пути
   `src/trace.rs`, `src/metrics.rs`, `src/proxy.rs` в [architecture.md](architecture.md),
   [tracing-task.md](tracing-task.md) и страницах `components/` исправлены на каталоги.