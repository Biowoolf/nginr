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
| [config.rs](../src/config.rs) | Модель `Config` и директив, значения по умолчанию, проверка/доступ к конфигу; подключает парсер nginx. | ~1,5 тыс. строк |
| [nginx_conf.rs](../src/nginx_conf.rs) | Лексер/парсер и сборка nginx-конфига: `Parser`, `Stmt`, include, контексты, все `parse_*`/`apply_*`. | ~11,5 тыс. строк, ~419 КБ |
| [server.rs](../src/server.rs) | Приём соединений TCP/UDP/QUIC, классификация протокола, TLS/ALPN, запуск обслуживания, фоновые задачи и остановка. | ~3,1 тыс. строк |
| [http.rs](../src/http.rs) | HTTP/1, HTTP/2 и HTTP/3: обслуживание соединения, разбор запроса, маршрутизация, лимиты, тело ответа, access log и интеграция с трассировкой. | ~8,3 тыс. строк, ~304 КБ |
| [reply.rs](../src/reply.rs) | Постобработка ответа: диапазоны, gzip/charset/expires, правки тела и потоковая отдача. | ~3,2 тыс. строк |
| [proxy/mod.rs](../src/proxy/mod.rs) | Оркестрация обратного прокси; каталог уже разбит на `cache`, `protocol`, `transport`, `upstream`, `rewrite`, `tests`. | ~10,9 тыс. строк в каталоге |
| [grpc/mod.rs](../src/grpc/mod.rs) | gRPC-апстрим: публичный API/оркестрация, пул HTTP/2-соединений, транспорт/TLS, метаданные, тела/трейлеры, спаны и тесты; каталог уже разбит на подмодули, подробности ниже. | ~4,1 тыс. строк в каталоге |
| [apps.rs](../src/apps.rs) | Адаптеры FastCGI, SCGI, uwsgi, memcached и туннель CONNECT к прокси. | ~3,2 тыс. строк, ~125 КБ |
| [extra.rs](../src/extra.rs) | Независимые дополнения: `Live`, referer, userid, WebDAV, autoindex, image/XSLT, secure link, медиа и др. | ~4,5 тыс. строк, ~159 КБ |
| [tls/mod.rs](../src/tls/mod.rs) | Профили rustls: серверный конфиг, сертификаты/SNI, CRL, mTLS, сессии, клиентский TLS и QUIC; каталог уже разбит на подмодули, подробности ниже. | ~2,2 тыс. строк в каталоге |
| [acme.rs](../src/acme.rs) | ACME-клиент: заказы, проверки владения, получение и продление сертификатов. | ~2,1 тыс. строк |
| [mail.rs](../src/mail.rs) | Почтовый прокси IMAP/POP3/SMTP и STARTTLS. | ~2,0 тыс. строк |
| [stream.rs](../src/stream.rs) | Потоковый TCP/UDP-прокси и `ssl_preread` без HTTP-разбора. | ~1,7 тыс. строк |
| [vars.rs](../src/vars.rs) | Переменные запроса: подстановка в шаблоны, rewrite и access log. | ~1,8 тыс. строк, ~61 КБ |
| [access.rs](../src/access.rs) | Доступ: адреса, Basic, лимиты соединений/частоты, подмена адреса клиента. | ~1,0 тыс. строк |
| [hist.rs](../src/hist.rs) | Лёгкие атомарные гистограммы длительностей и их снимки. | ~280 строк |
| [trace/mod.rs](../src/trace/mod.rs) | Трассировка: W3C Context, спаны, OTLP-экспорт; подробности ниже. | 4 439 строк в каталоге |
| [metrics/mod.rs](../src/metrics/mod.rs) | Снимок счётчиков, Prometheus-рендер и HTTP-эндпоинт; подробности ниже. | 2 923 строки в каталоге |

## Каталог `trace/`

Подмодули приватны; публичные и `pub(crate)` пути сохраняются реэкспортами в
[trace/mod.rs](../src/trace/mod.rs). `trace::tests` остаётся доступным как модуль
модульных тестов.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/trace/mod.rs) | Документация, объявления подмодулей, реэкспорт прежнего API (`trace::Span`, `start_*`, `RemoteState`, `init`, `stats`, OTLP-функции и др.). | 81 |
| [config.rs](../src/trace/config.rs) | Переменные `NGINR_TRACE_*`, значения по умолчанию/пределы, `TraceConfig`, `TraceEndpoint`, `TraceProtocol`, `TraceTail`. | 358 |
| [propagation.rs](../src/trace/propagation.rs) | Строгий разбор и валидация W3C `traceparent`, `tracestate`, `baggage`; `RemoteState`. | 279 |
| [model.rs](../src/trace/model.rs) | `TraceContext`, атрибуты, `SpanKind`, `SpanData`, `TraceBatch`, `Recorder`, жизненный цикл `Span`, task-local `in_context`/`current`, `start_*` и сэмплирование. | 797 |
| [otlp.rs](../src/trace/otlp.rs) | Чистые кодировщики OTLP: JSON и ручной protobuf wire-encoder. | 227 |
| [transport.rs](../src/trace/transport.rs) | Сетевой слой OTLP: TCP/TLS, HTTP/1.1 POST, gRPC поверх HTTP/2. | 226 |
| [export.rs](../src/trace/export.rs) | Счётчики/`TraceStats`, очередь, worker и батчинг, `init`/`shutdown`, внутренний буфер, тестовые конструкторы root-спанов. | 460 |
| [util.rs](../src/trace/util.rs) | Внутренние помощники: мьютекс без паники, hex/разбор идентификаторов. | 44 |
| [tests.rs](../src/trace/tests.rs) | Модульные тесты трассировки (перенесены из старого файла без изменения сценариев). | 1 967 |

## Каталог `metrics/`

Подмодули приватны, прежние `crate::metrics::...` имена доступны через реэкспорты в
[metrics/mod.rs](../src/metrics/mod.rs); `metrics::tests` сохранён.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/metrics/mod.rs) | Документация, реэкспорты, периодический снимок в `tracing` (`run_periodic`, `emit`). | 72 |
| [config.rs](../src/metrics/config.rs) | Переменные `NGINR_METRICS_*`, разбор интервала и `EndpointConfig` (адрес/токен). | 152 |
| [snapshot.rs](../src/metrics/snapshot.rs) | `HistogramKind`, реестр гистограмм, `observe_*`, `PhaseTimer`, модель `Snapshot` и `snapshot_json`. | 302 |
| [prometheus.rs](../src/metrics/prometheus.rs) | Только рендер Prometheus 0.0.4: HELP/TYPE, метки, гистограммы и приближённые перцентили. | 612 |
| [endpoint.rs](../src/metrics/endpoint.rs) | Loopback/TCP HTTP-эндпоинт: чтение заголовков, bearer-auth, маршруты `/metrics`, `/metrics/prometheus`, `/healthz`. | 401 |
| [tests.rs](../src/metrics/tests.rs) | Модульные тесты метрик; пути `include_str!` указывают на `configs/monitoring` из нового места. | 1 384 |

## Каталог `grpc/`

Подмодули приватны; прежние пути `crate::grpc::{Grpc, Spec, Ctx, open, forward, PoolSnapshot}`
сохранены определениями и реэкспортами в [grpc/mod.rs](../src/grpc/mod.rs). `grpc::tests`
остаётся модулем модульных тестов (32 теста, сценарии перенесены без изменений). HTTP/2-кадры
по-прежнему разбирает hyper; отдельного protobuf-кодека в модуле нет.

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/grpc/mod.rs) | Документация, объявления подмодулей, реэкспорт `PoolSnapshot`; `Grpc`, `Spec`, `Ctx`, `open` и `forward` — публичный API, сборка TLS-профиля gRPC и перебор адресов с ретраями. | 203 |
| [pool.rs](../src/grpc/pool.rs) | `GrpcPool`/`AddrPool`: аренда и повторное использование HTTP/2-соединений, поколения, idle TTL, evict, счётчики и гистограммы пула. | 365 |
| [transport.rs](../src/grpc/transport.rs) | `TlsUp`, TCP/TLS-подключение, HTTP/2 handshake и проверка живости, `Io`/`Watched` (AsyncRead/AsyncWrite), загрузка корней и клиентский TLS-конфиг gRPC. | 273 |
| [metadata.rs](../src/grpc/metadata.rs) | Заголовки и метаданные: `Ask`, `request_target`/`upstream_uri`, исходящие заголовки и `SetHeader`, `strip`/hop-by-hop, `content_length`, `grpc-status`, сборка ответа клиенту. | 232 |
| [body.rs](../src/grpc/body.rs) | Потоковые тела: `ReqBody` с лимитом, таймаутом и replay-буфером, `UpBody` с трейлерами/таймаутом и трассировкой, `Share` для повтора. | 323 |
| [attempt.rs](../src/grpc/attempt.rs) | Одна попытка `try_one`: `Fail`/`Miss`, классификация неуспеха, `status_of`/`may_retry`, `fail_from`/`settle`. | 225 |
| [spans.rs](../src/grpc/spans.rs) | Наблюдаемость: `TraceOutcome`, `finish_span`, `phase_span*`, `outcome_for_fail`, классификация ошибок TLS/HTTP/2 и `record_reset`. | 102 |
| [tests.rs](../src/grpc/tests.rs) | Модульные тесты gRPC (сценарии и количество перенесены из старого файла). | 2 422 |

## Каталог `tls/`

Подмодули приватны; прежние пути `crate::tls::...` сохранены определениями и реэкспортами в
[tls/mod.rs](../src/tls/mod.rs). `tls::tests` остаётся модулем модульных тестов (14 тестов,
сценарии перенесены без изменений).

| Файл | Ответственность | Строк |
|---|---|---|
| [mod.rs](../src/tls/mod.rs) | Документация, объявления подмодулей, реэкспорты; общие типы политики (`ClientVerify`, `CipherPolicy`, `Curve*`, `Session*`), `TlsSetup`, `TlsRequest`, `Identity`, `ring_provider`, `build*`, `version_name`/`alpn_name`. | 229 |
| [server.rs](../src/tls/server.rs) | Серверный `ServerConfig`: `finish`, `CertSlots`/`NamedCerts` (SNI-resolver), `server_provider` (ciphers/curves), `build_client_verifier` (mTLS/CRL), загрузка PEM-сертификатов/ключей/корней/CRL. | 313 |
| [session.rs](../src/tls/session.rs) | Сессии: `TtlSessionStore`/`TtlCache`, `NoTickets`, `policy_fingerprint`, `shared_session_store`, `apply_sessions` (TTL, shared-зоны, tickets). | 367 |
| [client.rs](../src/tls/client.rs) | Клиентский профиль HTTPS-апстрима/gRPC: `ClientTlsRequest`, `TlsClientProfile`, `valid_client_name`, `build_client_profile`, `NoCertificateVerification`. | 177 |
| [quic.rs](../src/tls/quic.rs) | `quic_rustls`: `ServerConfig` только TLSv1.3 и ALPN `h3` поверх серверного профиля. | 24 |
| [tests.rs](../src/tls/tests.rs) | Модульные тесты TLS (сценарии и количество перенесены из старого файла). | 1 119 |

## Куда добавлять код

- **Трассировка:** грамматика/валидация W3C и `RemoteState` — в `propagation.rs`; env и типы
  конфигурации — в `config.rs`; спаны, контекст, recorder и сэмплирование — в `model.rs`;
  проводной формат — в `otlp.rs`; сеть — в `transport.rs`; очередь, worker, `init`/`shutdown`
  и тестовые хуки — в `export.rs`; общие низкоуровневые помощники — в `util.rs`.
- **Метрики:** новое поле/счётчик снимка и гистограмма — в `snapshot.rs`; новая семья или
  правило Prometheus — только в `prometheus.rs`; маршрут, auth или лимит HTTP-эндпоинта — в
  `endpoint.rs`; переменная окружения и её проверка — в `config.rs`.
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
- **Границы:** не смешивать парсер, транспорт, формат и тесты. Парсер/валидатор не ходит в
  сеть; кодировщик OTLP — чистая функция модели; транспорт не знает формат OTLP; HTTP-эндпоинт
  метрик только вызывает снимок/рендер и не дублирует их логику. В gRPC пул не разбирает
  заголовки и тела, подключение/TLS живёт в `transport.rs`; тела только собирают replay, а
  решение о повторе принимает `attempt.rs`; метаданные не знают о пуле. В TLS сборка
  серверного профиля, клиентский профиль, сессии и QUIC не смешиваются. Тесты держать в
  `tests.rs` соответствующего каталога, а не в соседних производственных файлах.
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
| [extra.rs](../src/extra.rs) | ~4,5 тыс. строк, ~159 КБ | Много независимых дополнений; делить по возможностям (autoindex, userid/WebDAV, image/XSLT, media, secure link и т. п.), а не по номерам строк. |
| [apps.rs](../src/apps.rs) | ~3,2 тыс. строк, ~125 КБ | Отдельные адаптеры FastCGI, SCGI, uwsgi, memcached и CONNECT плюс общий разбор/конвертация запроса-ответа. |
| [server.rs](../src/server.rs) | ~3,1 тыс. строк, ~123 КБ | Приём и классификация TCP/QUIC, TLS/ALPN, запуск HTTP-обслуживания, фоновые задачи и shutdown. |
| [reply.rs](../src/reply.rs) | ~3,2 тыс. строк, ~114 КБ | Диапазоны, сжатие/charset/expires, правки тела и потоковая отдача — возможны отдельные подмодули заголовков и тела. |
| [proxy/tests.rs](../src/proxy/tests.rs) | ~6,1 тыс. строк, ~222 КБ | Продовый proxy уже разбит; крупнейший остаток — тесты. Делить по сценариям (кэш, протокол, транспорт, ретраи/зеркало), не смешивая с кодом. |
| [acme.rs](../src/acme.rs), [mail.rs](../src/mail.rs), [vars.rs](../src/vars.rs), [stream.rs](../src/stream.rs), [config.rs](../src/config.rs) | ~1,5–2,2 тыс. строк каждый | Вторая волна: делить только при появлении понятной границы (например, модели/парсеры отдельно от применения), после более крупных кандидатов. |

`grpc/` и `tls/` уже разбиты на каталоги `grpc/` и `tls/` (см. выше), поэтому в списке
оставшихся крупных файлов их больше нет.

## Рекомендации по следующим шагам

1. Начать с `nginx_conf.rs` как самого крупного и уже описанного в
   [code-health-plan.md](code-health-plan.md); выносить по одной группе директив, оставляя
   `build` диспетчером и сохраняя характеризующие тесты.
2. Для `http.rs` и `extra.rs` сначала зафиксировать границы по ответственностям
   (запрос/транспорт/формат/побочные эффекты), затем переносить небольшими партиями.
3. После каждого переноса: точечные тесты модуля, полный офлайн-прогон, clippy с `-D warnings`,
   проверка `fmt` и `git diff --check`; обновлять эту карту. Ссылки на старые пути
   `src/trace.rs`, `src/metrics.rs`, `src/proxy.rs` в [architecture.md](architecture.md),
   [tracing-task.md](tracing-task.md) и страницах `components/` исправлены на каталоги.
