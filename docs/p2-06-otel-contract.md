# P2-06: остаточный контракт OTel (`ngx_otel_module`)

**Срез:** 2026-12-16, ревизия проекта `07f2070`. Это только план: существующие
код, тесты и статусные документы не менялись, `P2-06` остаётся `[ ]`.
`P2-06a` (`access_log buffer/gzip/flush/if`), `P2-06b` (HTTP `access_log syslog:`) и
`P2-06c` (`error_log syslog:`) уже реализованы и в объём ниже не входят.

**Reference:** [nginx `ngx_otel_module`](https://nginx.org/en/docs/ngx_otel_module.html) и
[nginx/nginx-otel](https://github.com/nginx/nginx-otel), `main` = `e3b6c98` (2026-06-04),
последний release `v0.1.2`. У проекта уже есть встроенная TRACE-001
([tracing-task.md](tracing-task.md)) и старый плоский `otel_trace`/`otel_exporter`;
контракт ниже заменяет старую OTel-семантику, но не TRACE-001.

## 1. Рамка: что реально есть в nginx

- `ngx_otel_module` — **отдельный динамический модуль**, не часть ядра nginx.
  Open-source пакет `nginx-module-otel` доступен с nginx 1.25.3, он подключается
  `load_module modules/ngx_otel_module.so;`. Модуль собирается из исходников nginx
  и ABI-совместим только с соответствующей сборкой. В Plus он доступен с 1.23.4.
  В nginr нет загрузчика `.so` и ABI nginx; нужен **нативный in-process subset**
  директив, без `load_module` и без обещания загружать настоящий модуль.
- Модуль поддерживает **только HTTP** (`http`, `server`, `location`); потоковых,
  почтовых, FastCGI/SCGI/uWSGI-спанов и дочерних спанов внутри одного запроса он не
  создаёт. Один запрос — один server-span через OTLP/gRPC. W3C-контекст и
  `tracestate` передаются, `baggage` модуль не обрабатывает.
- Реальные директивы: `otel_exporter`, `otel_service_name`, `otel_resource_attr`,
  `otel_trace`, `otel_trace_context`, `otel_span_name`, `otel_span_attr`.
  **`otel_operation_name` не существует**; правильное имя — `otel_span_name`.
- Реальные встроенные переменные: `$otel_trace_id`, `$otel_span_id`,
  `$otel_parent_id`, `$otel_parent_sampled`. **`$otel_trace` не существует**, как и
  `$otel_parent_trace_id`. Псевдонимы и «удобные» дополнительные имена не добавлять:
  конфиг с ними должен оставаться fail-closed.
- `error_log` в open-source nginx 1.27 не имеет `buffer/gzip/flush/if`; это параметры
  `access_log`, а не `error_log`. В актуальной документации nginx появился
  `error_log ... [level] [json]` (1.29.8), но он помечен как коммерческая подписка;
  JSON/контекстные теги — не открытый P2-06. После P2-06c открытых параметров
  `error_log`, относящихся к этому пакету, не остаётся.

## 2. Директивы и конфиг

Значения по умолчанию и наследование — как в nginx; ограничения размера/времени,
помеченные «проект», — сознательные отклонения nginr для ограничения ресурсов.

| Директива | Контекст | Default | Контракт |
|---|---|---|---|
| `otel_exporter { ... }` | только `http` | нет | Один блок на конфиг. Требует `endpoint`; без него ошибка. Повтор блока — ошибка. |
| `otel_service_name value` | только `http` | `unknown_service:nginx` | Ровно один литерал, без `$`; ≤128 байт, без control. Повтор на уровне — ошибка. |
| `otel_resource_attr name value` | только `http` | нет | Ровно два **литерала**, переменные не раскрываются. Повтор имени перезаписывает значение. `service.name` в итоге всегда задаётся `otel_service_name`/default, даже если ресурсный атрибут задан позже. |
| `otel_trace value` | `http`, `server`, `location` | не задано = off | Скалярное complex value: `on`, `off`, `0`, `1` или шаблон с известными переменными. Истина только при результате ровно `on` или `1`; остальное — off. Локальное значение заменяет унаследованное; повтор на уровне — ошибка. Любое явное `otel_trace` (даже `off`) требует наличия `otel_exporter` в `http`. |
| `otel_trace_context mode` | `http`, `server`, `location` | `ignore` | Только `ignore`, `extract`, `inject`, `propagate`. Скаляр наследуется/заменяется; повтор на уровне — ошибка. |
| `otel_span_name value` | `http`, `server`, `location` | имя location | Complex value, локально заменяет унаследованное; повтор на уровне — ошибка. После раскрытия: 1…256 байт. |
| `otel_span_attr name value` | `http`, `server`, `location` | нет | `name` — литерал, `value` — complex value. Директивы одного уровня накапливаются и **целиком заменяют** унаследованный список, если на уровне есть хотя бы одна. Повторы имени допустимы и сохраняют порядок. ≤64 директив в эффективном списке. |

### `otel_exporter`

Внутри блока только эти ключи; неизвестный ключ, повтор скалярного ключа, лишний
аргумент — ошибка конфигурации.

- `endpoint [(http|https)://]host:port;` — обязательный. Проект принимает строго
  `host:port`, IPv6 в `[ ]`, явный порт; без схемы и с `http://` — plaintext, с
  `https://` — TLS + ALPN `h2`. Userinfo, path, query, fragment запрещены. Это
  **gRPC endpoint**, а не URL OTLP/HTTP; `/v1/traces` здесь не нужен.
- `trusted_certificate path;` — PEM-файл CA для HTTPS; путь относительно конфиг-префикса.
  Файл читается и проверяется при загрузке конфига: обычный файл ≤1 МиБ, непустой
  PEM. Без директивы — обычная проверка TLS (webpki roots проекта), без отключения
  проверки. `insecure`/`skip_verify` не добавлять.
- `header name value;` — gRPC metadata (например, токен коллектора). Имя приводится
  к lower-case и проверяется как gRPC header name, значение — без CR/LF/control.
  Повтор допустим, ≤16 заголовков, ≤2048 байт значение, ≤8192 байт суммарно.
  Значения считаются секретами: не печатать в лог/ошибки/Debug.
- `interval time;` — default `5s`; проект: `10ms…3600s`, nginx-синтаксис времени.
- `batch_size number;` — default `512`; проект: целое `1…2048`.
- `batch_count number;` — default `4`; проект: целое `1…16`.

`otel_exporter` без активного `otel_trace` допустим, но сам по себе не создаёт спанов.
`otel_trace_context`/`$otel_*` без `otel_trace` допустимы: они создают/передают
контекст, но не экспортируют span. `otel_trace`, `otel_trace_context`, `otel_span_name`,
`otel_span_attr` в `stream`/`mail` и вне HTTP-контекстов отклонять; `otel_service_name`,
`otel_resource_attr`, `otel_exporter` — только в `http`.

Старый парсер (`nginx_conf.rs:13292-13483`) пока принимает только `on|off`,
`ignore` и один `endpoint` для самодельного JSON POST. Это не целевой контракт:
старые поля `ExtraDraft.otel_*`, `OtelExport` и `extra::SpanNote` должны быть
выведены из HTTP-пути, а старые тесты заменены тестами ниже.

## 3. Контекст запроса, sampling и переменные

Контекст создаётся лениво, один раз на HTTP-запрос (H1/H2/H3):

- если эффективный `otel_trace_context` требует extract/inject/propagate;
- если эффективный `otel_trace` дал истину;
- если шаблон обратился к любой `$otel_*`;
- иначе не создаётся: без лишних ID, аллокаций и генератора случайных чисел.

| Переменная | Значение |
|---|---|
| `$otel_trace_id` | 32 hex lower-case текущего trace; при отсутствии контекста он создаётся, даже если tracing выключен. |
| `$otel_span_id` | 16 hex lower-case текущего span. |
| `$otel_parent_id` | 16 hex lower-case span из входящего `traceparent`; пусто, если родителя нет или extract не включён. |
| `$otel_parent_sampled` | ровно `1` или `0`; при отсутствии извлечённого родителя — `0`. Это не «текущий sampled». |

Extract выполняется только для `extract`/`propagate`. При валидном W3C-родителе
наследуются `trace_id`, `parent_id`, `parent_sampled` и `tracestate`, но генерируется
новый `span_id`. Без родителя генерируются оба новых ID. `traceparent` — ровно версия
`00`, ненулевые 32/16 hex, один заголовок; `tracestate` валидируется и ограничивается
512 байтами/32 участниками. Для этого переиспользовать строгие функции
[`trace::parse_traceparent`/`validate_tracestate`](../src/trace/propagation.rs).
Невалидный `traceparent` игнорируется; невалидный `tracestate` не передаётся.
`baggage` в nginx-профиль не входит.

**Sampling — только head, без процентов и tail.** Решение вычисляется один раз на
первом подходящем rewrite-проходе по эффективному `otel_trace`: истина только
`on`/`1`. `$otel_parent_sampled` само по себе sampling не включает; родительский
`sampled=1` не заставляет экспортировать. Идиома nginx —
`otel_trace $otel_parent_sampled; otel_trace_context propagate;` или
`split_clients $otel_trace_id ...` с `on`/`off`. Внутренние redirect/`error_page` не
пересэмплируют и не перечитывают входящий контекст. Как в исходнике модуля, имя и
атрибуты спана вычисляются на log-фазе уже по итоговому location.

| Режим | Входящий `traceparent` | Исходящий заголовок |
|---|---|---|
| `ignore` | не читается | модуль не добавляет и не перезаписывает; обычная пересылка может донести исходный заголовок. |
| `extract` | читается как родитель | не перезаписывается модулем. |
| `inject` | не читается; генерируется новый контекст | `traceparent` создаётся/перезаписывается текущими ID. |
| `propagate` | читается как родитель | `traceparent` переписывается на текущий span; `tracestate` — извлечённый или пустой. |

Инжектируемый `traceparent` имеет flags `01` при sampling=true и `00` иначе;
`tracestate` не логируется и не попадает в атрибуты. `inject`/`propagate` применяются
к исходящему HTTP reverse-proxy и gRPC metadata, которые уже пересылают заголовки;
FastCGI/SCGI/uWSGI/memcached, stream, mail, зеркала и трейлеры в объём не входят.
`tracestate` merge/vendor и `baggage` в этом профиле не поддерживаются.

## 4. Span, ресурсы и атрибуты

При sampling=true создаётся один `SERVER` span. Он начинается со стартом запроса
(включая тело) и завершается в log-фазе после тела/обрыва; при ошибке клиенту
возвращается тот же ответ, что без OTel. В nginx-профиле нет дочерних спанов.
HTTP <500 оставляет OTLP status **UNSET** (`code=0`), HTTP ≥500 — **ERROR** (`code=2`);
4xx не ошибка. Description не заполняется.

Resource:

- `service.name` = `otel_service_name` или `unknown_service:nginx`;
- все `otel_resource_attr` — строковые литералы в Resource.attributes; одинаковые имена
  схлопываются last-wins, `service.name` всегда перекрыт значением сервиса.
  Область видимости span — `nginr` версии пакета, не `nginx/NGINX_VERSION`
  (осознанное отличие от официального scope).

Стандартные атрибуты (типы и имена как в `http_module.cpp`);
«проект» отмечает отличия:

- `http.method`, `http.target` — проект: **только нормализованный path без query/fragment**
  (в nginx это `unparsed_uri`, то есть с query; сырой query не экспортировать);
- `http.route` — имя/шаблон итогового location, если непустое;
- `http.scheme` (`http`/`https`), `http.flavor` (часть после `HTTP/`, например `1.1`, `2.0`, `3.0`);
- `http.user_agent` — при наличии, но проект: ≤1024 байт и без управляющих
  символов; длиннее или с control — атрибут опускается;
- `http.request_content_length`, `http.response_content_length` — целые ≥0 (0 при
  неизвестной длине; response — фактически отправленное тело);
- `http.status_code` — целое, если статус известен;
- `net.host.name` (`server_name` или Host), `net.host.port` (только если не
  80/http и не 443/https);
- `net.sock.peer.addr`, `net.sock.peer.port` — прямой socket-peer соединения, не
  результат доверия `X-Forwarded-For`. Это PII, как и в nginx, но без тел, query,
  `Authorization`, `Cookie` или `Set-Cookie`.

`otel_span_attr` и `otel_span_name` раскрываются на завершении по текущим переменным.
Все пользовательские значения — строки. Специальное превращение имён
`http.request.header.*`/`http.response.header.*` в одноэлементный string-array из
nginx-исходника не воспроизводится. При ошибке раскрытия шаблона, невалидном имени
или превышении лимита имени/значения/размера: атрибут опускается со счётчиком;
невалидное итоговое имя span — span опускается, запрос не меняется. `sampling=false`
из-за ошибки вычисления `otel_trace` — fail-open для запроса, но без экспорта.
В OTLP `Span.trace_state` получает извлечённый `tracestate` (пустой, если его не было);
это поле не является атрибутом и в логи не пишется.

Для шаблонов `otel_span_name`/`otel_span_attr` действует существующая политика
секретов TRACE-001: запрещены `$http_authorization`, `$http_proxy_authorization`,
`$http_cookie`, `$sent_http_set_cookie`, а также источники сырого query
(`$args`, `$query_string`, `$arg_*`, `$request_uri`, `$is_args`). Остальные
переменные раскрываются, но результат проходит проверку на control/CR/LF,
credential-маркеры и лимит; подозрительное значение не усекается и не логируется,
а опускается. `otel_resource_attr` и `otel_service_name` — только литералы.

## 5. Экспорт и отношение к TRACE-001

| | TRACE-001 (env) | nginx OTel profile |
|---|---|---|
| Включение | `NGINR_TRACE_SAMPLE_PERCENT>0` | `otel_trace` + `otel_exporter` в конфиге |
| Sampling | процент + tail errors/slow/5xx | только head по `otel_trace`; tail нет |
| Протокол | OTLP/HTTP JSON, protobuf или gRPC по env | только OTLP/gRPC, `application/grpc` |
| Состав | дерево HTTP/upstream/app/… | один HTTP server-span |
| Resource | `service.name` из env | `service.name` + литеральные `otel_resource_attr` |
| Атрибуты | статический allowlist TRACE-001 | стандартные HTTP-атрибуты + явно настроенные `otel_span_attr` |
| Retry | env retries/backoff | нет retry/backoff; ошибка RPC только учитывается |
| TLS | `NGINR_TRACE_CA_CERTIFICATE`, заменяет roots | `trusted_certificate`; без него обычная проверка |

**Один экспортный код, два фасада.** Добавить `src/otel/` (`config`, `context`,
`span`, `export`, `otlp`, `grpc`/`wire`) и использовать его как nginx-профиль.
Не пытаться задавать его через `trace::init()`/`OnceLock` env: nginx-директивы
зависят от конфига и location. Общие с TRACE-001 — только низкоуровневые примитивы:
W3C-парсер/валидаторы, генерация ID и, после выделения, OTLP wire + gRPC frame +
HTTP/2/TLS-транспорт. Существующий `trace::otlp` жёстко привязан к `'static`
ключам, allowlist и одному `service.name`; его расширять arbitrary-ключами нельзя.
Новый кодировщик принимает динамические имена/атрибуты/resource, но не ослабляет
allowlist TRACE-001.

**Взаимное исключение.** При `NGINR_TRACE_SAMPLE_PERCENT>0` и наличии любого
`otel_*`/`$otel_*` в конфиге — ошибка запуска до bind с текстом «выберите
TRACE-001 (env) или nginx OTel; установите SAMPLE_PERCENT=0/уберите OTel».
Так один запрос не получит два разных trace-id/span-id и два экспорта. Без
nginx-директив TRACE-001 работает без изменений. Поля `trace_id`/`span_id`
tracing-события `access` остаются полями TRACE-001; в nginx-профиле для логов
используются `$otel_trace_id`/`$otel_span_id`.

Worker один на процесс (nginx делает пул на worker-процесс — это отличие):

- `otel_exporter` валидируется, TLS-файл читается при загрузке; DNS/connect — лениво
  в worker, не в конфиге и не в обработчике запроса.
- На запросе создаётся owned snapshot, сериализация, сеть и ретраи не выполняются.
  Переполнение — дроп нового span (счётчик + rate-limited безопасный лог), не
  `await` и не блокировка.
- `batch_size` — спанов в одном RPC; `interval` — максимальная задержка неполного
  батча; `batch_count` — предел pending/in-flight батчей. Держать не более
  `batch_size * (batch_count + 1)` спанов включая накопительный батч.
- gRPC-путь фиксирован:
  `/opentelemetry.proto.collector.trace.v1.TraceService/Export`; успех — HTTP 200
  **и** `grpc-status: 0`, ошибки не повторять. Таймаут одной попытки — 2 с (проект;
  в официальном коде явного deadline нет), общий shutdown — ≤2 с с финальным
  flush; затем worker отменяется. Счётчики: отправлено/ошибок/дропов батчей и
  спанов; payload/метаданные и тела ошибок не логировать.
- Инициализация — после загрузки конфига и subscriber-а, до `Server::bind`; при
  ошибке bind и после `serve` — bounded shutdown. Reload не реализуется.

Новых crate-зависимостей не требуется: tokio, hyper/h2, rustls/ring, rustls-pki-types,
bytes уже используются TRACE-001. C++ gRPC/OpenTelemetry SDK, `protoc` и
`nginx-module-otel` в сборку nginr не входят. Для приёмки нужен только локальный
HTTP/2+gRPC collector-эмулятор (h2c и TLS с тестовым CA); реальный Jaeger/collector —
внешняя, не обязательная для unit-тестов зависимость.

## 6. Лимиты и безопасность

Проектные пределы (сверх перечисленных в §2): `otel_service_name` ≤128 байт;
ресурсных атрибутов ≤64, имя ≤64 байт, значение ≤1024 байт; span-атрибутов ≤64,
имя ≤64 байт, value ≤1024 байт, суммарно ≤8192 байт на span; имя span ≤256 байт;
`http.user_agent` ≤1024 байт. Имя атрибута — `[A-Za-z_][A-Za-z0-9_.-]{0,63}`.
Значения-строки с CR/LF/control, credential-маркерами и сырым query отбрасываются
целиком. W3C `tracestate` — существующие 512 байт/32 участника.

Секреты: exporter `header` — намеренно секретный, но только для TLS/сети и никогда
для логов; `trusted_certificate` — путь, содержимое не логировать. Тела запросов,
query, `Authorization`, `Cookie`, `Set-Cookie`, пароли и значения `otel_span_attr`,
полученные из запрещённых переменных, не попадают в span, ошибки и debug-лог.
Сырой `traceparent`/`tracestate` не логировать; в OTLP уходит `trace_state`, но не
`baggage`. Проверка TLS не отключается. Входящий `traceparent` не влияет на
sampling, если администратор сам не подставил `$otel_parent_sampled`/`$otel_span_id`
в выражение; это не даёт клиенту форсировать export.

## 7. Декомпозиция

| ID | Задача | Write-set | Зависит |
|---|---|---|---|
| **OT-1** | Парсер, модель и статическая валидация всех 7 директив; регистрация четырёх `$otel_*` как известных имён; удаление старых OTel-ожиданий из тестов парсера. | `src/nginx_conf.rs`, `src/config/**` (модель), новые `src/otel/config.rs`, `src/otel/mod.rs`, `src/otel/tests_config.rs`, `src/vars/parser.rs`, только OTel-часть `src/extra/tests.rs` | нет |
| **OT-2** | Ленивый контекст, extract/inject/propagate, sampling, переменные, инъекция в proxy/gRPC; snapshot для экспорта. Без сети. | новые `src/otel/context.rs`, `src/otel/sampling.rs`, `src/otel/vars.rs`, `src/otel/tests_context.rs`; `src/http.rs`, `src/vars/runtime.rs`, минимальные правки `src/proxy/**`, `src/grpc/**` | OT-1 |
| **OT-3** | OTel/gRPC worker: динамический OTLP-кодировщик, framed gRPC, TLS/custom CA, metadata, batching, лимиты; выделить и переиспользовать низкоуровневый wire/транспорт TRACE-001 без изменения её env-семантики. | новые `src/otel/export.rs`, `src/otel/otlp.rs`, `src/otel/grpc.rs`, `src/otel/wire.rs`, `src/otel/tests_export.rs`; при выделении общих helper-ов — `src/trace/otlp.rs`, `src/trace/transport.rs` | OT-1; можно параллельно OT-2 после согласования `SpanRecord`/`enqueue` |
| **OT-4** | Завершение server-span, HTTP-интеграция, счётчики, init/shutdown, mutual exclusion с TRACE-001 и удаление legacy `extra::span`/`note_span`. | `src/http.rs`, `src/otel/mod.rs`, новый `src/otel/span.rs`, `src/extra/mod.rs`, `src/extra/span.rs`, `src/extra/tests.rs`, `src/main.rs`, `src/metrics/**` только для новых счётчиков | OT-2 + OT-3; второй http-окно после OT-2 |

`nginx_conf.rs`/`config/**` пишет только OT-1; `http.rs` — сначала OT-2, затем OT-4
в том же владельце; OT-3 не трогает parser/http. Ни OT-2, ни OT-4 не должны
подменять TRACE-001 env-настройки или добавлять второй `trace`-worker.

## 8. Приёмка и матрица тестов

**Парсер/конфиг (OT-1):** все 7 директив в допустимых/недопустимых контекстах;
default/inheritance/override; duplicate scalar; локальный `otel_span_attr` заменяет
родительский список; `service.name` перекрывает resource attr; `otel_trace` без
exporter и с exporter; пустой/повторный exporter; header name/value/лимиты; CA
missing/empty/>1 МиБ/не PEM; `otel_operation_name`, `$otel_trace`,
`$otel_parent_trace_id`, неизвестные ключи exporter отклонены.

**Контекст/переменные (OT-2):** H1/H2/H3; нет OTel-конфига — нет ID/аллокаций;
ленивое создание `$otel_trace_id` при off; форматы/hex/пустые parent-поля;
`$otel_parent_sampled` всегда `0|1`; валидный/битый/all-zero/двойной `traceparent`;
матрица `ignore/extract/inject/propagate`; extract сохраняет trace_id и меняет
span_id; parent sampled не наследуется; `on`/`1` → true, остальные строки → false;
split_clients по `$otel_trace_id`; внутренний redirect не пересэмплирует;
инъекция в proxy и gRPC, отсутствие изменений в неподдерживаемых путях.

**Span/экспорт (OT-4/OT-3):** один span на запрос, тело/abort/keepalive/ошибка;
имена default/шаблон; все стандартные attrs и типы; HTTP 4xx UNSET, 5xx ERROR;
resource/service/custom attrs; gRPC h2c и HTTPS с rcgen-CA, неверный CA не проходит;
metadata доходят; успех только 200 + `grpc-status: 0`; batch по размеру и interval;
`batch_count`/переполнение не блокируют запрос; collector-down/slow/500/отменённый
RPC; финальный flush и bounded shutdown; нет retry; счётчики совпадают с фактом.

**Секреты/регрессии:** canary `Authorization`, `Cookie`, `Set-Cookie`, query, тела,
пароля и exporter token отсутствуют в span/логах/ошибках (у metadata — только
наличие у получателя); запрещённые переменные в `otel_span_attr` не раскрываются;
длинные/control/credential значения не усекаются в экспорт; TRACE-001 env-only
тесты и старая наблюдаемость без OTel-конфига зелёные; mutual-exclusion тест.

**DoD:** зелёные lib/e2e тесты соответствующего слоя, `cargo fmt --check`, clippy
с `-D warnings`, обновление пользовательской документации, gap-plan/board/context
и CHANGELOG в рамках будущей реализации. После OT-1…OT-4 и этой приёмки можно
ставить `P2-06 [x]`; сам этот docs-only файл статус не меняет.

### Источники

- Официальные директивы, defaults, contexts, default attrs и переменные:
  <https://nginx.org/en/docs/ngx_otel_module.html>.
- Исходник `main` `e3b6c98`: [`http_module.cpp`](https://github.com/nginx/nginx-otel/blob/e3b6c98b1556e4c82cec39acc7be91a62449fa84/src/http_module.cpp),
  [`batch_exporter.hpp`](https://github.com/nginx/nginx-otel/blob/e3b6c98b1556e4c82cec39acc7be91a62449fa84/src/batch_exporter.hpp),
  [`trace_context.hpp`](https://github.com/nginx/nginx-otel/blob/e3b6c98b1556e4c82cec39acc7be91a62449fa84/src/trace_context.hpp),
  [`trace_service_client.hpp`](https://github.com/nginx/nginx-otel/blob/e3b6c98b1556e4c82cec39acc7be91a62449fa84/src/trace_service_client.hpp),
  [`CMakeLists.txt`](https://github.com/nginx/nginx-otel/blob/e3b6c98b1556e4c82cec39acc7be91a62449fa84/CMakeLists.txt).
- Практические примеры parent-based/ratio-based и сборка `.so`:
  [README nginx-otel](https://github.com/nginx/nginx-otel/blob/e3b6c98b1556e4c82cec39acc7be91a62449fa84/README.md),
  [release v0.1.2](https://github.com/nginx/nginx-otel/releases/tag/v0.1.2).
- Текущая семантика и ограничения TRACE-001: [tracing-task.md](tracing-task.md),
  [src/trace/mod.rs](../src/trace/mod.rs), [src/trace/config.rs](../src/trace/config.rs).
- Текущая неполная реализация OTel: [src/extra/span.rs](../src/extra/span.rs),
  [src/nginx_conf.rs](../src/nginx_conf.rs#L13292-L13483),
  [docs/context.md](context.md), [docs/completion-board.md](completion-board.md).
- `error_log` в актуальной документации: <https://nginx.org/en/docs/ngx_core_module.html#error_log>.

## 9. Статус реализации (2026-12-17)

**OTel parity реализован** новым `src/otel/` (`config/context/sampling/span/otlp/grpc/export/tests`): все 7 директив, `$otel_trace_id`/`$otel_span_id`/`$otel_parent_id`/`$otel_parent_sampled`, W3C strict traceparent/tracestate, modes `ignore|extract|inject|propagate`, head sampling once, standard/user attrs, OTLP protobuf + gRPC exporter, bounded worker. `P2-06` остаётся `[ ]` для прочих частей пакета.

Известные ограничения: embedded users `Server::bind`/`serve` сами вызывают `nginr::otel::init(&config.http_vars.otel)`/`shutdown`; OTel metrics: JSON `/metrics` top-level `otel` fields `batches_sent`, `spans_sent`, `export_errors`, `dropped_spans`, `dropped_attributes`, `dropped_span_records`; Prometheus counters always present `nginr_otel_batches_sent_total`, `nginr_otel_spans_sent_total`, `nginr_otel_export_errors_total`, `nginr_otel_dropped_spans_total`, `nginr_otel_dropped_attributes_total`, `nginr_otel_dropped_span_records_total` (zero when disabled; HELP/TYPE, same snapshot); runtime counters cumulative atomics survive shutdown, reset only successful init with exporter (dropped atomics too); `otel::stats()` also includes dropped_attributes/dropped_span_records; custom `otel_span_name`/`otel_span_attr` раскрываются до фактической отправки тела, поэтому `$body_bytes_sent`/`$bytes_sent`/`$request_time` могут быть nonfinal (standard `response_content_length`/time исправляются на `AccessBody::finish`); `otel_log_used` uses mentions_prefix edge templates; новых crates нет. Legacy `extra::SpanNote`/`emit_span` удалены из HTTP path, `extra::span::trace_len` сохранён для image/XSLT. TRACE-001 env semantics не изменены, второй trace worker не создаётся; `NGINR_TRACE_SAMPLE_PERCENT` взаимно исключён с otel-директивами/переменными.
