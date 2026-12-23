# Мониторинг nginr: Prometheus и алерты

Здесь лежат примеры конфигурации Prometheus для метрик nginr:

- `prometheus.yml` — scrape-задание с bearer-токеном;
- `alerts.yml` — пример правил алертов;
- `README.md` — этот файл.

Периодический JSON-снимок в журнал (`NGINR_METRICS_INTERVAL_MS`) и
JSON-эндпоинт `GET /metrics` продолжат работать как раньше. Prometheus берёт
текстовую экспозицию **`GET /metrics/prometheus`** (формат 0.0.4).

## Включение эндпоинта

Эндпоинт поднимается только при заданном `NGINR_METRICS_LISTEN`:

```sh
NGINR_METRICS_LISTEN=127.0.0.1:9100 \
NGINR_METRICS_TOKEN='<секрет>' \
./nginr config.example.conf
```

| Переменная | Назначение |
| --- | --- |
| `NGINR_METRICS_LISTEN` | Адрес HTTP-эндпоинта, например `127.0.0.1:9100`. Не задан/пуст — эндпоинт выключен. |
| `NGINR_METRICS_TOKEN` | Необязательный bearer-токен. Пустой = токена нет. Заданный токен — 16..4096 видимых ASCII-символов без пробелов. |
| `NGINR_METRICS_INTERVAL_MS` | Независимый периодический JSON-снимок в журнал, 1000..600000 мс; по умолчанию выключен. |

Правила доступа (одинаковы для `/metrics` и `/metrics/prometheus`):

- без токена эндпоинт разрешён только на loopback-адресах (`127.0.0.0/8`, `::1`);
- не-loopback без `NGINR_METRICS_TOKEN` → ошибка в журнал, эндпоинт не стартует,
  основной сервер продолжает работу;
- с токеном — любой адрес из `NGINR_METRICS_LISTEN`;
- токен должен состоять из видимых ASCII-символов без пробелов, длиной от 16 до 4096;
- токен никогда не пишется в журнал и не возвращается в ошибках.

Эндпоинт — простой HTTP/1.1 без TLS: для не-loopback используйте доверенный
контур (VPN, private network) или TLS-терминацию перед ним. Bearer-токен
передаётся в заголовке `Authorization: Bearer <token>`; при `GET /healthz`
токен не нужен.

```sh
# Проверка живости (публичная)
curl -fsS http://127.0.0.1:9100/healthz

# JSON-снимок (как в журнале)
curl -fsS -H "Authorization: Bearer $NGINR_METRICS_TOKEN" \
  http://127.0.0.1:9100/metrics

# Prometheus text exposition 0.0.4
curl -fsS -H "Authorization: Bearer $NGINR_METRICS_TOKEN" \
  http://127.0.0.1:9100/metrics/prometheus
```

Ответ `/metrics/prometheus` имеет
`Content-Type: text/plain; version=0.0.4; charset=utf-8`,
`Cache-Control: no-store` и заканчивается переводом строки. Без токена или с
неверным токеном возвращается `401 Unauthorized` с `WWW-Authenticate: Bearer`.
`HEAD` поддерживается для обоих эндпоинтов. Другие пути — `404`, другие
методы — `405`; соединение закрывается после одного ответа.

## Настройка Prometheus

Скопируйте `prometheus.yml` и `alerts.yml` в каталог Prometheus (или укажите
пути при запуске). В `prometheus.yml`:

- `metrics_path: /metrics/prometheus`;
- `bearer_token: REPLACE_WITH_NGINR_METRICS_TOKEN` замените на реальный токен
  либо используйте `bearer_token_file` с файлом вне репозитория;
- `targets` замените на адрес из `NGINR_METRICS_LISTEN` (для loopback —
  `127.0.0.1:9100`);
- `rule_files` содержит `alerts.yml`; при запуске из другого каталога путь
  может понадобиться сделать абсолютным.

Реальные токены в репозиторий не коммитить. Проверка (если установлены
инструменты Prometheus):

```sh
promtool check config configs/monitoring/prometheus.yml
promtool check rules configs/monitoring/alerts.yml
```

## Имена метрик

Все значения — счётчики/gauges/гистограммы процесса nginr. Имена метрик
статичны и соответствуют `^[a-z][a-z0-9_]*$`. Значения label экранируются по
правилам текстового формата Prometheus (`\`, `"`, перевод строки).

### HTTP (без labels, кроме responses)

| Метрика | Тип | Смысл |
| --- | --- | --- |
| `nginr_http_requests_total` | counter | Принятые в обработку HTTP-запросы (`Live.requests`). |
| `nginr_http_accepts_total` | counter | Принятые соединения (`Live.accepts`). |
| `nginr_http_handled_total` | counter | Соединения, взятые в работу (`Live.handled`). |
| `nginr_http_active` | gauge | Активные соединения сейчас (`Live.active`). |
| `nginr_http_responses_total{class="1xx"}` … `class="5xx"`, `class="other"` | counter | Финальные HTTP-ответы по классам статуса (`Live.responses_*`). |

### Кэш (label `cache_zone`)

Одна серия на уникальную `CacheZone`; значение label — имя зоны из
`keys_zone` конфига (без путей и ключей кэша). Конфигурационный парсер
отклоняет повторяющиеся имена зон, поэтому серии с одинаковым `cache_zone`
не дублируются.

| Метрика | Тип |
| --- | --- |
| `nginr_cache_hot_hits_total` | counter |
| `nginr_cache_disk_hits_total` | counter |
| `nginr_cache_hot_inserted_total` | counter |
| `nginr_cache_hot_evicted_total` | counter |
| `nginr_cache_hot_replaced_total` | counter |
| `nginr_cache_hot_expired_total` | counter |
| `nginr_cache_hot_bytes` | gauge |
| `nginr_cache_hot_entries` | gauge |
| `nginr_cache_hot_budget` | gauge |
| `nginr_cache_hot_max_entry` | gauge |

### gRPC-пулы (label `pool`)

`pool` — индекс элемента в массиве `grpc_pools` JSON-снимка (`0`, `1`, …).
Адреса апстримов и их число как label не выводятся; число адресов есть в
gauge `nginr_grpc_pool_addrs`.

| Метрика | Тип | Поле `PoolSnapshot` / снимка |
| --- | --- | --- |
| `nginr_grpc_pool_opens_total` | counter | `opens` |
| `nginr_grpc_pool_reuses_total` | counter | `reuses` |
| `nginr_grpc_pool_evictions_total` | counter | `evictions` |
| `nginr_grpc_pool_evicted_stale_total` | counter | `evicted_stale` |
| `nginr_grpc_pool_idle_expired_total` | counter | `idle_expired` |
| `nginr_grpc_pool_idle_closed_total` | counter | `idle_closed` |
| `nginr_grpc_pool_attempts_total` | counter | `attempts_total` |
| `nginr_grpc_pool_retries_total` | counter | `retries_total` |
| `nginr_grpc_pool_connect_failures_total` | counter | `connect_failures` |
| `nginr_grpc_pool_connect_timeouts_total` | counter | `connect_timeouts` |
| `nginr_grpc_pool_send_failures_total` | counter | `send_failures` |
| `nginr_grpc_pool_send_timeouts_total` | counter | `send_timeouts` |
| `nginr_grpc_pool_responses_total` | counter | `responses_total` |
| `nginr_grpc_pool_connect_micros_total` | counter | `connect_micros_total` |
| `nginr_grpc_pool_connect_count_total` | counter | `connect_count` |
| `nginr_grpc_pool_headers_micros_total` | counter | `headers_micros_total` |
| `nginr_grpc_pool_headers_count_total` | counter | `headers_count` |
| `nginr_grpc_pool_addrs` | gauge | `addrs` |

### Proxy-локации (label `proxy`)

`proxy` — индекс элемента в массиве `proxy_upstreams` JSON-снимка (`0`, `1`,
…). Адреса апстримов не выводятся.

| Метрика | Тип | Поле `ProxyProgressSnapshot` |
| --- | --- | --- |
| `nginr_proxy_requests_total` | counter | `requests_total` |
| `nginr_proxy_attempts_total` | counter | `attempts_total` |
| `nginr_proxy_retries_total` | counter | `retries_total` |
| `nginr_proxy_connect_failures_total` | counter | `connect_failures` |
| `nginr_proxy_connect_timeouts_total` | counter | `connect_timeouts` |
| `nginr_proxy_send_failures_total` | counter | `send_failures` |
| `nginr_proxy_send_timeouts_total` | counter | `send_timeouts` |
| `nginr_proxy_responses_total` | counter | `responses_total` |
| `nginr_proxy_connect_micros_total` | counter | `connect_micros_total` |
| `nginr_proxy_connect_count_total` | counter | `connect_count` |
| `nginr_proxy_headers_micros_total` | counter | `headers_micros_total` |
| `nginr_proxy_headers_count_total` | counter | `headers_count` |

### Трассировка (из `trace::stats()`)

| Метрика | Тип | Поле |
| --- | --- | --- |
| `nginr_trace_enabled` | gauge (0/1) | `enabled` |
| `nginr_trace_enqueued_traces` | counter | `enqueued_traces` |
| `nginr_trace_exported_traces` | counter | `exported_traces` |
| `nginr_trace_dropped_traces` | counter | `dropped_traces` |
| `nginr_trace_failed_exports` | counter | `failed_exports` |
| `nginr_trace_export_retries_total` | counter | `export_retries` |
| `nginr_trace_export_retry_exhausted_total` | counter | `export_retry_exhausted` |
| `nginr_trace_dropped_spans` | counter | `dropped_spans` |
| `nginr_trace_exported_spans` | counter | `exported_spans` |
| `nginr_trace_queue_depth` | gauge | `queued_traces` |
| `nginr_trace_queue_spans` | gauge | `queued_spans` |
| `nginr_trace_queue_high_water` | gauge | `queue_high_water` |
| `nginr_trace_queue_spans_high_water` | gauge | `queued_spans_high_water` |
| `nginr_trace_max_batch_spans` | gauge | `max_batch_spans` |
| `nginr_trace_batch_spans_last` | gauge | `batch_spans_last` |
| `nginr_trace_batches_total` | counter | `batches` |
| `nginr_trace_batch_spans_total` | counter | `batch_spans_total` |
| `nginr_trace_batch_flushes_total{reason="size\|interval\|shutdown"}` | counter | `batches_size`, `batches_interval`, `batches_shutdown` |

`queued_*` — только `mpsc` (не pending worker), уменьшается на `recv` и сбрасывается на выходе, high-water сохраняется. `batches*` считает непустые попытки сброса, включая failed/internal; трейс больше `NGINR_TRACE_BATCH_SPANS` не дробится, поэтому `max_batch_spans` может превысить лимит. Env: `NGINR_TRACE_BATCH_SPANS` default 64 (clamp 1…256), `NGINR_TRACE_BATCH_INTERVAL_MS` default 100 (clamp 10…60000); invalid/empty отключает tracing. `export_retries` — число retry-попыток, `export_retry_exhausted` — исчерпание лимита; `failed_exports` растёт один раз на батч. `NGINR_TRACE_EXPORT_RETRIES` default 0 (clamp 0…10), `NGINR_TRACE_EXPORT_BACKOFF_MS` default 100 (clamp 1…60000, exponential cap60s), `NGINR_TRACE_CA_CERTIFICATE` — PEM-путь custom CA (заменяет webpki-roots; invalid → tracing off). Старые trace-метрики сохранены.

### Гистограммы

15 семейств с префиксом `nginr_` (имена совпадают с ключами объекта
`histograms` JSON-снимка):

```text
nginr_http_request_duration_ms
nginr_http_request_duration_ms_1xx
nginr_http_request_duration_ms_2xx
nginr_http_request_duration_ms_3xx
nginr_http_request_duration_ms_4xx
nginr_http_request_duration_ms_5xx
nginr_http_request_duration_ms_other
nginr_proxy_connect_duration_ms
nginr_proxy_headers_duration_ms
nginr_proxy_body_duration_ms
nginr_grpc_connect_duration_ms
nginr_grpc_headers_duration_ms
nginr_grpc_body_duration_ms
nginr_cache_lookup_duration_ms
nginr_cache_store_duration_ms
```

Для каждого имени `<name>` отдаются:

- `nginr_<name>_bucket{le="1"}`, `le="2"`, `le="5"`, `le="10"`, `le="25"`,
  `le="50"`, `le="100"`, `le="250"`, `le="500"`, `le="1000"`, `le="2500"`,
  `le="5000"`, `le="10000"`, `le="30000"`, `le="60000"`, `le="+Inf"` —
  **кумулятивные** счётчики наблюдений `<= le`;
- `nginr_<name>_sum` — сумма наблюдений в миллисекундах;
- `nginr_<name>_count` — число наблюдений;
- `nginr_<name>_p50`, `nginr_<name>_p95`, `nginr_<name>_p99` — gauge с
  приближённой верхней границей перцентиля в миллисекундах (верхняя граница
  корзины; для `+Inf` — максимум наблюдений; `NaN`, если наблюдений нет).

Гистограммы — общепроцессные агрегаты без labels. Доли миллисекунды
отбрасываются; снимок неатомарный. Для точных перцентилей используйте
`histogram_quantile` по `_bucket`.

## Правила алертов

`alerts.yml` содержит примеры (все с `severity: warning`):

| Alert | Условие | `for` |
| --- | --- | --- |
| `NginrTraceDroppedTraces` | `increase(nginr_trace_dropped_traces[5m]) > 0` | — |
| `NginrTraceFailedExports` | `increase(nginr_trace_failed_exports[5m]) > 0` | — |
| `NginrHttp5xxRatioHigh` | доля `nginr_http_responses_total{class="5xx"}` выше 5% за 5m | 10m |
| `NginrHttpP95High` | `histogram_quantile(0.95, … nginr_http_request_duration_ms_bucket …)` выше 500 мс | 10m |
| `NginrHttpGoodputLow` | доля ответов 2xx/3xx среди всех ниже 95% при наличии трафика | 10m |
| `NginrMetricsTargetDown` | `up{job="nginr"} == 0` | 5m |

Пороги и `for` — отправная точка; подберите их под свой трафик и SLA.
`job="nginr"` в `NginrMetricsTargetDown` соответствует `job_name` из
примерного `prometheus.yml`.

## Примеры запросов для Grafana

```promql
# RPS по всем запросам
sum(rate(nginr_http_requests_total[1m]))

# Доля 5xx
sum(rate(nginr_http_responses_total{class="5xx"}[5m]))
/
sum(rate(nginr_http_responses_total[5m]))

# p50 / p95 / p99 длительности HTTP-запросов, мс
histogram_quantile(0.50, sum by (le) (rate(nginr_http_request_duration_ms_bucket[5m])))
histogram_quantile(0.95, sum by (le) (rate(nginr_http_request_duration_ms_bucket[5m])))
histogram_quantile(0.99, sum by (le) (rate(nginr_http_request_duration_ms_bucket[5m])))

# Приближённые gauge-перцентили (если не нужен histogram_quantile)
max by (instance) (nginr_http_request_duration_ms_p95)

# Фазы proxy: p95 TTFB (headers) и тела, мс
histogram_quantile(0.95, sum by (le) (rate(nginr_proxy_headers_duration_ms_bucket[5m])))
histogram_quantile(0.95, sum by (le) (rate(nginr_proxy_body_duration_ms_bucket[5m])))

# Фазы gRPC: p95 connect / headers / body, мс
histogram_quantile(0.95, sum by (le) (rate(nginr_grpc_connect_duration_ms_bucket[5m])))
histogram_quantile(0.95, sum by (le) (rate(nginr_grpc_headers_duration_ms_bucket[5m])))
histogram_quantile(0.95, sum by (le) (rate(nginr_grpc_body_duration_ms_bucket[5m])))

# Доля переиспользования gRPC-соединений
sum(rate(nginr_grpc_pool_reuses_total[5m]))
/
clamp_min(sum(rate(nginr_grpc_pool_reuses_total[5m])) + sum(rate(nginr_grpc_pool_opens_total[5m])), 1)

# Кэш: горячие/дисковые попадания по зонам
sum by (cache_zone) (rate(nginr_cache_hot_hits_total[5m]))
sum by (cache_zone) (rate(nginr_cache_disk_hits_total[5m]))

# Трассировка: потери и ошибки экспорта
increase(nginr_trace_dropped_traces[5m])
increase(nginr_trace_failed_exports[5m])
```

## Замечания

- Запросы к самому эндпоинту метрик (отдельный listener) не входят в
  `nginr_http_*` и HTTP-гистограммы — это трафик мониторинга, а не
  обслуживаемых nginx-локаций.
- Поля `*_micros_total` и `*_count_total` — прежние суммы микросекунд и числа
  измерений из JSON-снимка; среднее = `*_micros_total / *_count_total`.
- Эндпоинт не является nginx-директивой и не меняет публичный API.
- Значения `pool`/`proxy`/`cache_zone` не содержат адресов, ключей кэша,
  заголовков и пользовательских данных; имена `cache_zone` берутся из
  конфигурации.
