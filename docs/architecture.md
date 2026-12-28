# Техническое описание

Пользовательский запуск и примеры конфигурации: [user.md](user.md). Синтаксис директив: [directives/README.md](directives/README.md). Поведение каждого модуля: [components/_index.md](components/_index.md).

Своего разбора кадров HTTP, HTTP/2, HPACK и QUIC нет. HTTP/1 и HTTP/2 берёт hyper, HTTP/3 — h3 поверх quinn. TLS берёт rustls. Своими остаются конфиг, приём соединений, маршрут, лимиты и протоколы апстрима.

## Запуск

```mermaid
flowchart TD
  args["один аргумент: путь конфига"] --> load["config::load"]
  load --> bind["Server::bind"]
  bind --> serve["Server::serve"]
  serve --> acme["acme::maintain на каждый заказ"]
  serve --> accept["accept, затем разрешение"]
  accept --> h1["http::serve_connection"]
  accept --> h2["http::serve_h2"]
  serve --> udp["UDP, если listen quic, ssl и http3 on"]
  udp --> h3["http::serve_h3"]
  serve --> stream["stream, если есть блок stream"]
  stream --> tcp["stream::drive: TCP и unix"]
  stream --> sudp["stream::run_udp"]
  serve --> mail["mail, если есть блок mail"]
  mail --> mdrive["mail::drive: логин, затем склейка"]
```

`main` поднимает журнал `tracing` в stdout и ждёт Ctrl+C, на Unix ещё SIGTERM. На Unix SIGHUP перечитывает тот же файл конфигурации. На Windows процесс при старте создаёт именованное событие из пути конфига; `nginr -s reload <конфиг>` открывает это событие и вызывает тот же `reload_path`. Живые клиентские соединения держат снимок конфигурации с момента accept. Новые соединения берут уже применённый конфиг. Ошибка разбора и ошибка `bind` при старте заканчиваются кодом 1. Ошибка reload оставляет прежние двери. Сокет принимается, затем берётся разрешение из потолка `worker_processes * worker_connections`.

CLI разбирает аргументы в `src/cli.rs`: запуск, `--test`, `-s reload`, `--print-default-config`, `--help`, `--version`. Ошибка аргументов — код 2, ошибка конфигурации или запуска — код 1. `--test` только загружает конфигурацию и может открыть указанные журналы. `-s reload` на Windows не поднимает сервер: команда только будит уже запущенный процесс.

## Запрос

```mermaid
flowchart TD
  conn["соединение"] --> acme{"путь проверки ACME"}
  acme -->|токен открыт| challenge["тело проверки"]
  acme -->|нет| site["сайт по Host"]
  site --> access["доступ и real_ip"]
  access --> vars["переменные и rewrite"]
  vars --> branch{"один путь location"}
  branch --> files["файл в root или alias"]
  branch --> proxy["proxy::forward HTTP/1"]
  branch --> grpc["grpc::forward HTTP/2"]
  branch --> apps["apps::forward или connect"]
  files --> polish["reply::polish: тело, gzip, скорость"]
  proxy --> polish
  grpc --> polish
  apps --> polish
  polish --> client["байты клиенту"]
```

Проверка ACME отвечает до выбора сайта. URI после percent-decode нормализует `.` и `..` до выбора сайта и `location`. У `location` один обработчик: файлы, прокси, gRPC или приложение. В ветке файла до чтения проверяются Referer и подписанная ссылка. При `disable_symlinks off` файл открывается как в nginx, symlink может вести наружу из корня. При `on` симлинк наружу не отдаётся. Короткий файл уходит одним куском, длинный — потоком. Мелкий файл после первого чтения остаётся в кэше процесса. По умолчанию сверка inode и mtime идёт не чаще чем раз в 500 мс; `small_file_cache_valid off` сверяет каждый запрос. Попадание отдаёт сохранённое тело с готовыми заголовками. `sendfile on` на HTTP/1 без TLS отдаёт файл длиннее 64 КиБ ядерным sendfile или TransmitFile кусками не больше `sendfile_max_chunk`. `CONNECT` открывает канал только к апстриму `proxy_pass`.

Блок `stream` слушает отдельно и передаёт байты без разбора HTTP. Блок `mail` читает один логин, спрашивает `auth_http` и склеивает байты с почтовым сервером.

## Разбор конфигурации

```mermaid
flowchart TD
  text["текст конфигурации и include"] --> name{"имя известно"}
  name -->|нет| unknown["неизвестная директива, выход 1"]
  name -->|да| impl{"директива nginx есть у nginr"}
  impl -->|нет| missing["есть в nginx, у нас пока нет, выход 1"]
  impl -->|да| block{"блок подходит"}
  block -->|нет| misplaced["директива не в этом блоке"]
  block -->|да| draft["черновик http, server, location"]
  draft --> ready{"значение допустимо"}
  ready -->|нет| invalid["ошибка с файлом и строкой"]
  ready -->|да| cfg["Config"]
```

Дочерний блок копирует черновик родителя. Свой список заголовков `location` заменяет родительский.

## Модули

| Модуль | Файл | Вход | Выход |
|---|---|---|---|
| запуск | `src/main.rs` | путь конфига, сигнал | код процесса, журнал |
| CLI | `src/cli.rs` | argv | действие, справка, пример конфига |
| конфиг | `src/config/`, `src/nginx_conf/` | текст конфигурации | `Config` или ошибка |
| приём | `src/server/` | `Config`, сигнал, reload | сокет в HTTP |
| запрос | `src/http/` | сокет | ответ |
| дополнения | `src/extra/` | каталог, Referer, ссылка, кука, WebDAV, FLV, MP4, картинка, XSLT, GeoIP | файл, список, преобразованный ответ |
| ответ | `src/reply/` | ответ | gzip, диапазон, скорость |
| прокси | `src/proxy/` | запрос | ответ апстрима, кэш, зеркало |
| gRPC | `src/grpc/` | запрос | ответ HTTP/2 |
| приложения | `src/apps/` | запрос | FastCGI, SCGI, uwsgi, memcached, CONNECT |
| поток | `src/stream/` | сокет `stream` | байты TCP, одна UDP-ассоциация |
| почта | `src/mail/` | сокет `mail` | один логин, затем байты TCP |
| TLS | `src/tls/` | сертификаты | серверный и клиентский TLS |
| ACME | `src/acme/` | заказ | сертификат, токен на время заказа |
| DNS | `src/dns/` | имя и `resolver` | адреса |
| доступ | `src/access.rs` | адрес и заголовки | пуск или отказ |
| переменные | `src/vars/` | шаблон и запрос | строка, rewrite или строка журнала |
| метрики | `src/metrics/` | счётчики | JSON, Prometheus, `/healthz` |
| трассировка | `src/trace/` | `NGINR_TRACE_*`, `traceparent` | спаны и экспорт OTLP |

## Функции

### Конфиг

| Функция | Что делает |
|---|---|
| `load` | читает файл конфигурации и возвращает `Config` |
| `Config` | адреса, лимиты, сайты, TLS, заказы ACME |
| `Location` | файлы, прокси, gRPC или приложение |
| `ConfigError` | текст ошибки для stderr |

### Приём

| Функция | Что делает |
|---|---|
| `Server::bind` | слушает каждый адрес конфигурации |
| `Server::serve` | принимает соединения и ведёт ACME |
| `Server::reload` | применяет новую конфигурацию и оставляет живые клиентские сессии |
| `Server::reload_path` | читает тот же файл конфигурации и вызывает `reload` |
| `Server::local_addrs` | адреса HTTP, stream и mail вместе |
| `Server::active` | число занятых соединений |

### Запрос

| Функция | Что делает |
|---|---|
| `serve_connection` | одно соединение HTTP/1 |
| `serve_h2` | одно соединение HTTP/2 |
| `serve_h3` | одно соединение HTTP/3 |
| `select_location` | точное имя, самый длинный префикс, затем регулярное выражение |

### Дополнения

| Функция | Что делает |
|---|---|
| `static_answer` | Referer, ссылка, затем файл, список или случайный файл |
| `autoindex` | список каталога |
| `stub_body` | счётчики `stub_status` |
| `filter_image` | поворот, размер или обрезка JPEG, PNG, GIF, WebP |
| `transform_xml` | XSLT без внешней сущности и без сети |

### Ответ клиенту

| Функция | Что делает |
|---|---|
| `polish` | `expires`, `add_header`, `gunzip`, правка тела, gzip, скорость |
| `classify_range` | диапазон байт или 416 |
| `accepts_gzip` | клиент принимает gzip |

### Прокси

| Функция | Что делает |
|---|---|
| `forward` | запрос на апстрим HTTP/1, с кэшем и зеркалом |
| `Group::live_addrs` | живые адреса группы |
| `default_cache_key` | ключ кэша по умолчанию |

`proxy_pass https://` проверяет сертификат апстрима. По умолчанию `proxy_ssl_verify on`. Ошибка TLS даёт 502, таймаут — 504.

### gRPC

| Функция | Что делает |
|---|---|
| `open` | клиент HTTP/2; для `grpcs` нужен доверенный сертификат |
| `forward` | один запрос, повтор только до начала ответа |

### Приложения

| Функция | Что делает |
|---|---|
| `open` | FastCGI, SCGI, uwsgi или memcached |
| `forward` | один запрос выбранного протокола |
| `connect` | канал `CONNECT` к апстриму `proxy_pass` |

### Поток

| Функция | Что делает |
|---|---|
| `bind_doors` | слушает адреса потока |
| `drive` | TCP в обе стороны |
| `run_udp` | одна датаграмма клиента на один апстрим |

### Почта

| Функция | Что делает |
|---|---|
| `bind_doors` | слушает адреса почты |
| `drive` | приветствие, логин, проверка `auth_http`, склейка байт |

### TLS

| Функция | Что делает |
|---|---|
| `build` | серверный rustls с сертификатом из файла |
| `build_waiting` | те же настройки со слотами под ACME |
| `TlsClientProfile` | клиентский профиль HTTPS к апстриму |

### ACME

| Функция | Что делает |
|---|---|
| `maintain` | выпускает и обновляет сертификат |
| `challenge` | тело проверки HTTP-01 или TLS-ALPN-01 |
| `serve_dns` | UDP TXT `_acme-challenge.<имя>` на время заказа DNS-01 |

### DNS

| Функция | Что делает |
|---|---|
| `Resolver::resolve` | имя в список адресов с кэшем TTL |

Без `resolver` имя апстрима разрешается при загрузке конфигурации. С `resolver` имя `proxy_pass` разрешается во время запроса.

### Доступ

| Функция | Что делает |
|---|---|
| `client_ip` | адрес клиента с учётом доверенного соседа |
| `rules_allow` | первое совпадение `allow` или `deny` |
| `basic_ok` | проверка Basic по файлу хэшей |
| `acquire_conn` | слот лимита соединений |
| `charge_req` | лимит частоты |

### Переменные

| Функция | Что делает |
|---|---|
| `parse_template` | разбирает `$имя`; неизвестное имя — ошибка |
| `run_ops` | `set`, `rewrite`, `return`, `if` |
| `Req::expand` | подставляет шаблон |

### Журналы

`log_format` и `access_log` пишут строку после тела ответа. `error_log` дублирует события процесса не ниже заданного уровня. Тело запроса в журнал не попадает.

### Трассировка и метрики

Трассировка выключена, пока `NGINR_TRACE_SAMPLE_PERCENT` равен 0. Входящий `traceparent` с `sampled=1` локальную выборку не обходит. OpenTelemetry пишет в `http.target` только путь. Метрики доступны в журнале по `NGINR_METRICS_INTERVAL_MS` или по HTTP, если задан `NGINR_METRICS_LISTEN`. `GET /healthz` отвечает `ok`. Заданный `NGINR_METRICS_TOKEN` короче 16 символов отвергается.
