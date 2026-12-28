# Сравнение с nginx

`nginr` — отдельный сервер. Эта страница сравнивает функции nginx: что реализовано полностью, что частично и что не реализовано. Поведение модулей описано в [руководстве](user.md) и на [страницах модулей](components/_index.md). Синтаксис принимаемых директив — в [справочнике](directives/README.md).

Статусы:

- **полностью** — функция работает в объёме открытого nginx для обычной конфигурации;
- **частично** — функция есть, но набор директив, форм или поведение уже;
- **не реализовано** — директива nginx отвергается с текстом «есть в nginx, у нас пока нет», неизвестное имя отвергается как неизвестная директива, запуск останавливается.

Коммерческий контур NGINX Plus в сравнение открытых функций не входит и перечислен отдельно как нереализованный.

## Процесс и конфигурация

| Функция | Статус | Что есть в `nginr` |
|---|---|---|
| Текстовая конфигурация: директивы, блоки, `include` | частично | Неизвестная директива останавливает запуск. Директива nginx, которой пока нет, тоже останавливает запуск с файлом, строкой и текстом «есть в nginx, у нас пока нет». |
| `events`, `worker_connections`, `worker_shutdown_timeout` | полностью | Потолок соединений одного цикла accept и ожидание остановки. |
| `worker_processes` | частично | Число циклов accept внутри одного процесса. `auto` берёт число ядер. Отдельных процессов, `daemon`, `user` и `master_process` нет. |
| `pid` | полностью | Файл с PID пишется после bind и удаляется при остановке. |
| `sendfile`, `aio`, `directio`, размеры внутренних буферов | частично | `sendfile on` отдаёт файл по HTTP/1 без TLS кусками `sendfile_max_chunk`. HTTPS, HTTP/2 и HTTP/3 читают файл. `tcp_nopush` и `tcp_nodelay` принимаются и поведение не меняют. `aio` и `directio` есть в nginx, у нас пока нет. |
| Perl, njs, `js_*`, `load_module` | не реализовано | Чужой рантайм и динамические модули не принимаются. |

## HTTP

| Функция | Статус | Что есть в `nginr` |
|---|---|---|
| `listen`, `server_name`, `location`, `root`, `alias`, `index`, `try_files` | частично | Виртуальные хосты, поиск файла, запасной код или URI. У HTTP `listen` принимаются `backlog`, `ipv6only`, `reuseport`, `rcvbuf`, `sndbuf` и `so_keepalive`. |
| `small_file_cache_valid` | только nginr | Окно сверки кэша мелкого файла. По умолчанию `500ms`; `off` сверяет каждый запрос. В nginx такой директивы нет. |
| Лимиты тела, заголовка, скорости и таймауты клиента | полностью | Превышение тела — 413. |
| `error_page`, `return`, `rewrite`, `if` | частично | В теле `if` допустимы `set`, `rewrite`, `return` и `break`. |
| HTTP/2 | частично | Включается `http2 on`. `http2_push` принимается только как `off`. |
| HTTP/3 | полностью | `listen ... quic`, `ssl` и `http3 on` вместе. |
| Каталог, случайный файл, `empty_gif`, браузер, Referer | полностью | `autoindex`, `random_index`, `valid_referers`. |
| WebDAV | полностью | PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND. Depth infinity — 403. |
| `userid` | частично | `on`, `v1`, `off`, `log`, `userid_flags`, `userid_mark` и `userid_p3p`. `$uid_got` и `$uid_set` раскрываются. `$uid_reset` и `userid_flags` `samesite=` есть в nginx, у нас пока нет. |
| `stub_status` | полностью | Живые Active connections, accepts, handled, requests, Reading, Writing и Waiting. |
| Переменные из JSON тела запроса | не реализовано | Поле JSON из тела не читается. |

## Прокси и апстримы

| Функция | Статус | Что есть в `nginr` |
|---|---|---|
| HTTP `proxy_pass`, заголовки, таймауты, повтор | полностью | HTTP/1 к апстриму, HTTPS с проверкой сертификата по умолчанию. |
| FastCGI, SCGI, uwsgi, memcached | полностью | Один pass на `location`. У memcached только GET. |
| gRPC | полностью | `grpc_pass` по HTTP/2, в том числе после HTTP/3 клиента. |
| `CONNECT` | полностью | Туннель к апстриму `proxy_pass`. |
| Кэш ответа proxy, FastCGI, SCGI, uwsgi | частично | Зона, срок, lock, stale, bypass, revalidate. Purge есть в nginx, у нас пока нет. Кэша memcached нет. |
| Зеркало и `slice` | полностью | Зеркало не задерживает ответ. `slice` режет только GET. |
| Группа `upstream`: вес, `max_fails`, `hash`, `ip_hash`, `least_conn`, `random`, keepalive | полностью | Пассивное отключение после серии ошибок. |
| `least_time`, `sticky cookie`, `sticky route` | полностью | `sticky learn` есть в nginx, у нас пока нет. |
| Активный `health_check`, очередь апстрима | не реализовано | Живость проверяется только по ошибкам запросов. |
| DNS `resolver`, `resolve`, SRV | частично | HTTP `upstream` и `auth_http`. В `stream` и у `grpc_pass` имя разрешается при загрузке. |

## TLS и сертификаты

| Функция | Статус | Что есть в `nginr` |
|---|---|---|
| Серверный TLS 1.2 и 1.3, SNI, клиентский сертификат | полностью | Ниже TLS 1.2 конфигурация отвергается. |
| Сессии, stapling, клиентский OCSP | полностью | HTTP и stream. В `mail` stapling и OCSP не принимаются. |
| `ssl_ciphers`, `ssl_session_cache` | частично | Набор rustls, не полный профиль OpenSSL. |
| `ssl_dhparam`, `ssl_verify_depth`, `ssl_password_file` | не реализовано | Эти директивы не принимаются. |
| ACME HTTP-01, TLS-ALPN-01, DNS-01 | частично | DNS-01 отвечает UDP TXT. `state_path off` держит аккаунт и сертификат только в памяти. API DNS-провайдеров нет. |

## Доступ, переменные, ответ

| Функция | Статус | Что есть в `nginr` |
|---|---|---|
| `allow`/`deny`, Basic, `auth_request`, realip, PROXY protocol | полностью | Basic: `{SHA}`, `{SSHA}`, `$apr1$`, bcrypt. |
| `limit_conn`, `limit_req` | полностью | Несколько зон, `burst`, `nodelay`, dry-run. |
| Подписанная ссылка | полностью | `secure_link`, `secure_link_md5`, `secure_link_secret`. |
| `map`, `geo`, `split_clients`, `set` | частично | HTTP и stream. У HTTP `geo` есть `proxy`, `proxy_recursive` и `delete`. В stream `geo` принимает `delete`; `proxy` не принимается. |
| GeoIP MMDB | полностью | HTTP и stream: country, city, org. HTTP отдаёт код и имя страны, поля города и `$geoip_org`. Старый `.dat` не читается. Stream `geoip_proxy` есть в nginx, у нас пока нет. |
| gzip, `gzip_static`, `gunzip` | полностью | Сжатие ответа и готовый `.gz`. |
| `sub_filter`, addition, charset | частично | Правка и перекодировка буферизованного тела. В URI вставки принимаются переменные запроса. |
| SSI | частично | `echo`, `set`, `if`, `config`, `block`, `include`, `ssi_silent_errors`, `ssi_last_modified`, `ssi_min_file_chunk`. Оболочки и Perl нет. |
| XSLT, image filter, FLV, MP4 | полностью | Картинки сохраняют исходный формат. `mp4_limit_rate` ограничивает ответ `mp4` с `start=`. `mp4_buffer_size` и `mp4_max_buffer_size` задают окно разбора `moov`. |
| Brotli, zstd | не реализовано | Эти сжатия не принимаются. |

## Поток, почта, журналы

| Функция | Статус | Что есть в `nginr` |
|---|---|---|
| TCP/UDP proxy, `ssl_preread`, `return`, PROXY, доступ | частично | После первого байта повтора нет. UDP держит не больше 256 привязок на worker. `proxy_requests 0` закрывает привязку после 256 датаграмм клиента. `proxy_timeout 0` на UDP закрывает простой через 60 с. |
| Stream `pass` на другой слушатель | не реализовано | Нужны `proxy_pass` или `return`. |
| IMAP, POP3, SMTP, STARTTLS, `auth_http` | полностью | Почта не хранится: после логина байты склеиваются с ящиком. |
| Почтовый `listen unix:` | частично | Unix принимается без `ssl`. На Windows обращение во время работы даёт ошибку. |
| `access_log`, `error_log`, `log_format`, syslog | полностью | Тело запроса в журнал не пишется. |
| OpenTelemetry | полностью | Директивы `otel_*` и переменные трассировки. |
| Встроенные метрики `/metrics` | полностью | Это свой эндпоинт `nginr`, не директива nginx. |

## Не реализовано из Plus и соседних продуктов

JWT, OIDC, API статуса, HLS, HDS, keyval, session log, MQTT preread/filter, `ngx_mgmt_module`, очередь апстрима, активный health-check Plus и синхронизация зон между узлами не принимаются.
