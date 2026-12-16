# Техническое описание

Пользовательский запуск и список возможностей: [user.md](user.md). Поведение каждого модуля: [components/_index.md](components/_index.md). Имена, куда добавлять директиву: [wiring.md](wiring.md).

Актуальное состояние, итоги оптимизаций и ограничения — в [optimization-log.md](optimization-log.md); текущая очередь — в [plan.md](../plan.md). Ниже — общая схема; оптимизации итераций 1–8 (пул gRPC, горячий RAM-кэш, `FileChunks`, периодические метрики), трассировка TRACE-001 (`src/trace/`), гистограммы (`src/hist.rs`) и HTTP-эндпоинт метрик добавляют детали, не меняя маршрут запроса.

Своего разбора кадров HTTP, HTTP/2, HPACK и QUIC нет. HTTP/1 и HTTP/2 берёт hyper, HTTP/3 — h3 поверх quinn. TLS берёт rustls. Своими остаются конфиг, приём соединений, маршрут, лимиты и протоколы апстрима.

## Запуск

```mermaid
flowchart TD
  args["один аргумент: путь конфига"] --> load["config::load"]
  load --> bind["Server::bind"]
  bind --> serve["Server::serve"]
  serve --> acme["acme::maintain на каждый заказ"]
  serve --> accept["разрешение, затем accept"]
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

`main` поднимает журнал `tracing` в stdout и ждёт Ctrl+C, на Unix ещё SIGTERM. Ошибка разбора и ошибка `bind` заканчиваются кодом 1. Разрешение на соединение берётся до `accept`, поэтому лишний сокет не принимается, чтобы тут же его закрыть.

CLI разбирает `src/cli.rs` в `Action` (`Run`, `Test`, `PrintDefaultConfig`, `Help`, `Version`): `nginr [--] config`, `-h/--help`, `-V/--version` (commit из `NGINR_BUILD_COMMIT`, только 7–64 hex), `-t/--test config`, `--print-default-config`; ошибка аргументов — код 2, ошибка конфигурации/запуска — 1. `--test` только загружает конфиг (без runtime/tracing/metrics/bind/sockets; может открыть настроенные логи); runtime и фоновые подсистемы стартуют только для `Run`. Man-страницы — `docs/man/nginr.8` и `docs/man/nginr.5`.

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

Проверка ACME отвечает до редиректа сервера. Дальше у location заполнен один из вариантов: файлы, `proxy`, `grpc`, `app`. В ветке файла до чтения проверяются Referer и подписанная ссылка. Канонический корень запоминается с первого запроса (`cached_root`). Обычный файл внутри него проверяется по компонентам (`resolve_under`), без полного `canonicalize`. Симлинк раскрывается, и цель вне корня не читается. Файл не длиннее 64 КиБ уходит одним куском вместе с заголовками. Длиннее остаётся потоком. Каталог может отдать список или один случайный файл. `stub_status` отдаёт счётчики и файл не читает. `userid on` дописывает куку к ответу файла. `CONNECT` обрабатывается только в ветке прокси и только к его апстриму. Ответ 101 в прокси склеивается через `copy_bidirectional`. Принятый TCP и TCP к апстриму получают `TCP_NODELAY` (`disable_nagle`). Сокет HTTP/1 обёрнут в `LimitedIo`: лимит заголовков, inactivity-дедлайны чтения/записи и vectored write. `poll_write_vectored`/`is_write_vectored` позволяют hyper HTTP/1 использовать Queue/writev (plain TCP и rustls) без промежуточной копии каждого 64-КиБ чанка; `Sleep` для таймеров создаётся лениво только при реальном ожидании, а не на каждом poll. HTTP/2 и HTTP/3 не затронуты, семантика inactivity-таймаутов сохранена.

Блок `stream` в эту схему не входит. Его сервер слушает отдельно и гонит байты в `stream::drive` или `stream::run_udp`. HTTP там не разбирается.

Блок `mail` тоже отдельно. `mail::drive` читает один логин, спрашивает `auth_http` и склеивает байты с почтовым сервером. STARTTLS — рукопожатие rustls на уже принятом сокете.

## Разбор конфига

```mermaid
flowchart TD
  text["текст nginx и include"] --> name{"имя в known_directive"}
  name -->|нет| unknown["неизвестная директива, выход 1"]
  name -->|да| block{"блок подходит"}
  block -->|нет| misplaced["директива не в этом блоке"]
  block -->|да| draft["черновик http, server, location"]
  draft --> ready{"значение в потолке и путь один"}
  ready -->|нет| invalid["ошибка с файлом и строкой"]
  ready -->|да| cfg["Config"]
```

Имя, которое надо отвергнуть фразой «ещё не принимается», тоже стоит в списке известных. Имя буфера, которое должно остаться неизвестным, в список не входит. Дочерний блок копирует черновик родителя. Свой список заголовков location заменяет родительский, а не дописывается к нему молча.

## Модули

| Модуль | Файл | Вход | Выход |
|---|---|---|---|
| запуск | `src/main.rs` | путь конфига, сигнал | код процесса, журнал |
| CLI | `src/cli.rs` | argv | `Action`, `ArgsError`, help/default config |
| конфиг | `src/config/`, `src/nginx_conf.rs` | текст nginx | `Config` или ошибка |
| приём | `src/server/` | `Config`, сигнал | сокет в HTTP |
| запрос | `src/http.rs` | сокет | ответ |
| дополнения | `src/extra/` | каталог, Referer, ссылка, кука, счётчики, WebDAV, FLV, MP4, картинка, XSLT, MaxMind, OpenTelemetry | список, файл, запись в каталог, JPEG, XML, текст статуса или один span |
| ответ | `src/reply/` | ответ и `Reply` | gzip, диапазон, скорость |
| прокси | `src/proxy/` | запрос и `Proxy` | ответ апстрима, кэш, зеркало |
| gRPC | `src/grpc/` | запрос и `Grpc` | ответ HTTP/2 |
| приложения | `src/apps/` | запрос и `App` | FastCGI, SCGI, uwsgi, memcached, CONNECT |
| поток | `src/stream/` | сокет `stream` | байты TCP, одна UDP-ассоциация |
| почта | `src/mail/` | сокет `mail` | один логин, затем байты TCP |
| TLS | `src/tls/` | сертификаты | `ServerConfig` и слоты |
| ACME | `src/acme/` | заказ | сертификат в слотах, токен на время заказа |
| DNS | `src/dns/` | имя и `ResolverConfig` | `Vec<IpAddr>`; DNS-01/02/03 подключены к parser/proxy_pass (upstream hostname пока только startup OS) |
| доступ | `src/access.rs` | адрес и заголовки | пуск или отказ |
| переменные | `src/vars/` | шаблон, запрос, итоговый снимок | строка данных, эффект rewrite или строка access-лога |
| метрики | `src/metrics/` | `Config`, `Live`, счётчики зон и пулов, `hist`, `trace` | JSON-снимок в target `metrics` или HTTP `/metrics`; Prometheus `/metrics/prometheus`; `/healthz` |
| гистограммы | `src/hist.rs` | длительности в мс | снимок корзин и приближённых перцентилей |
| трассировка | `src/trace/` | env `NGINR_TRACE_*`, входящий `traceparent`, события фаз | иерархия спанов, `trace_id`/`span_id` в access log, OTLP/HTTP JSON или protobuf |

Ниже функции, которые вызывает соседний модуль. Разбор каждой директивы остаётся рядом с ней в `nginx_conf.rs` и в этот список не копируется.

## Функции

### Конфиг

| Функция | Что делает |
|---|---|
| `load` | читает файл nginx и возвращает `Config` |
| `parse` | старый разбор TOML для прежних тестов. Новый код вызывает `load` |
| `Config` | адреса, лимиты, сайты, TLS, заказы ACME |
| `Location` | `files`, `proxy`, `grpc` или `app`, плюс ответ, доступ и скрипт переменных |
| `ConfigError` | текст для stderr |

### Приём

| Функция | Что делает |
|---|---|
| `Server::bind` | слушает каждый адрес конфига |
| `Server::serve` | держит число соединений и раздаёт сокеты в HTTP, параллельно ведёт ACME |
| `Server::local_addr` | первый адрес |
| `Server::local_addrs` | все адреса |
| `Server::active` | сколько соединений занято. Тот же атом, что Active connections на `stub_status` |
| `ServeError` | не удалось слушать или принять |

### Запрос

| Функция | Что делает |
|---|---|
| `disable_nagle` | включает `TCP_NODELAY` на принятом сокете и на сокете к апстриму |
| `serve_connection` | одно соединение HTTP/1 |
| `serve_h2` | одно соединение HTTP/2 |
| `serve_h3` | одно соединение HTTP/3: файл, тот же корень, затем `polish` |
| `select_location` | точное имя, самый длинный префикс, затем регулярное выражение |
| `text_response` | короткий ответ с кодом |
| `read_response` | чтение ответа в тесте до конца |
| `LimitedIo` | обёртка сокета HTTP/1: лимит заголовков, inactivity-таймауты чтения/записи, vectored write |

Маршрут внутри файла выбирает ветку файлов, прокси, gRPC или приложений и затем отдаёт ответ в `polish`. Ветка файла зовёт `static_answer`.

ROUTE-01/02: `if` — `=`/`!=` (rhs template vars), `~`/`~*`/`!~`/`!~*`, truthy, `-f`/`-d`/`-e`/`-x` с отрицанием; lhs только `$var`, rhs шаблон; скобки attached/separate; invalid unknown/`-z`/`!`/arity → ConfigError. Truthy empty/"0" false; regex captures `$1..9` в body, `set`/`return` принимают captures, `set` отвергает builtin names; body только `set`/`rewrite`/`return`/`break`, nested if/`add_header`/`root`/`proxy_pass` reject. `$document_root`/`$request_filename` — dynamic builtins after rewrite/hop с root/alias/exact/prefix и traversal `..`,`:`,NUL → empty; file tests только stat. `rewrite` query semantics: no `?` сохраняет args, `?new` → new&old, trailing `?` удаляет; redirect сохраняет/добавляет; auto302 для `http://`/`https://`/`$scheme`, redirect302/permanent301; Location absolute/scheme-relative, relative не абсолютизируется (`absolute_redirect` remaining); `last` перезапускает location search, `break` остаётся в текущем, server-level last/break обновляют URI до location; лимит 10 внутренних переходов, 11-й → 500 + tracing error `rewrite` cycle; last без location404; method/body/args сохраняются; internal replacement must start `/`; rewrite_log debug target `rewrite` на match/no-match/target, sanitized values, location off overrides server on; compact not nginx byte-identical; PCRE backrefs/unsupported Rust regex error, regex patterns no var interpolation.

HTTP-CORE-01: new HttpCore in Reply inherits http→server→location defaults/validation/duplicate. server_tokens on|off|build default on (Server nginr/<version>/off nginr/build commit if valid else (build); errors/HEAD/304/proxy/H1-H3; arbitrary string reject). etag default on: static ETag nginx `<mtime hex>-<size hex>`+Last-Modified; INM strong/weak/list/* →304 no body/CT/CL/encoding; etag off no ETag/ignores INM even * while IMS works; static only incl gzip_static not proxy/app not_modified; if_modified_since off|exact|before default exact; order with INM. absolute_redirect/port_in_redirect default on, server_name_in_redirect default off; central finalizer after polish rewrites Location starting `/` from rewrite/return/upstream relative/generated, scheme/Host/no-port/local socket port omitted80/443/first server_name/IPv6 bracket/fallback; H1-H3; only real Location headers; directory/index redirects internal no Location. recursive_error_pages default off/on missing/unopenable error target404 then reprocessed via error_page,10 hop bound→one500 attempt else plain500. disable_symlinks off|on|if_not_owner[from=literal]: on rejects any symlink403, from skips prefix, if_not_owner uid Unix/Windows config reject; threaded static open/exact dir index probe/try_files/index/directory_exists/error_page/gzip_static; extra outside handlers not threaded; root canonicalized cached/symlink_metadata-canonicalize TOCTOU residual. merge_slashes on|off default on http/server only collapses decoded URI slash runs before location/$uri/static; raw request_uri/query untouched; location matching/reply_for/note_span/log snapshot; rejects traversal. underscores_in_headers default off drop underscores, on expose; ignore_invalid_headers default on drops parser-accepted invalid/off400; header map feeds http_*/proxy/fastcgi; lookup '-'='_' so $http_x_private finds X_Private; hyper-rejected invalid chars still protocol400. chunked_transfer_encoding on|off default on H1.1; off buffers unknown-length→CL (unbounded memory limitation), removes TE/Trailer drops trailers; known length/HEAD204304/H2H3 unaffected. +12 Windows/13 Unix tests.

### Дополнения

| Функция | Что делает |
|---|---|
| `static_answer` | Referer, статус, ссылка, затем файл, список или случайный файл |
| `referer_blocked` | нет совпадения `valid_referers` |
| `unlock_uri` | проверяет MD5 подписанного пути |
| `random_regular` | один обычный файл каталога внутри корня |
| `autoindex` | HTML или JSON-массив имён |
| `stub_body` | текст счётчиков |
| `userid_cookie` | новая кука или ничего, если она уже есть |
| `begin_put` | временный файл в каталоге location, родители только если это разрешено |
| `delete_jailed` | файл или достаточно глубокий каталог внутри корня |
| `copy_jailed` | копия файла внутри корня, источник остаётся |
| `move_jailed` | перенос после того, как назначение уже на месте |
| `propfind_xml` | имена и размеры на глубину 0 или 1 |
| `destination_path` | путь Destination на этом хосте или отказ |
| `mp4_offset` | смещение по `moov` в уже прочитанном окне |
| `filter_image` | заголовок JPEG, PNG или GIF, затем поворот, размер или обрезка в JPEG |
| `transform_xml` | XSLT без чтения внешней сущности и без сети |
| `emit_span` | один span после ответа. POST к сборщику не ждёт клиента |
| `Live::accepted` | плюс один приём и одно обработанное соединение |
| `Live::request` | плюс один HTTP-запрос |

`secure_link` / `secure_link_md5` (http/server/location, inheritance/override): modern-режим разворачивает expression, split first comma, base64url MD5 + optional decimal expiry, `$secure_link` `""`/`0`/`1`, `$secure_link_expires`; MD5 сравнивается constant-time; взаимоисключим с legacy `secure_link_secret` в одном контексте, legacy сохранён. Новые builtins `$secure_link`, `$secure_link_expires` доступны в if/return/set/add_header/access_log; `secure_link` не запрещает запрос автоматически. Секрет не логируется.

### Ответ клиенту

| Функция | Что делает |
|---|---|
| `polish` | порядок: `expires` → `add_header` → `gunzip` → `edit_body` → `maybe_gzip`; затем ограничение скорости. Вызов асинхронный |
| `apply_expires` | заменяет upstream `Expires`/`Cache-Control` по политике `expires` на безопасных статусах; `modified` использует `Last-Modified` с fallback от now (nginx 1.28) |
| `maybe_gunzip` | разжимает `Content-Encoding: gzip`, только если `gunzip on` и клиент не gzip-ok; MultiGz, буферизация до лимита, снятие CE/AR/TE, пересчёт CL, weak ETag; ошибки → 500 |
| `classify_range` | нет диапазона, один кусок, весь файл или 416 |
| `accepts_gzip` | клиент прислал подходящий `Accept-Encoding` |
| `add_vary` | дописывает `Vary` |

`maybe_gunzip` ограничен `client_max_body_size` на распаковку (входной лимит — `max_body + 0,1% + 64 КиБ`), не потоковый (память до лимита), частичный gzip Range 206 → 500, `Content-Range` не пересчитывается, HEAD не вычисляет распакованную длину. `Content-MD5` и `Last-Modified` сохраняются. P0-05 реализован для поддержанных директив (см. «TLS»), общий client verifier для TCP TLS и QUIC/HTTP/3; P0-06 реализован в `src/proxy/` и `src/tls/`.

### Прокси

| Функция | Что делает |
|---|---|
| `forward` | запрос на апстрим HTTP/1, с кэшем, зеркалом и нарезкой |
| `forward_empty` | тот же путь без тела, для подзапроса |
| `Group::live_addrs` | живые адреса группы |
| `default_cache_key` | ключ по умолчанию |
| `cache_methods` | методы, которые можно класть в кэш |

P0-06: `proxy_pass https://...` для direct и `upstream`-группы; логический `tls_host`/`$proxy_host` сохраняется до `SocketAddr` (direct default 443; для группы TLS-имя и Host по умолчанию — имя группы). `TlsClientProfile` собирает rustls-клиент: ring, ALPN только `http/1.1`, TLS 1.2/1.3, roots/verifier, mTLS, SNI, resumption. `proxy_ssl_verify` default **on** (безопасное отличие от nginx off; off → warning); `proxy_ssl_session_reuse` управляет только TLS resumption. Ключ пула — addr+secure+profile_id+server_name+verify+mtls; профили разных location не делят пул/resumption. TLS/verify fail → 502 (существующие retry-правила ConnectReset), timeout → 504, plaintext fallback нет. Host — логический `proxy.host_label`, не выбранный `SocketAddr`. Ограничения: нет DNS-resolver, только HTTP/1.1 upstream, нет CRL/OCSP. P0-05 реализован для поддержанных директив (см. «TLS»).

PROXY-01: новый `src/proxy/rewrite.rs` переписывает заголовки ответа upstream до кэша (кэш хранит уже переписанное): `proxy_redirect default|off|redirect replacement` для Location/Refresh, `proxy_cookie_domain`/`proxy_cookie_path` для Domain/Path в Set-Cookie и `proxy_cookie_flags` для флагов. Наследование http/server/location с заменой inherited своими правилами; несколько правил — первое совпадение; regex `~`/`~*` без capture-replacement (`$1..$9` ошибка); переменные pattern/replacement — `$host`/`$scheme`/`$server_port`/`$request_uri`. Значения Set-Cookie не логируются, литералы валидируются строго.

CACHE-01: `proxy_cache_bypass`/`proxy_no_cache` — request-time шаблоны, накопление multi-arg на уровне и замена inherited; evaluated после rewrite до proxy; истина — непустое != "0"; работают в mirror. bypass пропускает чтение (BYPASS), но ответ может сохраняться; no_cache запрещает только save. `proxy_cache_min_uses` — per-zone+key SHA256 counter в cache mutex с bounded LRU; increment на дошедших до cache lookups (включая hit/stale/no_cache), save при uses>=N или stale, clear после store; bypass пропускает. `proxy_cache_methods` — GET/HEAD всегда, POST только opt-in; `proxy_cache_convert_head` default on (HEAD→GET, stored as GET, пустой body клиенту; fresh HEAD hit пуст; off HEAD не кэшируется); `$upstream_cache_status` (MISS/HIT/BYPASS/EXPIRED/STALE; пусто без zone/method/key) доступен в access log и deferred add_header после proxy.

CACHE-02: `proxy_cache_lock on|off` (default off), `proxy_cache_lock_timeout`/`proxy_cache_lock_age` (default 5s) — http/server/location, inheritance/override, дубли ошибка; время `0`/ms/s/m/h/d/w/M/y, ceiling 365d (`2y` ошибка); разрешены без `proxy_cache`. Lock только для cold miss и запроса, способного заполнять (min_uses reached); bypass skip read/lock/save; no_cache не skip read/lock, но не сохраняет и отпускает на заголовках; stale/expired без lock (CACHE-03). Per-zone tokio `watch<u64>` generation + sleep_until; ownership в коротком std Mutex map SHA256(key)->{owner,deadline}; никакого std Mutex across await, active locks bounded, waiters cancel-safe. `lock_timeout` absolute от начала ожидания; при истечении с живым lock — upstream без save (MISS); запись раньше timeout → HIT; timeout0 как nginx; после `lock_age` захват разрешён; guard owner-id защищает новый lock от старого Drop. RAII до upstream headers, затем cache_plan Some переносится в StoreBody до завершения store/stream-body; release on error/cancel/client abort/non-cacheable; StoreTicket будит watch при появлении записи. Осторожно: медленный клиент с streaming body держит lock дольше nginx-buffered.

CACHE-03: `proxy_cache_revalidate`/`proxy_cache_background_update` default off, `proxy_cache_use_stale` terms `error|timeout|invalid_header|updating|http_500|http_502|http_503|http_504|http_403|http_404|http_429|off`; http/server/location, first own list replaces inherited, same-level accumulate, `off` dominates/clears, unknown term error. Revalidate: ETag→If-None-Match, Last-Modified→If-Modified-Since, client conditional/range headers stripped while cache used; 304 merges headers/refreshes TTL/keeps body & original 200 → REVALIDATED; 200 replaces → EXPIRED; no validators unconditional; HEAD convert_head on revalidate304 → empty 200. Background only when use_stale updating else sync → UPDATING; detached tokio task owns cloned Proxy/Ctx/RAII slot, client abort doesn't cancel; GET/HEAD (convert_head on) only, POST stale sync limitation; per-key refresh SHA256, zone limit32 + global AtomicUsize32, no queue when full; background drains body/StoreBody commits; errors/noncache keep stale & retry slot; no_cache no save incl304; stale lock-free, single-flight refresh guard. `use_stale` error/timeout/invalid_header and http_* → stale body200 STALE; unmatched normal; off disables; `$upstream_cache_status` now includes STALE/UPDATING/REVALIDATED. Limits: POST background unsupported; 304 revalidation materializes cached body (peak size); process refresh cap32; no Warning110. +11 tests.

ROUTE-03 (`try_files`/`index`/app-location): last try_files arg never file → =code or URI fallback with ?query; @name explicit config error; prior args file/dir/literals/templates via Files.base root/alias mapped_path jail join_decoded/resolve_under rejects `..`,`%2e%2e`,backslash,NUL,symlink escape. Found file static→static, app location→fastcgi/scgi/uwsgi/memcached handler not static; found dir static→index; fallback internal redirect shared ROUTE-02 hops limit10 cycle500, req.uri/args updated internal_request=true, location/rewrite/access/precontent rerun; method/body preserved incl POST; query split_args (`?$args` preserves, `?new` replaces, `?` clears, NO `?` clears args); try_files vars expanded; index relative/absolute URI, absolute fallback redirect no stat, relative root/alias only URI ends / then redirect rerun preserving args; index static only/fastcgi_index priority. index.php no longer static; / and /sub/ redirect to regex PHP location → FastCGI; static index.html works; dir no index autoindex/403 (was404); /file/404, missing404; default try_files empty like nginx. App locations remove blanket fastcgi_pass+files reject for all app passes; Files effective root/alias, inherited index/error_page, location-level try_files (server-level not carried preserving PATH_INFO), default SCRIPT_FILENAME root/alias+uri, SCRIPT_NAME/PATH_INFO after try_files split; =code error_response/error_page; proxy/grpc still reject try_files. Access initial screen charges limit_conn/req; rerun after redirect not charged again; held guard till request end. auth_request_set expectations updated; limits named @locations reject; alias regex reject/prefix+exact works; vars in index names reject; absolute index no query; literal try_files %/.. reject; dir without trailing / static non-exact internal redirect `<uri>/` not external301; error_page file not internal redirect; REQUEST_URI original; 7 new FastCGI mock tests.

PROXY-03 (`tests/request_controls.rs` new 19; proxy181): `proxy_method` literal/template after auth, invalid after expand500/no upstream, only upstream request-line changes while original method remains for limit_except/access/cache/cache_methods/$request_method/retry, cache_convert_head priority; `proxy_set_body` template after access, CL=len, empty CL0, binary, overrides pass_body off, client body drained bounded buffer/client_max_body_size/timeouts, replay next_upstream. `proxy_pass_request_headers off`: no copy client headers, default Host $proxy_host (cancel via `proxy_set_header Host ""`), explicit proxy_set_header always, autogenerated CL/Connection remain, `$http_*` still original, hop-by-hop filtered. `proxy_pass_request_body off`: no body/auto CL/TE; explicit Content-Length wins, set_body wins, body hyper drains; nginx difference auto CL original not set, chunked max_body not checked when off. `proxy_pass_header`/`proxy_hide_header`: default nginx hide list Date,Server,X-Pad,X-Accel-*; explicit pass removes default, hide wins, arrays own replace inherited. `proxy_ignore_headers` all9 fields real effects: Set-Cookie/Vary* uncacheable; Cache-Control no-cache/no-store/private uncacheable max-age/s-maxage TTL; X-Accel-Expires seconds/@epoch/0 priority; Expires HTTP-date; X-Accel-Buffering no switches buffering+cache; ignore clears; Vary beyond* not key; stale-while-revalidate unsupported; X-Accel-Redirect/Limit-Rate/Charset accepted ignore but no-op (processing unimplemented). `proxy_set_header` after auth templates resolved after access/auth incl auth_request_set (http resolve_proxy_request, mirror context); unknown vars config error; Host "" removes Host; legacy-only vars cannot mix with text; upstream_http only through auth_request_set; auth values not log/trace unless explicit. Limit: auth_request internal proxy SetHeader templates skipped.

BODY-01: client_body_buffer_size default16k 64-bit/8k32; client_body_temp_path default OS temp/nginr-client-temp levels[1,2], http/server/location inherit/override duplicate validation, relative config dir, levels1..3; new src/client_body.rs shared helper memory→temp ring random16/create_new/0600 Unix/canonical base+per-level symlink checks/Drop cleanup/async retry Windows; used by proxy request buffering (not response) and all apps; proxy request buffering uses client buffer/temp not proxy buffers, exact replay memory/temp next_upstream. client_max_body_size enforced chunked even body ignored/not passed: drain only unknown-length (HTTP1 chunked/H2 DATA) for static/return/error/404/ACME/access deny/method denied; limit413/timeout408/io400/storage500; declared too-large CL413 before read; declared CL within limit ignored paths not drained (deny-all403 no-wait); body-off proxy/FastCGI chunked drains checks413 no upstream; declared CL within limit body-off no wait; max0 disables limit. Expect100 too large CL413 before read/no100; actually read chunked/drain sends100; ignored CL within limit no100. proxy_request_buffering off streams unchanged/client temp not used; mirror_request_body old read_capped memory; grpc buffering P2; temp errors500. Quality fix: client_max_body_size0 sets shared max_body_bytes u64MAX disabling gunzip/body-edit cap; new Config.max_response_body_bytes (nonzero N sets request+response=N; zero request u64MAX/response safe1MiB; legacy TOML max_body_bytes both N); HTTP polish H1/H2/H3+response FileRead/SSI/auth sub_file use response cap, request paths max_body. Regression client_max_body_size_zero_keeps_response_filter_cap static >1MiB sub_filter not buffered/substituted, upstream gzip bomb1MiB+1→500 short error, large chunked request allowed. +12 body tests +1 regression; compat rejected unknown fixture now client_body_in_file_only. lib783.

PROXY-06: `proxy_bind address[:port]|off` + `proxy_socket_keepalive on|off` default off — http/server/location inherit/override/off/duplicates; bind static literal IPv4/IPv6 bracket optional port0..65535, reject hostname/vars/dynamic/bare IPv6/unsupported params transparent/notransparent/accept_filter/ipv6only/freebind. New Proxy.bind/socket_keepalive; `transport::connect_upstream` TcpSocket new_v4/v6 bind local before connect; same proxy_connect_timeout covers bind+TCP+TLS; family mismatch per-attempt502/retry other peer, no panic. SO_KEEPALIVE via safe socket2 SockRef (direct dep socket2 added offline) before TLS; PoolKey includes bind Option+socket_keepalive bool. CONNECT tunnel uses connect_upstream under timeout (bind/keepalive apply), CONNECT still first address only/no retry (mixed-family first mismatch→502 limitation). Mixed groups/hostname retry reach matching family; no proactive filter. +13 tests: parser/source127.0.0.2/source port/occupied502/wrong family502/mixed retry200 group+hostname+async resolver/pool profiles3 accept/reuse/SockRef keepalive+local_addr/HTTPS bind CA/CONNECT bind+peer. Dynamic bind and extra socket params reject.

PROXY-05 (`tests/error_policy.rs` + parser): `proxy_intercept_errors` default off, `proxy_ignore_client_abort` default off, `proxy_next_upstream_timeout` default0 disabled, `_tries` default0 unlimited total incl first, `proxy_limit_rate` default0 off k/m/g bytes/s static only, `proxy_force_ranges` default off — http/server/location inherit/override duplicates errors. Intercept only effective error_page match status>=300, file original status, 401 only WWW-Authenticate, no match original, connect502/504 intercepted; proxy_pass with error_page/root/alias/index/try_files allowed like app-locations. ignore_client_abort on: downstream cancel before/mid-body spawns owned task/drains body background EOF — cache StoreBody completes/keepalive returned; off cancels as before; read timeout/buffer limits still bound. RetryBudget timeout elapsed first attempt active not interrupted, tries total incl first; applies all flags/statuses/stale keepalive retry; stale retry respects method/flags/attempts/retries; invalid_header separate default-off flag (error no longer implies), http_* 300..599 validated, last_status not resurrect old. proxy_limit_rate token-bucket upstream body consumption/delivery/backpressure only effective buffering on (X-Accel-Buffering considered), off/buffering off no effect, vars reject. proxy_force_ranges upstream200 known CL + client Range → streaming206 Content-Range/Length supports suffix/open/malformed/multi-range/416/HEAD, forwards Range, native upstream206 unchanged, encoded/chunked unknown-length pass as-is, multipart range full200 like static classify(max_ranges). +parser and11 runtime tests. Limits limit_rate static only; force_ranges unknown-length/encoded doesn't apply.

PROXY-04 (`src/proxy/buffer.rs`, protocol/mod/transport, `tests/buffering.rs`): parser http/server/location inherit/override duplicates defaults — `proxy_buffering` on, `proxy_request_buffering` on, `proxy_buffer_size`4k, `proxy_buffers`8 4k, `proxy_busy_buffers_size` default 2*max(buffer_size,buffers.size) with busy>=size and <=(n-1)*size, `proxy_max_temp_file_size`1024m, `proxy_temp_file_write_size` 2*max(...), `proxy_temp_path` default levels1 2; merge validations buffers>=2, temp_write>=size, max_temp0 or>=size. Removed this hint trio from COMPAT_HINTS (9 hints left; gzip_buffers stays); rejected proxy-buffering fixture removed. Request buffering on: read full body before upstream connect/cache lookup, memory client_body_buffer_size then temp client_body_temp_path (BODY-01; not proxy buffers), client_max_body_size incl chunked over→413/temp cleaned, replay memory/file for next_upstream error/timeout/invalid/status/non_idempotent and nonempty POST, chunked→Content-Length, HTTP1.0 forced buffer. Off: stream CL/chunked (chunked needs HTTP1.1), early bytes upstream, client abort closes upstream, no replay after consumed streamed body; connect failure before send may retry. Response on: small response withheld, delivery starts at received>=busy_buffers_size, completion, or memory-full with temp disabled; memory bounded buffers*size; overflow temp cyclic up to max_temp; max_temp0 no disk + backpressure; cleanup abort/error/end (4MiB max1m test). Off: direct streaming early bytes and cache store disabled like nginx (hit preserved); 101 Upgrade streaming; slice streaming; gRPC/apps/CONNECT unchanged. Limits: busy scheduler approximate (not exact nginx busy-buffer reuse); headers still bounded by hyper parser not exact header buffer; request temp not limited by proxy_max_temp_file_size (client_max_body_size instead), client_body_temp_path/client_body_buffer_size unimplemented; max_temp<memory no spill → bounded-memory backpressure; request temp create/write error500, response temp error abort; temp path canonical base/symlink check/random16B create_new/mode0600 Unix, TOCTOU directory race remains for trusted admin config; cache store separate and max_temp not applied; temp logs cleaned. +16 buffering +3 parser tests; old proxy144 green.

### gRPC

| Функция | Что делает |
|---|---|
| `open` | собирает клиент из спецификации, для `grpcs` требует доверенный сертификат |
| `forward` | один запрос HTTP/2, повтор только до начала ответа |

### Приложения

| Функция | Что делает |
|---|---|
| `open` | собирает FastCGI, SCGI, uwsgi или memcached |
| `forward` | один запрос выбранного протокола |
| `connect` | двусторонний канал `CONNECT` к апстриму `proxy_pass` |

FastCGI P1: `fastcgi_index name` и `fastcgi_split_path_info regex` (http/server/location, inheritance/override) формируют `$fastcgi_script_name`/`$fastcgi_path_info`; regex компилируется vars-механизмом с ровно 2 capture groups, no match оставляет script=URI и пустой path, index дописывается после match, если script оканчивается `/` (порядок nginx). Default FastCGI params включают `PATH_INFO`, `REQUEST_URI`, `DOCUMENT_ROOT` и `SCRIPT_FILENAME=root+script`; `fastcgi_param` переопределяет defaults, `root` разрешён вместе с `fastcgi_pass`, а `alias`/`index`/`try_files`/`error_page` с app по-прежнему отвергаются. `$document_root` отсутствует.

FCGI-01: `fastcgi_keep_conn on|off` (default off) — http/server/location, inheritance/override, дубли ошибка; только FastCGI. Пул (`src/apps/pool.rs`, `Group.fcgi_pool`) только при on + `fastcgi_pass` в `upstream` с keepalive N>0; direct/off/no-keepalive закрывает. Ключ — kind Fastcgi + peer addr, разные группы изолированы; FIFO/LRU max N; `upstream keepalive_timeout` default60s, 0 бесконечно; lazy expiry, Drop Group закрывает idle. Соединение возвращается только после валидного полного FCGI_END_REQUEST version1 id1 body8 protocolStatus COMPLETE и валидного CGI-заголовка; ошибки/timeout/partial/bad-head/leftover/EOF не пулятся, STDERR вычитывается, stdout буферизуется полностью. EOF до END → protocol error502; BEGIN_REQUEST ставит FCGI_KEEP_CONN при on. Stale idle: EOF/лишние байты отбрасываются, ошибка до первого байта ответа даёт один retry к тому же peer даже для POST; `release_connection` различает pooled/closed. Ограничения: keepalive_timeout принимается во всех upstream-блоках, но исполняет только FastCGI (HTTP pool — UPSTREAM-01); нет keepalive_time/requests/unix/TLS FastCGI/other app pools; stdout буферизуется до MAX_REPLY; CGI CL mismatch не проверяется; нет фоновых таймеров. +13 тестов.

FCGI-02: `fastcgi_intercept_errors` default off, `fastcgi_next_upstream_timeout` default0 disabled, `_tries` default0 unlimited; http/server/location inherit/override, дубли ошибка, fastcgi only. Intercept только при наличии эффективного `error_page` для статуса; иначе response unchanged. При совпадении drop upstream body/headers, существующий file error_page с original status; 401 only WWW-Authenticate; connect502 intercepted; missing/bad error file → text_response fallback без рекурсии/утечки. App-location принимает error_page (root-relative Files base); `=code`/redirect и generic internal redirect отвергаются; без root/files pass through. Timeout from first attempt, `>=` before retry, active attempt not interrupted; `_tries` total attempts incl first; both apply stale keepalive retry; next_upstream flags required.

FCGI-03: `fastcgi_pass_request_headers` default on: `HTTP_<UPPER,-→_>`, duplicate join `", "` (Cookie `"; "`), strip RFC hop-by-hop/Connection-named, Content-Length/Type separate CGI params not HTTP_, safe names only (skip CR/LF/NUL/opaque). Authorization/Cookie forwarded when on, no values in logs/traces (canary). Explicit `fastcgi_param HTTP_X`/CONTENT_TYPE/LENGTH override derived no duplicate. `fastcgi_pass_request_body` default on; off drops Incoming without reading, empty FCGI STDIN, synthesized CONTENT_LENGTH=0; explicit `fastcgi_param CONTENT_LENGTH $content_length` still sends original; chunked/POST no hang, pooled reuse continues. Limits: body-off chunked not read → client_max_body_size not checked except declared CL; Expect100 final immediate; H2 HTTP_HOST not synthesized from authority without Host. +11 lib tests.

PHP-FPM P1 fixes: stock FCGI vars `$query_string` alias args, `$request_scheme` alias scheme, `$server_protocol` HTTP/1.0/1.1 H2 HTTP/2.0 H3 HTTP/3.0, `$nginx_version`=CARGO_PKG_VERSION 0.1.0 (documented difference), `$realpath_root` canonicalize document_root if exists fallback textual; `fastcgi_param ... if_not_empty` third literal optional (missing/empty omitted else sent; other third/extra error); explicit params order/dups, defaults skip overridden case-insens; relative include main config dir/nginx prefix then including-file dir fallback (Debian snippet works; ../common preserved). `fastcgi_pass unix:/abs/path` FastCGI only, absol/nonempty/no NUL/control, Windows runtime502; Stream Tcp/Unix same timeouts/errors/cancel, TCP keepalive unchanged/Unix reuse not confirmed; direct hostname accepted as TCP peers from startup OS all A/AAAA dedup IPv4-first, unresolved ConfigError, bare name no port upstream name. Real smoke nginr-bench:php-fpm-p1 SMOKE OK 71 PASS. Remaining P2 fastcgi_buffering/invalid_header etc.

### Поток

| Функция | Что делает |
|---|---|
| `parse_stream` | собирает блок `stream` и его таблицу `upstream` |
| `bind_doors` | слушает адреса потока |
| `drive` | TCP в обе стороны, без разбора HTTP |
| `run_udp` | одна датаграмма клиента на один апстрим |

STREAM-01: `return value;` только в `stream server`, один arg; duplicate return/return+proxy_pass (either order) config error, upstream не нужен, return вне stream server reject; quotes/spaces/empty/Unicode/escapes. `src/stream/reply.rs` — stream-local template с шестью vars `$remote_addr`/`$remote_port`/`$server_addr`/`$server_port`/`$server_name`/`$ssl_preread_server_name` incl `${}`; primary `server_name`; unknown HTTP vars/`$1`/broken `$` config error; bytewise UTF8 per connection/datagram. TCP: PROXY→ssl_preread(if on)→SNI select→allow/deny/limit_conn→local response без upstream socket; write→shutdown FIN, empty sends0/closes, drain incoming ≤200ms, write timeout5s; ssl_preread on waits ClientHello/selects SNI/plaintext no TLS termination. UDP return: per-datagram send_to(peer), vars per peer, access/limit, empty no datagram. Model `Virt.pass Option<Pass>`, `Virt.reply Option<ReturnText>`. Limits: only six vars; remote_addr/port transport peer not realip; unix server_addr/port empty/synthetic peer 127.0.0.1:0; UDP no session state. +9 tests. `src/vars/` разбит на mod/template/parser/runtime/eval/script/log/helpers/tests (17 tests, reexports), `nginx_conf.rs`/`http.rs` остаются крупными.

### Почта

| Функция | Что делает |
|---|---|
| `parse_mail` | собирает блок `mail` |
| `bind_doors` | слушает адреса почты |
| `accept_conn` | принимает одно TCP-соединение |
| `drive` | приветствие, один логин, HTTP-проверка, склейка байт |
| `server_tls` | rustls для STARTTLS через `ring_provider` |

### TLS

| Функция | Что делает |
|---|---|
| `build` | серверный rustls с сертификатом из файла |
| `build_waiting` | те же настройки с пустыми слотами под ACME |
| `certified_from_pem` | пара сертификат и ключ в тип rustls |
| `ring_provider` | криптопровайдер, который собирается на этой машине |
| `TlsSetup.client_verifier` | общий `WebPkiClientVerifier` для TCP TLS и QUIC/HTTP/3; при `ssl_verify_client on` сертификат обязателен в обоих |
| `TlsClientProfile` | клиентский профиль HTTPS-upstream: roots/verifier, mTLS, SNI, resumption, ALPN http/1.1, TLS 1.2/1.3 |

P0-05 (server TLS): `ssl_verify_client on|off|optional` (`optional` — `allow_unauthenticated`, `optional_no_ca` reject) использует общий `WebPkiClientVerifier` для TCP и QUIC; `ssl_trusted_certificate` объединяет корни с `ssl_client_certificate`; `ssl_crl` — PEM-список или один DER ≤1 МиБ (`with_crls` + `enforce_revocation_expiration`, unknown reject); `ssl_ciphers` — строгий allowlist шести точных OpenSSL-имён TLS 1.2 → порядок ring suites (TLS 1.3 фиксированные три; три Mozilla DHE-имени — SHIM+WARN только если поддерживаемый suite остаётся); `ssl_prefer_server_ciphers` → `ignore_client_order`; `ssl_ecdh_curve auto|X25519|prime256v1|P-256|secp384r1`; `ssl_session_cache off|none|builtin[:N]|shared:name:size` — TTL `StoresServerSessions` с byte budget и policy fingerprint (certs/roots/CRL/verify/ALPN; ACME изолирован), `ssl_session_timeout 1s..30d`, `ssl_session_tickets on|off` — настоящий ring Ticketer/disable. Parser проверяет http/server inheritance/override, дубли и конфликт эффективной политики на одном listen; warnings объединяются. REJECT: `optional_no_ca`, `ssl_dhparam`, `ssl_verify_depth`, `ssl_session_ticket_key`, `ssl_stapling`/`verify`/`ssl_ocsp`/`cache`/`responder`, `ssl_conf_command`, `ssl_password_file`, отсутствие roots для on/optional, `client_ca`/trusted/crl без verify, invalid CRL, unknown. Ограничения: TLS 1.3 suites не конфигурируются; нет DHE/CBC/RC4/3DES/RSA-kx/OpenSSL-выражений; OCSP/сетевого CRL нет (restart-only); нет ticket key/межпроцессного session/OpenSSL stateless lifetime; нет `$ssl_client_*`/495/496; prefer действует и на TLS 1.3; отсутствующие директивы = defaults rustls. Матрица — [nginx-tls-compat-plan.md](nginx-tls-compat-plan.md).

### ACME

| Функция | Что делает |
|---|---|
| `maintain` | выпускает и обновляет сертификат, пока не пришёл сигнал остановки |
| `challenge` | тело для открытого токена. Чужой токен не возвращает ключ |
| `due` | пора обновлять, если до конца сертификата меньше 30 дней |
| `loopback_directory` | каталог на петле можно звать по HTTP |

### DNS (DNS-01/02/03 integration)

`src/dns/{mod,wire,tests}.rs`: async `ResolverConfig`/`Resolver::resolve(name)->Vec<IpAddr>`; shared cache/round-robin, ошибки `Timeout`/`NxDomain`/`NoData`/`ServFail`/`Rcode`/`Format`/`InvalidName`/`NoNameservers`/`CnameLimit`/`Io`; absolute timeout на A/AAAA, UDP→TCP failover, CNAME; connected UDP, wrong ID/QR ignored, malformed matched →Format; TC→TCP framing; roundrobin nameservers; `ipv6=false` skip AAAA, A/AAAA concurrent, dedup/sort v4 first; ASCII lowercase/trailing dot/labels/limits/no IDNA; CNAME max8; TTL min results+CNAME, TTL0 no cache unless valid; negative min(SOA TTL,MINIMUM) default60 cap3600; valid overrides pos/neg, valid0/capacity0 disable cache; bounded LRU/lazy expiry, tokio Mutex не across await; singleflight max64 else inline; compression pointer32/loop limits. 25 core tests.

Parser/runtime: `resolver address... [valid=time] [ipv6=on|off] [ipv4=on|off]` — http/server/location; addresses whitespace mixed with opts: IPv4 a[:p], IPv6 [::1][:p] or bare ::1 default53, nameserver hostname reject; defaults ipv6/ipv4 true valid None; valid0 disables cache; both family off error; `resolver_timeout` default30s separate inherit/override >0..365d duplicates errors; `status_zone` explicit reject; resolver replaces inherited whole, timeout inherits separately, same effective resolver children share Arc cache; only http/server/location, не upstream/stream/mail; без resolver old behavior. `proxy_pass http://host[:port][/uri]` no `$`: без resolver startup OS resolve ALL A/AAAA dedup v4 first → static `HostTarget` (error ConfigError; localhost/IP old Addr); с resolver no OS at load, per-request async resolve TTL/negative/singleflight, DNS Timeout→504, NXDOMAIN/NODATA/SERVFAIL/format/transport→502, bounded timeout; RR cursor per request shifts start; connect timeout/reset rotates remaining addresses under existing next_upstream policy (GET/HEAD/OPTIONS default). `upstream server hostname[:port]` always startup OS → all A/AAAA individual `Peer`, preserve weight/fail_timeout/backup/route; localhost/IP unchanged. TLS logical `tls_host` stays hostname, pool includes addr; hostname not keepalive pooled. DNS future boxed: `drive_inner` 7.8→15.1KB, default stack green. +14 tests. LIMITS: upstream hostname no TTL dynamic re-resolution even with resolver (always OS startup); proxy_pass vars unsupported; CONNECT only startup addrs; hostname grpc/fastcgi etc unsupported; status_zone reject; no EDNS0/DNSSEC/SRV/search/persistent cache.

### Доступ

| Функция | Что делает |
|---|---|
| `client_ip` | адрес клиента с учётом доверенного соседа |
| `rules_allow` | первое совпадение `allow` или `deny` |
| `basic_ok` | пароль `{SHA}`/`{SSHA}`/`$apr1$`/bcrypt (`$2a$`/`$2b$`/`$2y$`) сошёлся; password ≤1024 (bcrypt≤72), cost4…16, constant-time |
| `load_users` | файл пользователей, не дальше 1 МиБ |
| `acquire_conn` | слот лимита соединений. Охрана снимает его при сбросе |
| `charge_req` | пауза или отказ лимита частоты |

`limit_except` (location-only) по фиксированной таблице методов выбирает, к каким методам применять вложенную политику: разрешены `allow`, `deny`, `auth_basic`, `auth_basic_user_file`; свои allow/deny заменяют внешние, basic-auth сливается независимо, `satisfy`/`auth_request`/лимиты наследуются. `GET` включает `HEAD`, один `HEAD` не освобождает HEAD; `all`/`TRACE`/пусто reject. `internal;` (location-only, не наследуется) даёт внешнему запросу 404 до access; `Req.internal_request` выставляется только совпавшим rewrite URI с `last`/`break` и живёт весь запрос. Проверка применяется на входе в location, после последнего rewrite и в auth_request-подзапросе; H1/H2/H3.

AUTH-01: `auth_request_set` — http/server/location; свой список полностью заменяет inherited, иначе наследуется; порядок сохраняется; проверяются `$name`, unknown vars, builtin/reserved collisions, duplicate maps; повтор `auth_request_set` и пересечение с `set` разрешены, побеждает более позднее выполнение. Значения вычисляются после auth-подзапроса ДО маппинга статуса (2xx/401/403/прочие), включают assigned vars и request/response-поля подзапроса, sequential sets видят предыдущие; доступны `$upstream_http_*`, `$upstream_status`, request vars, `$status`/`$sent_http_*`. 401 копирует `WWW-Authenticate`; 403 не форвардит заголовки, но значения доступны через set; эти upstream-переменные не глобальные builtins. Значения идут в `add_header` (вкл. always на 401/403) и `access_log`/`log_format` через `LogSnapshot.auth_vars`. `rewrite`/`return` — до access, поэтому `auth_request_set` там пуст и ранний return не запускает auth/лимиты. Debug `AuthSet` скрывает value; trace/error log значения по умолчанию не пишут. Ограничения: `proxy_set_header` после auth не подключён; `$upstream_http_*` видит только returned proxy headers (скрытые `proxy_hide_header` не видны); прочие `$upstream_*` не расширены.

### Переменные

| Функция | Что делает |
|---|---|
| `parse_template` | разбирает `$имя` сразу. Неизвестное имя — ошибка, не пустая строка. `$geoip_country_code` и `$geoip_city` известны |
| `run_ops` | выполняет `set`, `rewrite`, `return`, `if` над одним запросом |
| `Req::expand` | подставляет шаблон в данные запроса |
| `Req::get` | встроенные переменные, включая request-time (`$remote_port`/`$server_addr`/`$server_port`/`$content_type`/`$https`/`$is_args`/`$request_id`/`$request`/`$time_local`/`$remote_user`/`$cookie_*`) и response/log-phase (`$status`/`$request_time`/`$request_length`/`$body_bytes_sent`/`$bytes_sent`/`$sent_http_*`); response-переменные пусты до `set_access` |
| `Req::expand_log`, `LogEscape` | рендер `log_format` с escape `default`/`json`/`none`; пустое значение — `-` |
| `LogSnapshot`, `AccessValues` | снимок до ответа и итоговые `status`/`request_time`/`body_bytes_sent`/`bytes_sent`/`sent_headers`; заполняются в `AccessBody::finish` для H1/H2/H3 |
| `accept_rewritten` | новый URI не выходит из каталога |
| `var_known` | имя встроенное или объявленное |
| `compile_pattern` | регулярное выражение без обратной ссылки PCRE |

CACHE-04 range slice: proxy_cache_max_range_offset http/server/location TAKE1 size K/M/G1024 inherit/override duplicate vars reject >i64::MAX reject. Nginx1.27 ngx_http_upstream_cache_check_range: gate disables SAVING not READING; fresh HIT before threshold; range start>=threshold proxies upstream with Range stripped/response not saved; cache_bypass bypasses. Threshold0 rejects any Range before prefix check; bytes= case-insens; short<7 OK; suffix bytes=-500/bytes=- not saved; spaces after bytes= skipped; multi-range first start; bytes=abc/outside i64 cacheable (ngx_atoof -1 => threshold false); i64 parse/cap corrections. Unit20+ cases; parser inheritance1k=1024/0/2m/i64MAX/defaultNone/negatives; integration HIT beyond threshold cached no upstream, cold beyond not saved next GET MISS, range below saved, suffix not saved, abc saved, bypass skips gate/response saved. use_temp_path actual param on proxy_cache_path parsed/validated on/off duplicates but value not stored/runtime always nginx default on; both cache write paths tmp inside cache zone.path `.{hash}.{pid}.{serial}.tmp` assert starts_with zone.path, atomic rename_over (Windows fallback), cleanup error/StreamFile Drop. Existing tests cache_streaming_store tmp visible/cleanup abort/chunked cleanup/storage partial never exposed; no new runtime code for use_temp_path. Limits use_temp_path=off no effect, min_free/manager/loader/cache_purge not implemented, proxy_store unchanged. CACHE-04 remains open only range slice progress. +3 tests→888 lib.

FastCGI P2 slice: parser *_next_upstream invalid_header bit on ProtoDraft/App/Spec accepted fastcgi+scgi+uwsgi; memcached still rejects invalid_header (uses invalid_response); default off; first local replaces inherited bitmask; repeated same-level accumulate; off clears; off mixed tokens error. Runtime Fail::InvalidHeader separate Error/Timeout/InvalidResponse; may_retry requires next_invalid_header AND headers-not-accepted AND (body not sent || non_idempotent). Classification: bad FCGI record version/request-id/type before headers accepted, zero-length FCGI_STDOUT before CGI header complete, FCGI_END_REQUEST before header complete, malformed CGI head missing colon/invalid Status/HTTP code, oversized header >64KiB => invalid_header. Peer EOF/truncated record before header complete => Error (only error flag retries, NOT invalid_header); timeout only timeout. Once valid CGI header accepted attempt committed: later EOF/protocol error/timeout never retried/conn never pooled. Bad END_REQUEST len!=8/protocolStatus!=0 after headers remains protocol Error no retry. Headerless stdout no raw200 (502 invalid_header path). SCGI/uWSGI malformed response head => InvalidHeader; scgi parser reject test updated accept. Wire tests listed in plan/user. Unix keepalive: parser accepts server unix:/abs/path in http upstream (case-insens unix:, abs, no NUL/control; reject resolve/invalid/non-http/stream upstream); Peer.unix Option<PathBuf> placeholder addr; Group::live_endpoints apps config order TCP+Unix primary then backup dynamic expanded; live_addrs/has_addr/HTTP selection skip Unix peers; fastcgi_pool_group accepts Unix if keep_conn on + group keepalive>0 + has_unix. Pool key kind+Endpoint distinct Unix/TCP/protocol; per Group; shared metadata keepalive_timeout/time/requests applies; only full valid CGI head+END_REQUEST v1 id1 body8 COMPLETE pooled; errors/timeouts never. Direct fastcgi_pass unix:+keep_conn on does NOT pool (nginx upstream keepalive needed). Tests cfg(unix) real UnixListener reuse2req/1accept, keep_conn off2accepts, keepalive_requests1→2accepts, direct unix no pool2accepts; passed Linux Docker (889 lib there), cross-platform parser/pool key; Windows tests885 lib (+9). Limits fastcgi_buffering NOT implemented still reject; P2-03 open buffering/cache. HTTP proxy/grpc/stream balancers ignore Unix peers (only FastCGI dials; group only Unix→502 there). Passive health max_fails/fail_timeout not accounted Unix peers (apps health TCP only); Unix on Windows config accepted runtime502 unchanged. New FCGI header cap64KiB→invalid_header. UPSTREAM-01 stays open.

DNS-03-R: parser http upstream only resolver address... [valid=..][ipv4=..][ipv6=..] reuse parse_resolver + resolver_timeout; dup/invalid/both-family-off/status_zone reject; local resolver own Resolver, otherwise inherits http-level resolver (nginx1.27.3); upstream resolver_timeout overrides timeout (clone config if inherited, shared Arc if local same); stream upstream reject. server host:port ... resolve: hostname dynamic slot no OS startup resolve; numeric IP+resolve static; without resolve hostname OS startup even resolver present; resolve without available resolver config error; weight/max_fails/fail_timeout/backup/down/route preserved. Runtime Peer slot DynamicPeer {host,port,resolver,Mutex<last-known sorted addrs+cursor>}; pre-request HTTP drive_inner/apps::forward refresh async DNS core (boxed future, timeout); TTL/negative/singleflight; any refresh error preserves last-known (differs nginx1.27.3 NXDOMAIN removes peers, documented robustness); upstream Timeout504/other502 only no live addresses; address update removes health for removed addr. Selection weight/hash/least per slot; within dynamic slot rotate cursor; tried=(slot,actual addr) next_upstream all addresses; passive health per(slot,addr); single-primary exemption not for dynamic slots; sticky/consistent hash identity dynamic=host:port. Keepalive pool key actual SocketAddr; old idle to removed addr not selected/new addr own key; TLS/SNI/Host unchanged. Apps FastCGI/SCGI/uWSGI/memcached upstream group per-request live_addrs after refresh, fastcgi_pool_group has_addr(actual), app params unchanged. Limits lazy refresh per request not background; last-known ANY error incl NXDOMAIN/NODATA; no zone and resolve accepted without zone (nginx OSS shared memory requirement — known deviation); no service=/SRV; apps multiple A ordered failover no weighted rotation; dynamic not wired grpc_pass/stream (gRPC config-time live_addrs). +12 tests (864→876, proxy227, apps81): 2 parser; 9 proxy TTL change no restart/2A rotation/per-address failover/TTL-expired timeout+NXDOMAIN last-known/first fail504-502/singleflight8→1query/ipv4=off IPv6-502/keepalive old addr/new pooled/static no-resolve startup OS no DNS query; 1 apps FastCGI fake UDP DNS TTL1 new addr.

UPSTREAM-01a slice (UPSTREAM-01 remains open): upstream-only parser keepalive_time default1h accepts0/ms cap365d; keepalive_requests default1000 u32 0 rejected duplicate/invalid; keepalive_timeout HTTP now enforced default60s project convention0=infinite, existing FCGI; fail_timeout nginx msec 0/250ms cap365d default10s; max_fails default1. Group fields; HTTP pool per-connection created-at/requests-used/idle-since through Pooled→Delivered→Recycle; lazy purge pre-checkout timeout/time/requests; release closes after lifetime/request limit; FCGI same metadata/lifetime/requests; Group+peer key unchanged; HTTP pool full reject new not LRU. Passive health: half-open single probe after fail_timeout, RAII HealthGuard client-cancel/drop cancels probe only not peer failure; failure count retained while ejected → failed probe re-ejects; success resets count/time; max_fails=0 disables accounting; fail_timeout=0 allows probe immediately; single-primary group ignores max_fails/fail_timeout nginx source; removed old relaxed all-failed retry; FastCGI upstream groups health skip ejected/mark final errors/reset success; stale pooled retry transparent not counted; HTTP status counts failed only configured next_status; no active health. +18 tests parser/HTTP/FCGI keepalive/passive eject-recover-reset-zero-single-read-timeout-stale. Remaining: zone/resolver/resolver_timeout upstream, sticky route/learn/DNS; passive health only FastCGI among apps (not SCGI/uWSGI/memcached); Plus excluded.

GRPC-01: grpc_bind static literal/off via ProxyBind/connect_upstream; grpc_socket_keepalive SO_KEEPALIVE; inherit/override/duplicate. grpc_intercept_errors default off: effective error_page root/alias/server as proxy; HTTP status>=300 with error_page replaces grpc response incl headers/body/trailers dropped; 401 keeps WWW-Authenticate; off/no error_page unchanged; grpc_pass locations can have files/error_page. grpc_hide_header/grpc_pass_header defaults Date,Server,X-Accel-Expires/Redirect/Limit-Rate/Buffering/Charset (no X-Pad); merge defaults+explicit hide, pass stronger removes; grpc trailers as-is/hide affects response headers only. grpc_ignore_headers full9-name upstream mask, repeats OR/first local replaces inherited; stored but runtime effect none because X-Accel-Redirect/Charset not processed by any upstream in nginr (limitation). grpc_set_header full vars/templates after access via Grpc::resolve_request; legacy HeaderVal kept. TLS shared tls::client::build_client_config proxy+gRPC: grpc_ssl_certificate/key mTLS; grpc_ssl_crl WebPkiServerVerifier with_crls fail-closed expiry PEM/DER; grpc_ssl_ciphers exact TLS1.2 rustls allowlist only, unknown/OpenSSL selectors reject, DHE shim WARN; grpc_ssl_verify on|off default on, off NoCertificateVerification+warning, trusted/crl with off reject; grpc_ssl_session_reuse on|off; grpc_ssl_name variables per request; grpc_ssl_server_name enable_sni; default TLS name = host from grpc_pass as nginx; grpc_ssl_verify_depth/password_file explicit reject (rustls depth unsupported/encrypted keys unread); vars in cert/key/trusted/crl paths reject like proxy. +12 tests parser/defaults/inherit/duplicates/invalid/bind source127.0.0.2/SO_KEEPALIVE/intercept on-off-no-match-error_page/default hide-hide-pass/set_header vars/mTLS/verify off/SNI off/dynamic ssl_name/CRL revoked/cipher/session_reuse/default ssl_name.

EDGE-REALIP-01 remainder: HTTP listen ... proxy_protocol plain HTTP + http2/H2c; ssl|quic|http3+proxy_protocol reject (pre-TLS not implemented), Unix listen unavailable; same address repeated listen differing proxy_protocol error, each Endpoint independent, Config.proxy_protocol first listener. New src/server/proxy_protocol.rs v1 TCP4/TCP6/UNKNOWN, v2 binary signature/version2/LOCAL|PROXY/AF_INET|INET6|UNIX|UNSPEC ports/address/TLV structural; v1<=107 bytes total v2<=16KiB; deadline read_timeout/client_header_timeout; missing/malformed/truncated/oversize/timeout closes without HTTP response/no fallback; leftover bytes Prefixed H1/H2c. Unknown family/transport/TLV strict reject; TLV contents not interpreted/no $proxy_protocol_tlv_*; AF_UNSPEC only UNSPEC. real_ip_header proxy_protocol accepted; only trusted socket peer in set_real_ip_from gets $remote_addr/$binary_remote_addr/$remote_port from PROXY source (auth subrequest/proxy ctx too); untrusted keeps socket peer/ignores realip headers; $proxy_protocol_addr/port/server_addr/server_port always available trusted/untrusted all templates; UNKNOWN/LOCAL/UNIX/UNSPEC empty/no addr replace. X-Real-IP/XFF unchanged; real_ip_recursive no effect for proxy_protocol (no chain). Header real_ip_recursive: trusted neighbor set_real_ip_from, default X-Real-IP or XFF, untrusted ignores header, malformed leaves socket peer; XRealIp one addr/header (repeated appended), XFF comma split/repeated appended; off default rightmost address; on right-to-left skip trusted take first untrusted/all trusted→socket peer; header path remote_port unchanged. H2 task-local reinstall per request, LogSnapshot ProxyInfo for access_log; H2 handle Box::pin avoids debug stack overflow. No $realip_remote_addr/remote_port, no $proxy_protocol_protocol; standalone proxy_protocol on; reject. +15 tests parser/resolver v1/v2 malformed/TLV/fragment/pipeline/H2c/vars add_header/access_log/proxy/fastcgi/trusted-untrusted allow/limit_req/limit_conn/XFF regression/listener independence/timeout/missing.

MEMCACHED-01: memcached_gzip_flag decimal bitmask u32 default0; VALUE flags parsed only configured; flags&mask!=0 adds Content-Encoding gzip body untouched; invalid flags configured→502. memcached_bind static IPv4/[IPv6][:port]|off reuses ProxyBind/connect_upstream (vars/params reject); memcached_socket_keepalive on|off default off. memcached_next_upstream error|timeout|invalid_response|not_found|off; END/404 retry not_found; malformed header/wrong key/bad flags/length/CRLF/END retry invalid_response only before accepted VALUE; midbody incomplete/timeout no retry; invalid_header/non_idempotent/denied/http_*/updating reject. repeated next_upstream accumulates/off; first local replaces inherited; timeout/_tries RetryBudget default0. HEAD accepted like nginx GET|HEAD still sends get key; others405. Nginx hardcodes intercept_errors=1/intercept_404=1, App intercept_errors true → error_page works404/502; memcached_intercept_errors/pass_request_headers/body nonexistent. Reader validates VALUE key==requested/strict CRLF/decimal length/flags only gzip configured; MAX_REPLY8MiB. memcached_buffer_size still rejected P2; Plus memcached_allow_upstream/bind_dynamic reject; no store/cache invented (retrieval only). +10 tests (9 runtime) parser/bind/keepalive/tries/timeout/repeated/TCP mocks gzip/HEAD/malformed502/timeouts504/refused502/retries/error_page hardcoded/connect/bind/127.0.0.2 family/IPv6/SO_KEEPALIVE. Limits gzip_flag u32 vs nginx64, buffer8MiB, no new round-robin weights, socket only no keepalive notion.

APPS-01 (SCGI/uWSGI parity supported scope): parser http/server/location defaults/inherit/override/duplicates: scgi_/uwsgi_intercept_errors default off; scgi_/uwsgi_next_upstream_timeout default0 disabled; _tries default0 unlimited; scgi_/uwsgi_pass_request_headers/body default on; uwsgi_modifier1/modifier2 0..255 default0; scgi_pass/uwsgi_pass unix:/path shared transport; memcached unix reject; fastcgi unchanged. Runtime intercept like FCGI02 status>=300 + effective error_page only, original upstream body/headers dropped, 401 keeps WWW-Authenticate, connect502 intercepted, off/unmatched pass; RetryBudget generic tries/timeout/off disables retry. Request headers append HTTP_* join/Cookie, strip hop-by-hop+Connection-named, CT/CL separate, explicit override no duplicate. pass_body off empty body CONTENT_LENGTH=0, declared CL not read, chunked drained client_max_body_size no hang. Keepalive: nginx docs say SCGI/uWSGI have no notion; no scgi_/uwsgi_keep_conn directives, NO pool even upstream keepalive N; responses close conn (3 requests→3 accepts). next_upstream only error|timeout|non_idempotent|off; invalid_header/http_*/updating/denied reject (remaining P2); keep_conn/socket_keepalive reject. Limits read_http still requires Content-Length for SCGI/uWSGI; uwsgi_string/uwsgi:///suwsgi:///H2 adapter not added. +14 tests parser/wire mocks/intercept/retry/no reuse/read timeout504. Remaining cache/buffering/replay/invalid_header — P2-03.

LIMITS-01: limit_conn_zone/limit_req_zone generic key templates via vars::parse_template (text/vars/map/geo/set/header), limit_req_zone sync reject, empty key skipped; evaluated per zone after realip/location rewrite/set, stream keys peer IP. limit_req burst=nodelay|delay=N: delay default0 ALL excess delayed, nodelay none, delay=N first N excess not delayed then proportionally; nodelay+delay config error; no artificial1s cap (rate1r/m burst5≈62.5s); burst exceed limit_req_status default503/dryrun allows. Multi-zone waits max not sum; mutex not held during await; cancellation semantics; limit_req_dry_run default off counts/updates/logs but doesn't reject/delay; limit_conn_dry_run single-log; log levels info|notice|warn|error default error, debug/crit/emerg reject; delayed one level lower error→warn→notice→info→info; exactly one event/message includes dry run if dry. Duplicate/validation/context/inheritance for status/dry-run/log-level. limit.key_kind restored: single $binary_remote_addr binary, $remote_addr text, generic/template/literal template; span conn/req, req limit.dry_run; allowlist restored; limit.rate numeric/limit.active same. MAX_ZONE_KEYS=100k no eviction; delay/burst u32; long wait until client/read timeout. +12 tests.

VARS-01 remainder: generic include all contexts incl map/geo/split_clients bodies; prefix-first main config dir fallback include dir; glob/nesting/depth/cycle checks/file:line. map exact case-insens (lower keys/source ASCII-lower for exact/wildcards; regex original case); hostnames *.example.com/example.*/.example.com (apex+subdomains); priority exact>longest prefix>longest suffix>first regex>default; strip one trailing dot only hostnames; invalid patterns/conflict reject; hostnames/volatile params repeat ok, arg ordinary mapping, escaped leading \, hostnames order-sensitive following entries; volatile destination never cache/recompute each use, nonvolatile cached per request; regex skip empty source; duplicate keys/default map now error (behavior change). geo ranges before CIDR/default; IPv4 inclusive sorted non-overlap; nested split old override inside; identical replace; partial/enclosing conflict error; reversed/invalid/IPv6 range reject; mixing ranges/CIDR reject; CIDR longest-prefix ties last-wins; later /0 shadows default family; duplicate default last-wins; IPv4-mapped IPv6 normalized for CIDR/ranges; geo volatile; generic include; proxy/proxy_recursive/delete/hostnames reject; IPv6 ranges unsupported (nginx IPv4-only). split_clients include generic, hash untouched. Runtime phases volatile vs cached after uri/args/assigned changes and set within script; per request reset; access_log/add_header. +9 tests.

### Журналирование nginx-style

`log_format name [escape=default|json|none] string...` (http-only, встроенный `combined`, forward references) и `access_log path [format]|off` (http/server/location, свои директивы заменяют inherited, несколько sink-ов) разбираются в `nginx_conf.rs`; модель — `LogFormat`, `AccessLogSink`, `LogFile` в `config/`. `LogFile::open` создаёт файл в append при старте, родительские каталоги не создаёт. Строку пишет `AccessLogSink::write` в `AccessBody::finish` после фактического тела H1/H2/H3 для complete/abort/error; внутренний `tracing` target `access` при этом остаётся всегда.

`error_log path|stderr|off [level]` (main/http/server/location, debug…emerg, наследование) представлен `ErrorLog`/`ErrorLogLayer`; слой дублирует tracing-события не ниже порога в nginx-подобном формате и исключает target `access`. `with_request_error_log` кладёт выбранный для запроса sink в task-local; spawned-задачи могут его не видеть. `buffer`/`gzip`/`flush`/`if`/`syslog`/USR1-reopen не поддерживаются.

### Трассировка

`src/trace/` — встроенная трассировка TRACE-001: W3C Trace Context (`traceparent`, `tracestate`, `baggage`), иерархические спаны и экспорт OTLP/HTTP JSON/protobuf или OTLP/gRPC поверх HTTP/2. Каталог разбит на `mod`/`config`/`propagation`/`model`/`otlp`/`transport`/`export`/`util`/`tests`; API сохранён реэкспортами.

| Функция | Что делает |
|---|---|
| `init` | читает env `NGINR_TRACE_*`; при `NGINR_TRACE_SAMPLE_PERCENT > 0` запускает worker |
| `shutdown` | закрывает очередь и до переданного таймаута (в `main` — 2 с) ждёт сброса |
| `start_root_with_parent`, `start_child`, `start_child_with`, `in_context` | создают корневые/дочерние спаны и распространяют контекст задачи |
| `parse_traceparent` | строго разбирает входящий `traceparent` версии 00 |
| `otlp_json` | кодирует батчи в OTLP/HTTP JSON (`resourceSpans`) |
| `otlp_protobuf` | кодирует батчи в бинарный OTLP/HTTP protobuf (`ExportTraceServiceRequest`) |
| `validate_tracestate`, `validate_baggage`, `RemoteState` | валидируют/нормализуют входящие W3C-заголовки с лимитами |
| `stats`, `buffered_batches` | счётчики экспортёра и внутренний буфер без endpoint |

Корневые спаны создаются для HTTP (`http.request`), входящего TLS, ACME, потока и почты; дочерние — в HTTP (включая фильтры тела и проверки доступа), proxy, кэше, gRPC (включая исходящий `tls.handshake` под `grpc.connect`), приложениях (включая `app.response_headers`/`app.response_body`), TLS/ACME, stream и mail. В access log добавляются `trace_id`/`span_id`. Трассировка выключена по умолчанию (`NGINR_TRACE_SAMPLE_PERCENT=0`): `start_root` возвращает no-op без генерации ID и чтения часов. `NGINR_TRACE_TAIL=errors` (по умолчанию) сохраняет ошибки/медленные/5xx даже вне head-sampling; `off` оставляет только head-sampled трейсы (unsampled root сохраняет ID, но не recorder). `NGINR_TRACE_PROTOCOL` выбирает `json` (по умолчанию), `protobuf` или `grpc` (OTLP/gRPC поверх HTTP/2: protobuf в 5-байтном gRPC-фрейме, ALPN `h2` для TLS, успех HTTP 200 + `grpc-status: 0`, одно соединение на POST, путь сервиса фиксирован). Экспорт асинхронный: ограниченная очередь `mpsc`, батчи до 64 спанов или раз в 100 мс, таймаут и shutdown 2 с; без endpoint — последние 64 батча во внутреннем буфере. Входящие `tracestate`/`baggage` валидируются/нормализуются и при recording передаются proxy/gRPC вместе с `traceparent`; vendor-merge и декодирование baggage нет. `trace::stats()` (`enabled`, `enqueued_traces`, `exported_traces`, `dropped_traces`, `failed_exports`, `dropped_spans`, `exported_spans`) выводится в снимке метрик как top-level `trace`. Фактические env, спаны и ограничения — в [tracing-task.md](tracing-task.md).

TRACE-CFG-01: батчи задаются `NGINR_TRACE_BATCH_SPANS` (default 64, clamp 1…256) и `NGINR_TRACE_BATCH_INTERVAL_MS` (default 100, clamp 10…60000); invalid/empty отключает tracing. `trace::stats()`/JSON дополнительно содержит queued/high-water/batches-поля, а Prometheus — `nginr_trace_queue_depth`, `nginr_trace_queue_spans`, `nginr_trace_queue_high_water`, `nginr_trace_queue_spans_high_water`, `nginr_trace_max_batch_spans`, `nginr_trace_batch_spans_last`, `nginr_trace_batches_total`, `nginr_trace_batch_spans_total`, `nginr_trace_batch_flushes_total{reason="size|interval|shutdown"}`; старые поля сохранены. `queued` считает mpsc, а не pending worker; трейс больше батча не дробится.

TRACE-EXPORT-01: `NGINR_TRACE_CA_CERTIFICATE` — PEM path CA для OTLP HTTPS HTTP JSON/protobuf+gRPC h2, replaces webpki-roots; invalid/missing/empty/garbage/>1MiB/dir → config error/tracing off; insecure option нет. `NGINR_TRACE_EXPORT_RETRIES` default0 clamp0..10, empty/nonnum error; `NGINR_TRACE_EXPORT_BACKOFF_MS` default100 clamp1..60000 exponential each delay cap60s; timeout per attempt (not whole batch), worst attempts≤11*timeout+backoff; worker only async/no queue block, shutdown unchanged bounded abort. Retry transport/DNS/TCP/TLS/handshake/drop/timeout/HTTP5xx/429/gRPC numeric14 UNAVAILABLE/4 DEADLINE_EXCEEDED; not HTTP4xx except429, other grpc statuses/missing/nonnum, request/too-large. Stats `export_retries`, `export_retry_exhausted`; Prom `nginr_trace_export_retries_total`, `nginr_trace_export_retry_exhausted_total`; failed_exports once per batch. 18 trace tests + rcgen CA TLS collectors HTTP JSON/protobuf/gRPC h2 (no CA fail, good/wrong CA, ALPN h2), invalid CA, retry sequences/no retry/exhaustion/timeout/default0/nonblocking/cancel backoff; trace tests56, metrics23.

TRACE-PROP-01: W3C baggage decode — comma/OWS, `key=value[;properties]`; values percent-decoded UTF-8 lossy, invalid `%` rejects element, `=` allowed, `+` literal, duplicates preserve order. API `trace::baggage_iter`/`baggage_value`/`decode_baggage_value` (+ methods); values returned only to code, never attributes/logs; original normalized header with properties propagated unchanged. `NGINR_TRACE_TRACESTATE_VENDOR` optional single `key=value`; unset/empty old behavior; invalid config error/tracing off no raw logging. Merge removes same key, prepends own, preserves other vendor order, evicts rightmost to32/512 keeping own; merged stored root context inherited outgoing proxy/gRPC; no incoming creates own. +10 tests (trace56).

TRACE-EDGE-01a: new `src/trace/attributes.rs` — `ALLOWED_ATTRIBUTE_KEYS`122 (120 production literals + request_id + historical http.status_code), public `trace::is_allowed_attribute`/`ALLOWED_ATTRIBUTE_KEYS`. Sensitive names reject case/punct insensitive authorization/cookie/set-cookie/token/secret/password/passwd/pwd/api_key/apikey/credentials/query/args/userinfo/jwt/session etc; strings reject control CR/LF/U+2028/9 raw `?`/`#` URL userinfo credential markers Authorization:/Cookie:/Bearer /password=/token=/api_key=; unsafe attr dropped whole no logging/truncation. Span set_str/i64/bool/root request_id use centralized constructors; outcome/duration canonical only encoder; OTLP JSON/protobuf defense-in-depth filters even direct SpanData. 5 tests: source literal allowlist coverage, 32 sensitive variants, unsafe values/direct injection, secret canary Authorization/Cookie/query/body/baggage/tracestate/password/userinfo/header never exported JSON/protobuf, collector error body canaries absent debug logs. Limits defense-in-depth not arbitrary secret classifier; secrets embedded in allowed url.path/hostname/zone values not recognized; static allowlist new literal needs update. trace tests61.

TRACE-PERF-01 phase1: new scripts/bench_trace.py (~2185 lines stdlib; OTLP/HTTP JSON+protobuf collector /stats/-/reset; http/grpc/proxy_pooled scenarios; modes disabled/errorsN/offN; json/protobuf; trace-env queue/batch; fresh container warmup/measure/drain; metrics before/after + receipt; docker stats VmRSS/VmHWM; cgroup cpu.stat; cpuset effective + host CPU quiet check; steps/summary.json/runs.json/csv/logs; invalid host_not_quiet/errors>0.1%/enabled mismatch/receipt mismatch/rejected/inefficient cpuset/cgroup missing; redacts token), scripts/test_trace_perf.py 18 stdlib tests no load, docs/trace-perf-report.md 449 lines (prior iter25 numbers, methodology/commands, planned5x30s A/B, heap/soak, acceptance, smoke iter41 5 runs mechanics valid=false only host_not_quiet Windows Load≈100% numbers not proof; collector spans==exported 0 drops errors disabled receipt0 cgroup/cpuset recorded). Limits collector OTLP/HTTP only not gRPC/TLS; Windows Docker cpuset inside VM not physical pin; grpc_pass hostname reject→harness IPv4; full A/B not run/defaults unchanged; TRACE-PERF-01 remains open (phase1 harness/report only).

### Метрики и HTTP-эндпоинт

Снимок `src/metrics/` — один JSON с top-level полями `http`, `caches`, `grpc_pools`, `proxy_upstreams`, `histograms`, `trace`. Его можно получить периодически в лог (`target: metrics`) по `NGINR_METRICS_INTERVAL_MS` (1000…600000 мс, по умолчанию выключено; первый снимок сразу, финальный при остановке) или по HTTP. HTTP-эндпоинт включается отдельно: `NGINR_METRICS_LISTEN` (SocketAddr, default off) и необязательный `NGINR_METRICS_TOKEN` (Bearer, 1…4096 видимых ASCII). Без токена разрешён только loopback; non-loopback без токена, невалидный адрес/токен или ошибка bind пишут ERROR и отключают эндпоинт, основной сервер продолжает работу.

Маршруты: `GET /healthz` — публичный 200 `ok`; `GET /metrics` — 200 `application/json`, `Cache-Control: no-store`, полный снимок только при корректном `Authorization: Bearer`, иначе 401 + `WWW-Authenticate: Bearer`; `GET /metrics/prometheus` с той же авторизацией — Prometheus text exposition 0.0.4 (`Content-Type: text/plain; version=0.0.4; charset=utf-8`, `Cache-Control: no-store`), `HELP`/`TYPE`, префикс `nginr_`, все счётчики и 15 гистограмм с `_bucket`/`_sum`/`_count` и приближёнными p50/p95/p99, метки `cache_zone`/индексы `pool`/`proxy` с escaping; JSON `/metrics` не изменился. `HEAD` отдаёт те же заголовки без тела; неизвестный путь — 404; не GET/HEAD — 405 с `Allow: GET, HEAD`. Лимит заголовков — 8 КиБ (431), таймаут чтения/записи — 5 с (408), семафор на 64 соединения, одно соединение = один запрос, `Connection: close`; plain HTTP/1.1 без TLS и keep-alive.

`histograms` — 15 глобальных гистограмм без меток: `http_request_duration_ms` и `_1xx`/`_2xx`/`_3xx`/`_4xx`/`_5xx`/`_other`; `proxy_connect_duration_ms`, `proxy_headers_duration_ms`, `proxy_body_duration_ms`; `grpc_connect_duration_ms`, `grpc_headers_duration_ms`, `grpc_body_duration_ms`; `cache_lookup_duration_ms`, `cache_store_duration_ms`. `src/hist.rs` хранит фиксированные корзины мс (1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000 и +Inf) на атомиках без блокировок и аллокаций. Элемент: `{count, sum_ms, buckets: [{le, count}], p50_ms, p95_ms, p99_ms}`; корзины кумулятивные, последняя `le: null`; перцентили приближённые — верхняя граница корзины (для +Inf — наблюдённый максимум, при `count: 0` — `null`). Снимок Relaxed/неатомарный; гистограммы всегда включены. Фазы тела proxy/gRPC могут включать обратное давление потребителя/кэша; `cache.lookup` не наблюдает bypass до `CacheZone`, ошибки кодирования до `cache.store` не входят.

Готовые примеры мониторинга — [configs/monitoring/README.md](../configs/monitoring/README.md): `prometheus.yml` со scrape `/metrics/prometheus`, `alerts.yml` с 6 алертами (trace drops, failed exports, 5xx ratio, p95, goodput, target down) и PromQL/Grafana. `promtool` не установлен; YAML и Python-smoke проверены.
