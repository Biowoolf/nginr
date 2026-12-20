# Карта вшивки

Актуальное состояние и итоги оптимизаций — в [optimization-log.md](optimization-log.md). Ниже — имена для навигации по коду.

Читать эту страницу вместо прохода по `src/nginx_conf.rs`, `src/http.rs` и `src/proxy/`. Файлы длинные. Ниже — имена, которые уже есть, и куда добавлять соседний `*_pass`.

Поведение модулей — в [components/_index.md](components/_index.md). Эта страница про места в коде.

## Поток запроса

1. `main` вызывает `nginr::load` и `Server::bind`, затем `serve`.
2. `server::serve` берёт разрешение на соединение и зовёт `http::serve_connection` или `http::serve_h2`.
3. `http::route` (`src/http.rs`) выбирает сайт, гоняет `vars::run_ops`, затем один из трёх хвостов:
   - `location.proxy` → `proxy::forward`. `Method::CONNECT` здесь уже даёт 405.
   - `location.grpc` → `grpc::forward`. `Method::CONNECT` здесь уже даёт 405.
   - иначе файлы, и только GET/HEAD. Иной метод — 405.
4. Ответ проходит `reply::polish` (правка тела, gzip, диапазон, `add_header`, скорость).

UDP для HTTP/3 — отдельный приём рядом с TCP, не четвёртая ветка `route`. `Server::bind` открывает UDP только если у адреса вместе `listen … quic`, `ssl` и `http3 on`. Дальше `server` принимает `quinn::Incoming`, рукопожатие ограничено `quic_handshake_timeout`, и одно соединение отдаёт `http::serve_h3`. Файл идёт тем же `route` с запретом прокси, gRPC и приложений, затем `reply::polish`. Разбор директив: `fresh_http3`, `child_http3`, `is_http3_directive`, `apply_http3`. `known_directive` зовёт `is_http3_directive`. Имена `http3_stream_buffer_size`, `quic_bpf` и `quic_gso` туда не входят.

`stream { }` — отдельный корень, не четвёртая ветка `route` и не `http`. Имена `upstream` внутри `stream` не пересекаются с именами HTTP: `proxy_pass` потока смотрит только таблицу `stream`. Разбор: `fresh_stream`, `child_stream`, `is_stream_directive`, `apply_stream`, `parse_stream`. `known_directive` зовёт `is_stream_directive`. Приём: `stream::bind_doors`, затем `stream::accept_conn` и `stream::drive` для TCP (и для `unix:` под `cfg(unix)`), `stream::run_udp` для одной UDP-ассоциации. Склейка байт — `tokio::io::copy_bidirectional`. Доступ до `proxy_pass`: `access::rules_allow`, `access::client_ip`, `access::acquire_conn`. Имена `preread_buffer_size`, `proxy_buffer_size`, `proxy_socket_rcvbuf`, `proxy_socket_sndbuf`, `server_names_hash_bucket_size`, `server_names_hash_max_size`, `variables_hash_bucket_size` и `variables_hash_max_size` в `known_directive` не входят.

`mail { }` — отдельный корень, не ветка `route` и не `http`/`stream`. Разбор: `fresh_mail`, `child_mail`, `is_mail_directive`, `apply_mail`, `parse_mail`. `known_directive` зовёт `is_mail_directive`. `set_real_ip_from` (M1) — `mail_setting`/`apply_mail`, поля `MailDraft.real_ip_from`/`real_ip_from_here` (наследование, первая своя директива заменяет список); `real_ip_header`/`real_ip_recursive` сюда не входят и в mail отвергаются. `parse_mail_listen` возвращает `(SocketAddr, ssl, proxy_protocol)`; флаг идёт через `MailBuilt.listens` → `MailDoor` → `Bound` → `Incoming.proxy_protocol`. Приём: `mail::bind_doors`, затем `mail::accept_conn` и `mail::drive`. В `drive` до TLS/приветствия общий `server::proxy_protocol::read_header` с `session.command_timeout`; `Prefixed` (`mail/session.rs`) возвращает хвост в TLS/`talk`, а `server::proxy_protocol::scope(info, run)` держит `ProxyInfo` в task-local на всё соединение. `auth_request` читает `proxy_protocol::current()` и добавляет `Proxy-Protocol-*` после `Client-IP` до `Auth-SSL-Cert`. Доверие — по исходному socket peer против `Session.real_ip_from`; effective `peer` уходит в `talk`/`auth_request`/trace. После логина склейка — `tokio::io::copy_bidirectional`. STARTTLS собирает rustls через `tls::ring_provider`. M8 `smtp_greeting_delay`: `mail_setting`/`apply_mail`, `MailDraft.smtp_greeting_delay`/`_here` → `Session.greeting_delay`; `mail/protocol.rs::talk` при `greet && protocol == Smtp && !greeting_delay.is_zero()` делает `timeout(greeting_delay, io.read)` до greeting, ранние байты → `503 ...` и закрытие; после STARTTLS `talk(..., greet=false)`, поэтому второго greeting/задержки нет. M2 `proxy_protocol on|off`: `mail_setting`/`apply_mail`, `MailDraft.proxy_protocol`/`_here` → `Session.proxy_protocol_out`; `mail/tls.rs::drive` берёт `socket.local_addr().ok()` и передаёт через `talk` → `State.local_addr` → `Attempt.local_addr` (SMTP/POP3/IMAP); `mail/backend.rs::mail_proxy_v1_header(peer, local)` пишет строку в `authenticated_tunnel` после `proxy_ssl` handshake и до prelude; ошибка записи → reject и `End::error("io"/"timeout")` без prelude. M3a auth-маски: `mail_setting`/`apply_mail_auth_mask` для `smtp_auth`/`pop3_auth`/`imap_auth` → `Session.smtp_auth`/`pop3_auth`/`imap_auth`; `mail/auth.rs::{mail_auth_names,pop3_auth_names,AuthMethod}`; SMTP `ehlo_text`, POP3 `pop3_capa_text`, IMAP `imap_capability_text` вставляют рекламу по маскам; `auth_request` берёт `AuthMethod::as_str()` и экранирует `Auth-User`/`Auth-Pass` через `escape_mail_auth`; `apply_mail_auth_mask` — zero-arg/unknown/wrong-protocol reject, токены case-insensitive, повторы OR, первая директива уровня заменяет inherited. M3b effective creds/Auth-Salt: `AuthOutcome { login: Option<String>, passwd: Option<String> }` (Clone) и `Attempt { salt, login, passwd }`; `Attempt::plain` заполняет `login`/`passwd`, неplain-конструкторы M4–M6 дают `passwd=None`; `auth_exchange` после OK читает ответные `Auth-User`/`Auth-Pass` (`header_safe`, иначе protocol failure; отсутствие оставляет исходные); `auth_request` добавляет `Auth-Salt` после `Auth-Pass` только при `method != Plain` и наличии salt (`header_safe`). M4–M6 auth-механизмы: `mail/pop3.rs` — `pop3_greeting`/`generate_pop3_salt` (salt только при `apop|cram-md5`), `pop3_auth_capability`, `pop3_auth`, `pop3_auth_cram`, `pop3_auth_external`, `pop3_apop`, `pop3_backend_prelude`; `mail/imap.rs` — `imap_authenticate`, `imap_cram_salt`, `imap_login_literal`; `mail/smtp.rs` — `smtp_cram_md5`, `smtp_cram_salt`, `smtp_external`, `decode_cram_md5`. `protocol.rs::State.pop3_salt` + `MailClient { peer, local_addr, pop3_salt }` больше не `Copy`, `talk` принимает `&mut MailClient`; `tls.rs::drive` держит один `client_side`; `access::base64_encode` больше не `cfg(test)`; override-заголовки читает `auth::header_value_last` (последнее вхождение). M7 backend-диалог: `xclient`/`proxy_smtp_auth` — `mail_setting`/`apply_mail` → `Session.xclient`/`proxy_smtp_auth` (defaults true/false); `mail/backend.rs` — SMTP greeting/EHLO/XCLIENT/replay HELO/AUTH PLAIN/`smtp_auth none` MAIL-RCPT, POP3 USER/PASS reauth, IMAP `<tag> LOGIN` literals; `Attempt::{none,with_smtp,with_tag}`, поля `smtp_helo`/`smtp_esmtp`/`smtp_from`/`smtp_to`/`tag`, поле `prelude` удалено; `protocol.rs::State` хранит SMTP metadata; `mail_internal_error` и backend-диалоги ограничены `proxy_timeout`/`command_timeout`; `auth_request` добавляет `Auth-SMTP-Helo/From/To`. Имена `imap_client_buffer`, `smtp_client_buffer`, `proxy_buffer` и `ssl_conf_command` в `known_directive` не входят.

Новый протокол HTTP — четвёртая ветка в `route` рядом с `location.grpc`, плюс поле на `config::Location`. Сейчас у `Location` есть `files`, `proxy`, `grpc`, `app`. Одновременно заполнено не больше одного.

Склейка байт в обе стороны уже есть у ответа 101: `tokio::io::copy_bidirectional` в `proxy::forward`. Для CONNECT её повторяют, а не ищут заново. Назначение CONNECT — только апстрим этого `proxy_pass`, не хост из строки запроса.

## Разбор конфига

Всё в `src/nginx_conf.rs`. Новый `*_pass` повторяет gRPC, не прокси целиком.

| Что | Имя | Зачем |
|---|---|---|
| ошибка с файлом и строкой | `Placed::invalid` | текст «файл:строка: сообщение» |
| чужое имя | `known_directive` | нет в списке → «неизвестная директива» |
| имя известно, но не в этом блоке | `reject` | «директива {имя} не в этом блоке» |
| таймаут 1..=600 с | `one_time`, `check_duration` | не писать свой разбор времени |
| черновик http/server | `Inherit` | поле `grpc: GrpcDraft` |
| черновик location | `BuiltLocation` | `pass`, `grpc`, `draft`, `grpc_draft` |
| пустой черновик и копия вниз | `fresh_grpc`, `child_grpc` | дочерний список заголовков не затирает родителя, пока свой не задан |
| это наша директива | `is_grpc_directive` | вызывается в http, в server и в location |
| записать аргументы | `apply_grpc` | здесь же «ещё не принимается» |
| разобрать адрес | `parse_grpc_pass` | `grpc://` / `grpcs://`, без `$` |
| собрать рабочий тип | `build_grpc` | из `ParsedGrpc` и черновика в `grpc::open` |
| взаимоисключение | сборка location около `grpc_pass вместе с proxy_pass` | файлы, `proxy_pass` и `grpc_pass` вместе не живут |

`known_directive` в конце зовёт `is_grpc_directive`. Имя, которое надо отвергнуть фразой «ещё не принимается», всё равно входит в `is_grpc_directive`. Имя буфера, которое должно остаться неизвестным, не входит ни туда, ни в `known_directive`.

Правка тела — тот же набор: `fresh_body`, `child_body`, `is_body_directive`, `apply_body`. `known_directive` зовёт `is_body_directive`. Готовый фильтр — поле `Reply.body`. Его применяет `reply::polish`: charset, SSI, `sub_filter`, вставка файла, затем заголовки, gzip и скорость. Тело длиннее `client_max_body_size` не буферизуется.

Наследование: http вызывает `apply_*` на `Inherit`, server копирует через `child_*`, location копирует ещё раз. Новый префикс получает те же четыре функции: `fresh_*`, `child_*`, `is_*`, `apply_*`.

## Типы, которые уже можно вызывать

- `config::load(path)` — только текст nginx. `parse` — старый TOML для чужих тестов, новым кодом не пользоваться.
- `proxy::Group::live_addrs` — живые адреса upstream. `proxy::SetHeader` и `proxy::HeaderVal` — заголовок с шаблоном.
- Новые точки: CLI — `src/cli.rs` (`Action`/`parse_args`); переписывание заголовков ответа — `src/proxy/rewrite.rs` (вызывается до кэша); tracing env/батчи — `src/trace/config.rs`/`src/trace/export.rs`; `limit_except`/`internal` — `src/access.rs`/`src/http.rs`.
- `vars::parse_template(raw, allow_captures, known)` — `$имя` проверяется сразу. Неизвестное имя даёт «${имя}: ещё не принимается». Раскрытие в запросе: `Req::expand`.
- `http::text_response(status)` — короткий ответ без тела файла.
- `http::read_response(&mut socket)` — чтение ответа в тесте до EOF.
- `grpc::forward` — образец лимита тела до connect, 502 на обрыв после accept, 504 на таймаут, повтор только до начала ответа.

`proxy::forward` длинный: кэш, зеркало, slice. Для нового протокола его не читать. Образец — `grpc/` до `forward` и место, где выбирается следующий адрес.

## Как устроен тест gRPC

Модульные тесты лежат внизу своего файла, `#[cfg(test)]`. Живой сервер:

- временный каталог, файл `nginx.conf`, `config::load`, `Server::bind`, `local_addr`, `serve` на `CancellationToken`.
- конфиг-строка собирается функцией `conf` в `src/grpc/`: `events`, `http`, таймауты 2s, `server`, `listen`, `location /`.
- клиент — `TcpStream` и `http::read_response` с таймаутом 8 с. В запросе есть `Connection: close`.
- апстрим для быстрой ошибки принимает соединение и сбрасывает его. Закрытый порт на этой Windows часто не даёт отказ сразу, и тест тогда видит 504 вместо 502.
- отказ загрузки: `config::load` на тексте с лишней директивой, ошибка содержит имя директивы.

Повтор этого каркаса пишется в новом файле. Копировать все тесты `grpc/` не нужно.

## Первая часть открытого набора

Разбор: `fresh_extra`, `child_extra`, `is_extra_directive`, `apply_extra`. `known_directive` зовёт `is_extra_directive`. Имена `userid_flags`, `userid_mark`, `userid_p3p`, значение `userid v1` и `autoindex_format` `xml` или `jsonp` входят в список и дают «ещё не принимается». `secure_link` и `secure_link_md5` реализованы (P1) и дают `$secure_link`/`$secure_link_expires`; legacy `secure_link_secret` сохранён. `referer_hash_bucket_size` и `referer_hash_max_size` в список не входят.

Выбор файла — `static_answer` в `src/http.rs`. До открытия файла: `referer_blocked`, страница `stub_body`, затем `unlock_uri`. Каталог идёт в `random_regular` или `autoindex`. Кука — `userid_cookie`. Секрет ссылки и значение куки в журнал не пишутся. Путь остаётся внутри `root` или `alias`, как у обычного файла.

Счётчики лежат в `Live` на `Server`. `accepted` растёт на приёме соединения, `request` — на каждом HTTP-запросе. Reading, Writing и Waiting не считаются: в тексте статуса они 0.

## Вторая часть открытого набора

Те же `fresh_extra`, `child_extra`, `is_extra_directive`, `apply_extra`. В список входят `dav_methods`, `create_full_put_path`, `min_delete_depth`, `flv`, `mp4`, `mp4_start_key_frame`, а также `dav_access`, `mp4_limit_rate` и `mp4_limit_rate_after`: последние три дают «ещё не принимается». `mp4_buffer_size` и `mp4_max_buffer_size` в список не входят. `flv` и `mp4` только в location.

Ветка файла в `route`: GET и HEAD по-прежнему зовут `static_answer`. Если метод есть в `DavMethods`, зовётся `dav_answer`. Иной метод — 405. Запись: `begin_put`, затем `PendingPut::commit`. Чтение Destination: `destination_path`. Список: `propfind_xml`, и только после проверки Depth. Перемотка в `static_answer`: `query_start`, для MP4 `mp4_offset` по первым 1 МиБ. Путь остаётся внутри `root` или `alias`. Тело и `Authorization` в журнал не пишутся.

## Третья часть открытого набора

Те же `fresh_extra`, `child_extra`, `is_extra_directive`, `apply_extra`. В список входят `image_filter`, `image_filter_jpeg_quality`, `image_filter_webp_quality`, `image_filter_sharpen`, `image_filter_interlace`, `image_filter_transparency`, `xslt_stylesheet`, `xslt_param`, `xslt_string_param`, `xslt_types`, `xslt_last_modified`, `xml_external_entities` и `xml_entities`. `image_filter` только в location. `image_filter_buffer` в список не входит. `xml_external_entities on` не даёт стартовать.

Файл в `open_mapped`: если фильтр картинок включён, `filtered_file` читает тело до `client_max_body_size` и зовёт `filter_image`. Длиннее лимита — 413, хвост не читается. Заголовок JPEG, PNG, GIF или WebP смотрит `image_header`, без декодирования пикселей. Кадр шире 25_000_000 пикселей — 415, `decode_image` не вызывается. `rotate`, `resize` и `crop` декодируют после этой проверки и кодируют в исходный формат. `filtered_file` передаёт `jpeg_quality`, `webp_quality`, `image_interlace` и `image_transparency`. Если задан `xslt_stylesheet` и тип ответа входит в `xslt_types`, `transformed_file` так же режет тело лимитом и зовёт `transform_xml`. Резолвер файлов и сети не ставится. Внешняя сущность, `document()` и `xsl:include` вне каталога стиля — 500, цель не открывается. Тело в журнал не пишется.

## Четвёртая часть открытого набора

Те же `fresh_extra`, `child_extra`, `is_extra_directive`, `apply_extra`. `known_directive` зовёт `is_extra_directive`. В список входят `geoip_country`, `geoip_city`, `geoip_org`, `geoip_proxy`, `geoip_proxy_recursive`, `otel_trace`, `otel_trace_context`, `otel_service_name`, `otel_span_name`, `otel_span_attr`, `otel_resource_attr` и `otel_exporter`. `otel_trace` с `$` даёт «ещё не принимается». `geoip_country`, `geoip_city`, `geoip_org`, `geoip_proxy` и `geoip_proxy_recursive` только в http. В `stream` `geoip_org`, `geoip_proxy` и `geoip_proxy_recursive` дают «ещё не принимается»: они в `stream_unready`. База открывается в `GeoIp::install_country`, `GeoIp::install_city` и `GeoIp::install_org`. Поиск — `Req::builtin` по `$remote_addr` после `real_ip`; при доверенном адресе `GeoIp::lookup_addr` читает `X-Forwarded-For`. Span готовит `note_span` в `http::handle` и `answer_h3`; owned `SpanNote` хранится в `AccessBody`, а `emit_span` вызывается из `AccessBody::finish` с длительностью до конца тела. Тело, `Authorization`, `Cookie` и `Set-Cookie` в span не входят.

## Чего нет в коде и не надо искать

- Своего разбора кадров HTTP, HTTP/2, HPACK, QUIC.
- HTTP/2 к обычному `proxy_pass`. Он остаётся HTTP/1.1. HTTP/2 к апстриму есть только у `grpc_pass`.
- Сокет `unix:` в HTTP. В `stream` путь принимается, сам сокет открывается в `cfg(unix)` и проверяется `scripts/test-linux.ps1`.
- Выделения `keys_zone` и зон лимита массивом на указанный размер. `keys_zone=N` в `proxy_cache_path` — ленивый бюджет payload горячего RAM-слоя (одна запись ≤ `min(N, 1 МиБ)`), не карта ключей; `max_size` ограничивает диск. Зоны лимита — карта с потолком ключей.
