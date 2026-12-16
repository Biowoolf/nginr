# История изменений nginr

Формат основан на [Keep a Changelog 1.1.0](https://keepachangelog.com/ru/1.1.0/), версии — по [SemVer 2.0.0](https://semver.org/lang/ru/). Даты записываются в формате ISO 8601 (`ГГГГ-ММ-ДД`).

Исторические разделы сгруппированы по дате коммита. Это не релизы: тегов версий в репозитории нет, поэтому номера версий и ссылки на них не придумываются. Раздел `[Unreleased]` — единственное место для будущих изменений.

## Как вести

- Каждый следующий коммит, меняющий поведение, API, зависимости, сборку, CI, упаковку, документацию или тесты, в том же коммите дополняет `[Unreleased]`.
- Пункты коротко и по-русски описывают результат. Связанные изменения группируются по категориям: `Added` — новое; `Changed` — изменение поведения; `Deprecated` — скорое удаление; `Removed` — удаление; `Fixed` — исправление; `Security` — безопасность; `Refactor` — реорганизация без изменения поведения; `Docs` — документация; `Tests` — тесты и стенды; `Build` — зависимости, CI и упаковка.
- При выпуске записи из `[Unreleased]` переносятся в `## [X.Y.Z] — ГГГГ-ММ-ДД`: `X.Y.Z` выбирается по SemVer, дата означает дату выпуска, а `[Unreleased]` снова остаётся пустым. Версии появляются только вместе с настоящим выпуском.
- В исторической части возле пунктов в скобках указаны короткие SHA коммитов. Один SHA может встречаться в нескольких категориях, если коммит менял разные аспекты.

Минимальный шаблон новой записи:

```markdown
### Added
- Что появилось.

### Changed
- Что изменилось.

### Fixed
- Что исправлено.

### Security
- Что укреплено.
```

Остальные категории добавляйте, только если они применимы.

## [Unreleased]

### Added

- HTTP `listen ... proxy_protocol` для plain HTTP и HTTP/2 cleartext (H2c) с разбором PROXY v1/v2, строгой проверкой заголовков и доверенным `real_ip_header proxy_protocol`; добавлены `$proxy_protocol_addr`/`$proxy_protocol_port` и `$proxy_protocol_server_addr`/`$proxy_protocol_server_port`, а `real_ip_recursive` для заголовочного пути документирован. (3306fb2)
- gRPC: `grpc_bind`, `grpc_socket_keepalive`, перехват ответов через `error_page`, управление hide/pass/ignore заголовками, шаблоны `grpc_set_header` после access-фазы, mTLS-сертификаты, CRL, TLS 1.2 ciphers, `grpc_ssl_session_reuse`, динамический `grpc_ssl_name` и SNI. Остаются ограничения: `grpc_ignore_headers` сохраняется, но X-Accel не обрабатывается; `grpc_ssl_verify_depth` и `grpc_ssl_password_file` отвергаются.
- DNS-03-R: `resolver`/`resolver_timeout` в http `upstream` и `server ... resolve` включают TTL-динамическое переразрешение hostname без restart; адреса ротируются и перебираются по actual addr в `next_upstream`, keepalive-пул и passive health ключуются actual SocketAddr, приложения получают live addresses через upstream group. Ограничения: lazy refresh per request, без `zone`/SRV, last-known сохраняется при ошибках DNS, dynamic не подключён к gRPC/stream.
- FastCGI P2 slice: `*_next_upstream invalid_header` для FastCGI/SCGI/uWSGI, отдельная классификация invalid_header (bad CGI head/response head, bad record до headers, empty stdout, early END, oversized header >64KiB), `fastcgi_buffering` по-прежнему не реализован; Unix peers в http upstream (`server unix:/abs/path`) и keepalive-пул FastCGI для Unix через upstream keepalive. P2-03 остаётся open (buffering/cache), UPSTREAM-01 open.
- CACHE-04 range slice + CACHE-04b: `proxy_cache_max_range_offset` для http/server/location — большой Range сверх порога не сохраняется в кэш (но HIT читается), обход range-проверки через `cache_bypass`, nginx-семантика suffix/multi-range/invalid numbers; `use_temp_path on|off` теперь реально выбирает каталог временных файлов: on (default) — `proxy_temp_path` (default OS temp/`nginr-proxy-temp`), off — каталог cache zone. Публикация через rename с cross-device fallback copy+rename, без частично видимых cache entries; cleanup. CACHE-04 остаётся open: min_free/manager/loader/cache_purge не реализованы.
- P2-05a + autoindex complete slice: `autoindex_format html|json|jsonp|xml`, `autoindex_exact_size on|off` default on (HTML only, nginx rounding до K/M/G, размер полем), `autoindex_localtime on|off` default off (HTML only, request gmtoff с UTC fallback); JSON/XML exact/UTC unaffected; JSONP callback validation/128 limit/400/application/javascript wrapper, missing callback обычный JSON. +8 tests 894→902 (extra47). Autoindex options/format полностью закрыты; P2-05 остаётся open для WebDAV/image_filter/MMDB/GeoIP/empty_gif/browser/referer.
- P2-05b: `empty_gif` (location-only, точные 43GIF-байта, image/gif CL43/Last-Modified, GET/HEAD, conditional304/412, access/auth order, no file read); browser module (`modern_browser`/`ancient_browser`/`*_browser_value`, nginx masks Opera/msie/gecko/safari/konqueror, версии/unlisted/netscape4, $modern_browser/$ancient_browser/$msie); `valid_referers` parity (none/blocked/server_names/exact/wildcards/URI prefix/regex, $invalid_referer, static/DAV implicit403 only, proxy locations not auto-blocked). +10 tests 902→912; P2-05 остаётся open для WebDAV/image_filter/MMDB/MP4/FLV/GeoIP и др.
- P2-02a headers/sub_filter slice: `add_header_inherit on|off|merge` (default on; merge — собственные заголовки уровня первыми, затем parent effective; off убирает parent; local replace больше не принимается); множественные `sub_filter` с переменными в pattern и replacement, once/типы/`sub_filter_last_modified on|off` с nginx-валидаторами ETag/Last-Modified. +11 tests 912→923; P2-02 остаётся open для SSI/charset/addition/XSLT и др. Ограничения: buffered known CL, no streaming, upstream vars fail-open/архитектурный CL difference, HeaderMap duplicate-name order.
- P2-06a: `access_log` params `buffer=size`, `gzip[=level]`, `flush=time`, `if=condition` (params any order after format); per-path shared LogFile buffer, flush overflow/timer/shutdown/Drop last handle, complete gzip members, per-sink if suppression, synchronous per-path writer; graceful `flush_access_logs`. +5 lib tests 923→928; P2-06 остаётся open для syslog/OTel/error_log parameters.
- P2-05c WebDAV slice: `dav_access` user/group/all r|rw modes (file mode bits, dir derived execute class, defaults0600/0700, inherit/override, duplicates error, overwrite existing PUT changes target mode), chmod temp before rename, create_full_put_path/MKCOL dir modes; chunked PUT H1.1 TE chunked and H2 DATA no CL via shared client_body::buffer_request with client_body config/read_timeout, spill to client_body_temp_path, atomic commit after full body, abort/413/error cleanup preserves target; unknown H3 length not supported. +4 Windows tests 928→932; Unix-only mode test written but Linux verification pending (Windows not executed/Docker unavailable). P2-05 remains open for WebDAV properties/image/MMDB etc.
- P2-02b SSI/addition types и ssi_value_length: `ssi_types`/`addition_types` default text/html, nginx types-slot inheritance (first local replace inherited, same-level append unique, `*` absorbs); MIME gates SSI and add_before/after (status200); `ssi_value_length` default255, size syntax digits+k/K/m/M only, zero accepted, inherit/override/duplicate error; reduced SSI include param values backslash-decoded, >limit rejects whole directive not truncate. +4 tests 932→936; P2-02 remains open full SSI/charset/source_charset/XSLT etc. Limits `*` nonempty-MIME only vs nginx missing/empty, addition header validators clearing not implemented.
- P2-04a stream TLS slice: stream `server listen ... ssl` TCP with SNI cert selection/fallback default_server, post-handshake SNI server selection, shared HTTP TLS builder; stream server ssl_certificate/key/protocols/verify_client on|off|optional/client_certificate/trusted_certificate/crl/ciphers/prefer_server_ciphers/ecdh_curve/session_cache/session_timeout/session_tickets/alpn/handshake_timeout default60s; stream/server inherit/override, same-address shared TLS policy; handshake before routing/return/backend, plaintext/error/timeout closes; return after handshake. `proxy_ssl on|off` default off + certificate/key/crl/name/protocols/server_name/session_reuse/trusted_certificate/verify(default ON, explicit off warning)/ciphers/alpn; shared tls client profile/Stream owner/ALPN fingerprint; each upstream peer TLS, next_upstream handshake error retry payload unsent; rejects verify_depth/password_file/conf_command/certificate_cache/key_log and ssl+udp/unix/proxy_protocol/ssl_preread; stream arbitrary DNS names still unsupported. +12 tests 936→948; P2-04 remains open for stream map/set/geo/logs/bind/rates/half-close + mail TLS etc.
- P2-04b stream vars: shared `select_map`/`select_geo` matchers with HTTP; stream top-level `map`/`geo` (hostnames/volatile/include/regex captures/priority, CIDR/ranges/default), separate StreamVarsCatalog; stream server ordered `set`, repeated allowed, conflicts/reserved reject, refs forward/lazy; StreamVars lazy/cached/volatile/captures; six builtins remote_addr/remote_port/server_addr/server_port/server_name/ssl_preread_server_name per datagram UDP; generic Template for return; dynamic proxy_pass TCP/UDP after set only literal SocketAddr IPv4/[IPv6]:port or unix:path, invalid/hostname/group logs debug and closes no DNS/group resolution; proxy_ssl requires explicit proxy_ssl_name with dynamic, dynamic unix+ssl rejected. +9 tests 948→957; P2-04 remains open stream logs/rates/bind/half-close + mail TLS etc. Limits only six baseline builtins/no protocol/cipher vars/no access-log/trace attrs.
- P2-06b access_log syslog: HTTP access_log `syslog:` parser (server=host/IPv4/IPv6[addr]:port/hostname:port default514 or unix:/path cfg unix; DNS once config load), 24 facilities default local7, severities default info, ASCII tag<=32 default nginx, nohostname; params comma any order, duplicates/unknown/buffer/gzip/flush reject `logs to syslog cannot be buffered`; defaults combined/if/mixed file+syslog/inheritance/off; UDP/UNIX SOCK_DGRAM only lazy connected nonblocking send; RFC3164-like `<PRI>Mmm dd HH:MM:SS hostname tag: message` local English month/day, PRI facility*8+severity, no trailing newline, delivery error stderr never fails request, drop/reconnect no retry queue, no shutdown drain; hostname fallback sequence; DNS may block config load; Unix path max108. +9 tests 957→966; cfg(unix) AF_UNIX DGRAM test written NOT executed Windows/Linux unavailable (pending Linux); no TCP/nofail/escape. P2-06 remains open error_log syslog/OTel etc.
- P2-06c error_log syslog: `error_log syslog:server=...[,facility][,severity][,tag][,nohostname] [level]` reusing shared SyslogSink/parse_syslog_sink; DNS once config load/UDP+Unix DGRAM lazy nonblocking; facility default local7, configured severity accepted but ignored for error_log per nginx (PRI facility*8+event severity emerg0..debug7); tag<=32/default nginx/nohostname; duplicates/unknown/TCP/nofail/escape/buffer/gzip/flush/if/malformed/extra args reject, space after server= reject; levels exactly debug..emerg, removed warning alias, default error; multiple same-level targets accumulate with own levels, first own directive replaces inherited, off sentinel compatibility; single formatted YYYY/MM/DD HH:MM:SS [level] pid#0: message plus RFC3164 local header, no trailing newline; ErrorLogLayer most-verbose threshold fans per-target filter, access excluded, file/stderr/syslog coexist; delivery error stderr never request failure/no retry. +7 Windows lib tests 966→973; agent full 973 lib+16bin+2auth+12cli+9compat; own full serial 969+4 failed Windows excluded UDP ports WSAEACCES10013 (ports59505 etc/http3 retry60031) not product; cfg(unix) AF_UNIX DGRAM tests written NOT executed Windows/Linux pending. P2-06 remains open OTel/$otel_* etc.
- P2-04c stream proxy controls: stream/server `proxy_bind` static IPv4/`[IPv6][:port]`|off, `proxy_socket_keepalive` TCP SO_KEEPALIVE default off, `proxy_connect_timeout` default60s/ms/0 no timer cap365d (TCP connect, TLS handshake, UDP bind/connect/send), `proxy_timeout` default600s real inactivity reset on any successful read/write/0 disables/UDP reply wait, `proxy_upload_rate`/`proxy_download_rate` nginx k/K,m/M,g/G/0 unlimited invalid reject (TCP token bucket16KiB backpressure, UDP per-datagram pacing), `proxy_half_close` default off closes both on first EOF/on keeps reverse direction to own EOF and idle timeout; inherit/override/off/0 clear/duplicate errors; stream-only reject http/mail; static only reject vars/hostname/transparent; bind+keepalive before proxy_ssl; UDP per-upstream socket incl dynamic bind family mismatch skip. +15 stream tests 973→988 (parser/bind/TLS-upstream/SO_KEEPALIVE/zero connect timeout/backlog timeout/reset vs deadline/rates throttle24KiB16KiB/s/UDP pacing/half-close cases). Limits static only/no transparent/keepalive TCP only/cap365d/TLS half-close no dedicated test. Clippy fix 884b229 Unix symlink as_path already on main, Fixed bullet preserved. P2-04 remains open stream logs + mail TLS etc.
- P2-04d mail implicit TLS: mail `server listen address:port [ssl]` per-listener implicit TLS Door→Bound→Incoming with handshake before protocol greeting using mail timeout+shutdown cancellation; real TLS SMTP EHLO omits STARTTLS/AUTH LOGIN backend, POP3 STLS refused/USER PASS works, IMAP STARTTLS refused/LOGIN works; plaintext on TLS port closes no greeting/backend/listener healthy; mixed ssl+plain STARTTLS flow unchanged. Replaced mail-local TLS builder with shared crate::tls::build(TlsRequest); mail/server SslDraft inherit/override/duplicate error; ssl_certificate/key/protocols TLS1.2/1.3/ciphers exact allowlist+DHE warn/prefer_server_ciphers/ecdh_curve/session_cache/timeout/tickets/verify_client off|on|optional/client_certificate/trusted_certificate/crl; warnings to Config.warnings; STARTTLS same expanded builder. mTLS trusted works, absent/untrusted verify on rejects, optional allows absent, mandatory rustls handshake alert no greeting fail-closed. Reject optional_no_ca/verify_depth/dhparam/password_file/conf_command/session_ticket_key/certificate_compression, repeated ssl_certificate one chain only/no multi RSA/ECDSA, listen ssl ssl, Unix mail listeners, other listen options, duplicate address:port so no SNI; no ssl_handshake_timeout (mail timeout), ALPN empty, CAPA/CAPABILITY not added. +13 tests 988→1001 lib (mail25): parser defaults/inherit/override/missing cert key/dup options/unsupported; real TLS SMTP/POP3/IMAP auth; plaintext rejection; TLS1.3-only; mTLS on/optional; mixed implicit+STARTTLS listeners. One transient HTTP3 port-conflict run isolated/full rerun passed; own final serial1001 passed. P2-04 remains open other mail capabilities/auth/realip/resolver/proxy_ssl + stream logs.
- P2-04e mail capabilities: `smtp_capabilities`/`pop3_capabilities`/`imap_capabilities extension ...` nginx source verified no auto handling/all args verbatim; defaults smtp none/pop3 TOP USER UIDL/imap IMAP4 IMAP4rev1 UIDPLUS; `auto` literal token, quoted whitespace preserved one token; repeats same level append, first child replaces inherited; Session.capabilities default per protocol; wrong contexts/zero args/empty/whitespace-only/control chars (<0x20,DEL incl CR/LF/TAB) reject no count cap. SMTP adds only smtp_auth AUTH + STARTTLS last, EHLO order 250-server_name/custom/AUTH/STARTTLS, starttls-only omits AUTH, TLS/implicit no STARTTLS, HELO single250; existing `250 AUTH LOGIN PLAIN` order difference. POP3 CAPA +OK list/caps/STLS/.; STLS plaintext on|only before USER, hides USER only-only, no post-TLS; IMAP CAPABILITY * .../tag OK + STARTTLS plaintext on|only + LOGINDISABLED only-only, no over TLS, greeting untouched; CAPA/CAPABILITY extra args -ERR/tag BAD strict repo vs nginx ignore; SASL/AUTHENTICATE not advertised, *_auth reject. +14 mail tests 25→39 lib1001→1015; P2-04 remains open other mail auth/realip/resolver/proxy_ssl + stream logs.
- P2-04f mail proxy_ssl: mail/server `proxy_ssl on|off` default off, certificate/key/crl/name/protocols/server_name/session_reuse/trusted_certificate/verify/ciphers; per-directive mail→server inheritance/override/duplicates reject, paths relative config, variables reject; verify default ON secure convention explicit off warning, SNI OFF, resumption ON, TLS1.2+1.3, cipher exact allowlist/DHE warnings. Reuses shared tls::ClientTlsRequest/build_client_config, TlsClientOwner::Mail diagnostic prefix proxy_ssl, ALPN empty mail, ClientConfig once per mail server stored Session shared resumption. Nginx mail proxy_ssl is nginr extension modeled on stream semantics (no mail proxy_pass); backend dynamic auth_http Auth-Server/Auth-Port IP, default TLS name backend IP per connection, explicit literal name override, dynamic DNS names unsupported; server_name on SNI only DNS names (rustls omits IP). Runtime after auth_http success+TCP connect before protocol prelude: rustls handshake configured name/SNI/verify/mTLS/CRL/ciphers/protocols wraps all SMTP/POP3/IMAP proxied connections; handshake error protocol-appropriate reject when writable else close, timeout existing timeout end, cancel abort, prelude never written on failure/no auth fallback; trace child mail.backend_tls Client span verify/sni/mtls/version/alpn/error; plaintext authenticated_tunnel unchanged; TLS1.3 missing client cert fail-closed no backend app data/READY. Reject verify_depth/password_file/conf_command/certificate_cache/key_log/alpn, invalid on/off/name/vars/protocols/ciphers/duplicates/cert-without-key, verify off+trusted/crl. +15 mail tests1015→1030 (total1069): parser/runtime SMTP/POP3/IMAP backend TLS/default IP SAN/SNI/wrong CA-name no plaintext credentials/verify off/mTLS/session resumed vs full/CRL/TLS1.2 cipher/IMAP implicit+backend TLS/SMTP STARTTLS+backend TLS. P2-04 remains open other mail auth/realip/resolver + stream logs. Last built image iter50; Linux container build rust:1.100.1-bookworm cargo build --all-targets --locked + cargo clippy --all-targets --locked -- -D warnings exit0. Clippy fix80f4612 already committed.

### Docs

- Добавлен единый человекочитаемый changelog по всей git-истории с правилом обновлять этот раздел в каждом последующем коммите. (0e3112f)
- Удалены хвостовые пробелы в записях журнала оптимизации об upstream keepalive.

### Security

- gRPC TLS-проверка сертификата остаётся включённой по умолчанию; явный `grpc_ssl_verify off` теперь разрешён только с `NoCertificateVerification` и предупреждением, а сочетание с trusted certificate/CRL отвергается. Добавлены CRL с fail-closed истечением и точный allowlist TLS 1.2 ciphers.

### Changed

- UPSTREAM-01a: upstream `keepalive_time` (по умолчанию 1h, 0 допустим), `keepalive_requests` (1000) и `keepalive_timeout` теперь реально ограничивают HTTP-пул и FastCGI; пул учитывает created-at/requests/idle, закрывает соединения по lifetime/request limit и сохраняет reject-new при заполнении. Пассивный health-check стал half-open с единственной пробой, учитывает fail_timeout/max_fails (включая 0 и single-primary исключение), считает только настроенные `next_status`; stale pooled retry не штрафует peer. Это только срез UPSTREAM-01: zone/resolver/sticky и passive health для SCGI/uWSGI/memcached остаются открытыми.
- DNS-03-R: при ошибке refresh динамического upstream (включая NXDOMAIN/NODATA) сохраняется last-known набор адресов и удаляются только реально исчезнувшие адреса из health; это осознанное отличие от nginx 1.27.3 (там peers удаляются на NXDOMAIN). `resolve` принимается без `zone` — известное отклонение от nginx OSS.
- FastCGI/SCGI/uWSGI `invalid_header` теперь отдельный retry-класс: EOF/truncated до заголовка относится к `Error`, timeout — к timeout; после принятого valid CGI header попытка committed и не повторяется, соединение не возвращается в пул. SCGI/uWSGI malformed head трактуется как InvalidHeader; headerless stdout больше не отдаёт raw200. Unix keepalive разрешён только через upstream group, не direct `fastcgi_pass unix:`; HTTP/gRPC/stream balancers Unix peers игнорируют.
- CACHE-04: `proxy_cache_max_range_offset` отключает именно сохранение ответа, а не чтение свежего HIT; при range start ≥ threshold upstream получает запрос без Range и ответ не кэшируется; threshold0 отвергает любой Range; нераспарсиваемые bytes=abc/overflow остаются cacheable. `use_temp_path=on` (default) теперь реально пишет временные файлы cache response в `proxy_temp_path`, `off` — в cache zone path; оба пути публикуют через rename/cross-device copy+rename (raw OS EXDEV/16/17), ошибки чистят temp и не оставляют частичный cache entry.

### Fixed

- `fail_timeout` upstream разбирается как nginx-время в миллисекундах (0/250ms, предел 365d, default10s), `max_fails` default1; удалён старый ослабленный all-failed retry.
- Unix-only вызовы `std::os::unix::fs::symlink` в тестах HTTP-CORE/переменных передают явные `Path` (`as_path()`), устраняя clippy замечания на заимствование generic-аргументов, которые не видны в Windows-сборке.
- Unix-only проверка длины `unix:` syslog path заменяет `path.as_bytes().len()` на `path.len()`, устраняя `clippy::needless_as_bytes`, который воспроизводился только в Linux CI.

## История — 2026-12-16

### Added

- Тело клиента буферизуется в памяти с вытеснением во временные файлы; `client_body_buffer_size` и `client_body_temp_path` настраиваются, а `client_max_body_size` применяется в прокси и приложениях, включая chunked-тела и `Expect: 100-continue`. (7415817)
- `limit_conn_zone` и `limit_req_zone` принимают произвольные шаблоны ключей; `limit_req` получил `delay=N`, `limit_req_dry_run` и настройку уровня журнала, а задержка больше одной секунды перестала быть ошибкой. (71eeed6)
- Паритет SCGI и uWSGI: перехват ответов через `error_page`, лимиты повторов по времени и числу попыток, управление передачей заголовков и тела запроса, `uwsgi_modifier1`/`uwsgi_modifier2` и Unix-сокеты. Keepalive для этих протоколов намеренно не включается — в nginx его нет. (2022b30)
- Для memcached добавлены `memcached_gzip_flag`, `memcached_bind`, `memcached_socket_keepalive`, `memcached_next_upstream_timeout`/`_tries` и категории повторов `error|timeout|invalid_response|not_found|off`; ответы проверяются строже, а `error_page` перехватывает 404, 502 и ошибку подключения. (385965b)

### Changed

- Семантика `limit_req` приближена к nginx: `delay=N` задерживает только превышения после первых N, `nodelay` их не задерживает, а ожидание нескольких зон равно максимальному, а не сумме задержек. (71eeed6)
- Повторяющиеся `memcached_next_upstream` накапливают флаги; ошибка формата или `not_found` повторяются только до принятия `VALUE`, а не после начала тела. HEAD принимается, но остальные методы, кроме GET и HEAD, получают 405. (385965b)

### Security

- Введён отдельный лимит тела ответа для фильтров: `client_max_body_size 0` снимает ограничение с запроса, но не с распаковки `gunzip` и правки тела. Большой статический ответ с `sub_filter` не буферизуется и не подменяется, а распаковка, превысившая лимит, возвращает 500. (7415817)

### Tests

- Добавлены TRACE-PERF-01: стенд `scripts/bench_trace.py` с OTLP-коллектором, проверками валидности и отчётом фазы 1. Короткий smoke проверил механику, но серии получили `valid=false` из-за шума хоста; полный A/B и soak ещё не выполнены, поэтому задачу нельзя считать доказавшей бюджет. (71eeed6)

### Docs

- Задокументирована проверка multi-arch OCI-образа `linux/amd64` и `linux/arm64` под QEMU и сверка манифестов. ARM64 запускался от root; подтверждены только сборка, запуск и версия, а non-root проверен лишь на amd64. Публикация в registry, подписи и CI остаются незакрытыми, D2 не принят целиком. (46245f0)

## История — 2026-12-15

### Added

- Реализована сквозная иерархическая трассировка TRACE-001: корневой спан `http.request` и дочерние спаны доступа, маршрутизации, статики, кэша, прокси, gRPC, TLS, ACME, stream и mail; W3C `traceparent`, head-sampling и tail-сохранение ошибок, медленных запросов и 5xx, неблокирующий OTLP/HTTP JSON-экспорт через ограниченную очередь. По умолчанию `NGINR_TRACE_SAMPLE_PERCENT=0`, то есть сбор полностью выключен; тела, ключи и секреты в атрибуты не попадают. (864fc8d)
- Трассировка дополнена точными спанами фильтров тела, `access.check`, лимитов доступа, `app.*` для FastCGI/SCGI/uWSGI/memcached и исходящего TLS-handshake gRPC; добавлен OTLP/HTTP protobuf. (28f7994)
- Завершены хвосты TRACE: OTLP/gRPC, валидация и передача `tracestate`/`baggage`, режим `NGINR_TRACE_TAIL=errors|off` для head-only сбора, спаны `app.response_headers`/`app.response_body`, числовые атрибуты активных лимитов. (f52b6f5)
- Настройки очереди и батчей трассировки вынесены в `NGINR_TRACE_BATCH_SPANS` и `NGINR_TRACE_BATCH_INTERVAL_MS`; в JSON и Prometheus-метрики добавлены длина очереди, её пик, число и размер батчей. (735960e)
- Для OTLP-экспорта добавлены собственный CA через `NGINR_TRACE_CA_CERTIFICATE`, число повторов и экспоненциальная задержка; повторяются временные транспортные ошибки, HTTP 429/5xx и соответствующие gRPC-статусы. (010226a)
- `baggage` декодируется с проверкой percent-encoding, а собственный vendor-ключ добавляется в начало `tracestate` с вытеснением справа по лимитам W3C; значения baggage и tracestate не попадают в экспортируемые атрибуты. (367b7dc)
- Добавлены 15 гистограмм длительностей с приближёнными p50/p95/p99, состояние экспортёра трассировки в снимке метрик, HTTP-эндпоинт `/metrics` с Bearer-токеном для не-loopback адресов и публичный `/healthz`. (ce2ec04)
- Опубликован `/metrics/prometheus` в текстовом формате Prometheus с той же защитой, а также готовые конфигурация scrape, правила алертов и их описание. (f52b6f5)
- Добавлен необязательный периодический JSON-снимок показателей HTTP, кэшей, пулов gRPC и фаз upstream в журнал по `NGINR_METRICS_INTERVAL_MS`. (af13c03)
- Поддержаны `types`, `default_type` и `include mime.types`. Локальные блоки `types` дополняют унаследованную таблицу, а не заменяют её, как в nginx; встроенные MIME-типы и прежний fallback сохранены. (b193d28)
- Добавлены переменные запроса и ответа, `log_format` с экранированием, файловые `access_log` и `error_log` с наследованием и переопределением по уровням. (12a1bab)
- Реализованы `expires` и `gunzip`: последний распаковывает gzip-ответы для клиентов без поддержки gzip, проверяет целостность и ограничивает распаковку. (42124d5)
- Поддержаны HTTPS к обычному upstream и директивы `proxy_ssl_server_name`, `proxy_ssl_name`, `proxy_ssl_verify`, `proxy_ssl_trusted_certificate`, `proxy_ssl_protocols`, `proxy_ssl_certificate`/`_key`, `proxy_ssl_session_reuse`. Проверка сертификата включена по умолчанию и отличается этим от nginx; отключение выдаёт предупреждение. (a18d2ea)
- Добавлен серверный TLS-профиль: `ssl_verify_client on|off|optional`, `ssl_trusted_certificate`, `ssl_crl`, `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_ecdh_curve`, `ssl_session_cache`, `ssl_session_timeout` и `ssl_session_tickets`. Один verifier действует для TCP и QUIC; неподдерживаемые TLS-директивы отклоняются явно. (b90c9a2)
- Реализованы `secure_link`/`secure_link_md5`, `fastcgi_index`, `fastcgi_split_path_info` и переменные `$fastcgi_script_name`, `$fastcgi_path_info`. (decacbf)
- Добавлены `proxy_redirect`, `proxy_cookie_domain`, `proxy_cookie_path`, `proxy_cookie_flags`; переписывание заголовков происходит до сохранения ответа в кэш. (c604e45)
- Реализованы location-only `limit_except` и `internal`: внешний запрос в internal-location получает 404, а методы внутри `limit_except` используют собственную политику доступа. (735960e)
- Добавлен CLI уровня D0: `-h`/`--help`, `-V`/`--version` с необязательным commit, `-t`/`--test` без запуска сервера, `--print-default-config`, `--` и отдельные коды ошибок; добавлены man-страницы. (735960e)
- `auth_basic` понимает `{SHA}`, `{SSHA}`, `$apr1$` и bcrypt `$2a$/$2b$/$2y$` с constant-time сравнением. `proxy_cache_bypass`, `proxy_no_cache`, `proxy_cache_min_uses`, `proxy_cache_methods`, `proxy_cache_convert_head` и `$upstream_cache_status` получили реальную реализацию. (3c8390f)
- Добавлен `proxy_cache_lock` с `proxy_cache_lock_timeout` и `proxy_cache_lock_age`: одновременные холодные запросы к одному ключу объединяются, а запоздалый владелец не снимает чужой lock. (5dc1892)
- Реализованы `proxy_cache_revalidate`, `proxy_cache_background_update` и `proxy_cache_use_stale` с обновлением записи по ETag/Last-Modified в фоне и статусами `STALE`, `UPDATING`, `REVALIDATED`. (1074256)
- Добавлены пул keepalive для FastCGI по `fastcgi_keep_conn` и `upstream { keepalive N; }`, `upstream keepalive_timeout`, проверка завершения запроса перед возвратом в пул и ровно один прозрачный повтор для устаревшего соединения. (c59c97b)
- Реализованы `auth_request_set` с переменными ответа auth-подзапроса и отдельное ядро DNS: UDP/TCP, failover, CNAME, TTL-кэш, singleflight и отрицательное кэширование. (bc982ac)
- DNS-resolver подключён к прокси: `resolver` и `resolver_timeout` поддерживают TTL, балансировку адресов и повтор на другом адресе. Имя в `proxy_pass` разрешается через ОС на старте без resolver либо асинхронно на каждом запросе с ним; имена в `upstream` по-прежнему разворачиваются через ОС на старте. (437c8b8)
- Расширены `if` и `rewrite`: строковые и regex-операторы, проверки файлов, захваты, `last`/`break`, `rewrite_log`, абсолютные и относительные редиректы, ограничение цепочки внутренних редиректов и переменные `$document_root`/`$request_filename`. (010226a)
- Для FastCGI добавлены `fastcgi_intercept_errors`, `fastcgi_next_upstream_timeout`/`_tries`, `fastcgi_pass_request_headers` и `fastcgi_pass_request_body` с удалением hop-by-hop заголовков и явным приоритетом настроенных параметров. (6578b6a)
- В stream добавлен `return` для TCP/UDP, подстановка шести локальных переменных и работа с `ssl_preread`; пустой ответ закрывает соединение без отправки данных. (126d250)
- `proxy_buffering` и `proxy_request_buffering` стали реальными: тело запроса буферизуется в памяти или temp-файле и воспроизводится при повторе, ответ ограничивается буферами и при необходимости вытесняется во временный файл. Директивы `proxy_buffer_size`, `proxy_buffers`, `proxy_busy_buffers_size`, `proxy_max_temp_file_size`, `proxy_temp_file_write_size` и `proxy_temp_path` больше не являются compatibility hints. (5962f30)
- Добавлены `proxy_method`, `proxy_set_body`, `proxy_pass_request_headers`, `proxy_pass_request_body`, `proxy_pass_header`, `proxy_hide_header`, `proxy_ignore_headers` и раскрытие `proxy_set_header` после `auth_request`, в том числе с `auth_request_set`. (367b7dc)
- Для PHP-FPM добавлены недостающие переменные stock `fastcgi_params` (`$query_string`, `$server_protocol`, `$request_scheme`, `$realpath_root`, `$nginx_version`), `if_not_empty`, поиск относительного include сначала от каталога главного конфига и затем от каталога включающего файла, Unix-сокет для `fastcgi_pass` и прямое имя хоста. (7dae052)
- Добавлены `proxy_intercept_errors`, `proxy_ignore_client_abort`, `proxy_next_upstream_timeout`/`_tries`, отдельный флаг `invalid_header`, `proxy_limit_rate` и `proxy_force_ranges` с поддержкой 206 и 416. (27b03b1)
- Реализованы `proxy_bind`, `proxy_socket_keepalive`, привязка исходящего соединения для CONNECT-туннеля и ключевание пула с учётом bind/keepalive. (9c16347)
- Добавлены HTTP-переключатели `server_tokens`, `etag`, `if_modified_since`, `absolute_redirect`, `port_in_redirect`, `server_name_in_redirect`, `recursive_error_pages`, `disable_symlinks`, `merge_slashes`, `underscores_in_headers`, `ignore_invalid_headers`, `chunked_transfer_encoding`. (d84fe5b)
- `include` теперь раскрывается и внутри `map`/`geo`; добавлены `hostnames`, `volatile`, регистронезависимые точные ключи `map`, диапазоны `geo ranges;` и корректный приоритет шаблонов. (5d87540)

### Changed

- Пул HTTP/2 для gRPC переиспользует готовые соединения, ограничивает холодный старт одним подключением, хранит поколения и счётчики фаз; исправлены гонки и повтор после GOAWAY. (af13c03)
- Дисковый кэш прокси получил асинхронную запись, горячий RAM-слой с отдельным бюджетом и потоковую запись больших и chunked-ответов без буферизации всего тела; RAM-вытеснение не удаляет диск. (af13c03)
- Длинная статика читается блоками по 64 КиБ, а HTTP/2 нарезает их на DATA-кадры без копирования; access log H1/H2/H3 и длительность OTel-спана относятся к завершению тела с фактическими байтами и исходом. (af13c03)
- HTTP/1 использует vectored write без копирования тела в промежуточный буфер, а таймеры соединения создаются лениво и не перерабатываются на быстром пути. (ce2ec04)
- Узкий compatibility-профиль начал принимать 12 performance-директив как no-op с предупреждением только после проверки аргументов и контекста; остальные неподдерживаемые директивы по-прежнему останавливают загрузку конфига. (b193d28)

### Removed

- Удалена неподдерживаемая зависимость `rustls-pemfile` (RUSTSEC-2025-0134); разбор PEM переведён на `rustls_pki_types` из уже используемого `rustls-pki-types`. (3f2f765)

### Fixed

- Исправлены завершение HTTP/3 access log и длительность OTel-спана: запись выполняется после `FIN` или ошибки тела с фактическими `bytes_sent`, `duration_ms` и исходом, а не на этапе заголовков. (af13c03)
- Устранены гонки тестов gRPC с доставкой GOAWAY и платформенная предпосылка о размере backlog в тесте таймаута подключения прокси. (f300b66)

### Security

- Устранён обход обязательной mTLS по HTTP/3: общий клиентский verifier из `ssl_client_certificate` применяется и к TCP TLS, и к QUIC. (eb3a534)
- Исправлена критичная утечка исходников PHP: последний аргумент `try_files` больше не проверяется как файл, найденный `.php` передаётся приложению, а не статике, а `index` и `try_files` используют внутренние редиректы с проверкой пути. (dea7927)
- Введён allowlist атрибутов трассировки и проверка опасных значений; JSON- и protobuf-экспорт дополнительно фильтруют атрибуты, не пропуская чувствительные имена, переводы строк, учётные данные и тела. (9c16347)
- После удаления `rustls-pemfile` реальный `cargo audit` проходит без предупреждений и уязвимостей; Semgrep не находит замечаний, а намеренный bind стенда на все интерфейсы вынесен в `NGINR_BACKEND_HOST`. (3f2f765)

### Refactor

- Крупные модули разнесены по каталогам с сохранением публичных путей: `proxy`, `trace`, `metrics` (decacbf); `grpc`, `tls` (c604e45); `acme`, `mail`, `stream` (735960e); `reply`, `apps` (3c8390f).
- Продолжено разбиение исходников: `extra`, `server` (5dc1892), `proxy/tests` (c59c97b), `config` (6578b6a), `vars` (126d250). Добавлена карта кода `docs/code-layout.md`. (decacbf)
- `cargo fmt` применён к старым расхождениям форматирования в исходниках; после этого `cargo fmt --all -- --check` проходит. Поведение не менялось. (0ac5c8e)

### Docs

- Синхронизированы README, руководство, архитектура, план и указатели документации; добавлены `CONTRIBUTING.md`, `SECURITY.md` и постановка TRACE-001. (99fff74)
- Опубликованы результаты полной приёмки iter9, включая ограничения холодного proxy и stream/mail на стенде, и закрытие итерации. (234ee0f)
- Добавлен ADR о TLS-совместимости и HTTPS к upstream с матрицей поддерживаемых и отклоняемых директив. (42124d5)
- Добавлены план дистрибуции и упаковки (8b4dd3c), план закрытия пробелов открытого nginx (f52b6f5) и операционная доска backlog (c604e45).
- Добавлен отчёт о реальной проверке PHP-FPM на PHP 8.3.37 с найденными тогда блокерами и безопасными обходными конфигурациями. (367b7dc)
- Убраны хвостовые пробелы в журнале оптимизаций. (8f7f259)

### Tests

- Стенд сравнения и его тесты переработаны: асинхронные Python-апстримы с keep-alive и несколькими HTTP/2-потоками, постоянные TCP-соединения stream-клиента, изоляция mail-клиента в Docker-сети, общий прогрев перед измерениями и повторная приёмка. (ce2ec04)
- Добавлен набор COMPAT-01 из шести принятых шаблонов конфигурации и двенадцати отклоняемых случаев с ожидаемыми ошибками; он проверяет только загрузку конфигурации, а не сетевой трафик. (c59c97b)

### Build

- Добавлены конфигурации GitLab CI и GitHub Actions, закреплён Rust toolchain, зависимости Python, audit-образ и скрипт проверки безопасности. (99fff74)
- GitLab CI адаптирован к shell runner: Python-зависимости ставятся в `.ci-python` (36f8689), ночной smoke запускается нативно без Docker (7b463c7), native-скрипт сам подключает проектный `.ci-python` и показывает причину ошибки импорта (ba21e4e), проверка backend получает явный `PYTHONPATH` (e13228a), а запуск с `python -S` изолирован от системных site-packages (6b2f153).
- Добавлены прототипы пакетов deb/rpm на nFPM с systemd-юнитом, install-скриптами, SBOM CycloneDX и контрольными суммами; D1 остаётся частичным. (1074256)
- Добавлены OCI-прототипы D2: многоступенчатый образ с non-root runtime, compose и скрипты сборки; amd64-образ проверялся локально, позднее multi-arch сборка под QEMU была записана в документации. Публикация, подписи и принятие D2 не завершены. (c59c97b)
- Проверены systemd как PID1 в контейнерах, воспроизводимость ELF, deb/rpm и SBOM, добавлены скрипты подписи GPG/rpm/cosign. Это остаётся прототипом: релизные ключи, публикация и полная матрица не заведены, D1/D2 не приняты целиком. (437c8b8)
- Добавлена сборка детерминированных архивов tar.gz/zip без внешних зависимостей: фиксированные порядок, владельцы, права и даты, gzip с пустым именем, zip с POSIX-правами. Архивы проверены на реальных Linux- и Windows-бинарниках; без явного разрешения сборка требует LICENSE, а выпуск архивов не завершён. (010226a)
