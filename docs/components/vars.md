# Переменные и URI

**План:** [этап 8](../../plan.md)
**Тесты:** `src/vars/`, `cargo test`

## Назначение

Раскрывает `$имя` и `${имя}` в момент запроса. Результат — данные. Он не читается снова как конфиг.

Каталог разбит на `mod`/`template`/`parser`/`runtime`/`eval`/`script`/`log`/`helpers`/`tests`; прежние пути `crate::vars::*` реэкспортированы, 17 тестов сохранены.

## Контракты

- Неизвестное имя в директиве, которую мы раскрываем, — ошибка запуска «ещё не принимается», не пустая строка.
- `set`, `map`, `geo`, `split_clients`, `rewrite`, `return`, `add_header` раскрывают разрешённые переменные.
- `$` не подставляется в `root`, `alias`, пути сертификатов и `proxy_pass`.
- `rewrite` и захват из запроса не выходят из каталога location. Query/args следуют nginx-семантике (`?new` заменяет/добавляет, trailing `?` удаляет); `last`/`break` и лимит 10 внутренних переходов описаны в [user.md](../user.md). `rewrite_log` — debug target `rewrite`, значения санитизированы.
- `if`: `=`, `!=`, `~`, `~*`, `!~`, `!~*`, truthy и `-f`/`-d`/`-e`/`-x` с отрицанием; lhs только `$var`, rhs — шаблон. В теле только `set`/`rewrite`/`return`/`break`; вложенный `if`/`add_header`/`root`/`proxy_pass` отвергаются. Неизвестный оператор/`-z`/`!`/неверная арность — ошибка.
- Новые builtins `$document_root` и `$request_filename` вычисляются динамически после rewrite/hop; `..`, `:` и NUL дают пусто. Файловые тесты только stat; `-x` на Windows — по расширению.
- Обратная ссылка PCRE в шаблоне отвергается; неподдержанный Rust regex — ошибка. `$1`…`$9` в замене — захваты этого выражения; regex-паттерны не интерполируют переменные.
- Поле JSON из тела запроса не читается: в открытом nginx это njs, его нет.

- PHP P1 vars: `$query_string` alias `$args`; `$request_scheme` alias `$scheme`; `$server_protocol` = HTTP/1.0 или HTTP/1.1, H2 HTTP/2.0, H3 HTTP/3.0; `$nginx_version` = CARGO_PKG_VERSION 0.1.0 (documented difference); `$realpath_root` = canonicalize(document_root) если путь существует, иначе textual fallback. Они доступны stock nginx:stable `fastcgi_params` и Debian `fastcgi.conf`/snippet.

HTTP-CORE-01: `$http_*` lookup treats `-` and `_` as equivalent (`$http_x_private` finds `X_Private`); header map controlled by underscores_in_headers/ignore_invalid_headers; merge_slashes collapses decoded URI slash runs for `$uri`/location/note_span/log snapshot while raw `$request_uri`/query stay unchanged.

VARS-01 remainder: generic include всех контекстов incl map/geo/split_clients (prefix-first main config dir, fallback include dir; glob/nesting/depth/cycle checks/file:line). map exact case-insensitive (lower keys/source ASCII-lower; regex original case); `hostnames` `*.example.com`/`example.*`/`.example.com` apex+subdomains; priority exact>longest prefix>longest suffix>first regex>default; trailing dot strip only hostnames; invalid patterns/conflicts reject; `hostnames`/`volatile` repeated/args/escaped `\`, hostnames order-sensitive following entries; volatile recompute each use vs nonvolatile cached per request; regex skip empty source; map duplicate keys/default error (behavior change). geo ranges before CIDR/default; IPv4 inclusive sorted non-overlap; nested split old override inside; identical replace; partial/enclosing conflict error; reversed/invalid/IPv6 range reject; mixing ranges/CIDR reject; CIDR longest-prefix ties last-wins; later /0 shadows default family; duplicate default last-wins; IPv4-mapped IPv6 normalized; geo volatile/generic include; proxy/proxy_recursive/delete/hostnames reject; IPv6 ranges unsupported. split_clients include generic, hash unchanged. Runtime phases volatile vs cached after uri/args/assigned changes/set; reset per request; access_log/add_header. +9 tests.

LIMITS-01: generic `limit_conn_zone`/`limit_req_zone` key templates use `vars::parse_template` combination text/vars/map/geo/set/headers; empty key skipped; evaluated per zone after realip/location rewrite/set; stream keys peer IP. `limit.key_kind` restored: single `$binary_remote_addr` binary, single `$remote_addr` text, generic/template/literal template; conn/req spans and request span `limit.dry_run`; allowlist restored; limit.rate numeric/limit.active same.

EDGE-REALIP-01: builtins `$proxy_protocol_addr`, `$proxy_protocol_port`, `$proxy_protocol_server_addr`, `$proxy_protocol_server_port` доступны trusted и untrusted во всех шаблонах; UNKNOWN/LOCAL/UNIX/UNSPEC → пустые значения, адрес не заменяется. Нет `$realip_remote_addr`/`$realip_remote_port`/`$proxy_protocol_protocol`/`$proxy_protocol_tlv_*`. Header realip `real_ip_recursive`: `set_real_ip_from` trusted neighbor; default X-Real-IP or XFF; untrusted ignores header, malformed leaves socket peer; X-Real-IP one addr/header (repeated appended), XFF comma split/repeated appended; off default rightmost, on right-to-left skip trusted take first untrusted/all trusted→socket peer; header path remote_port unchanged; proxy_protocol trusted path updates port.

P2-05b edge slice (P2-05 remains open for WebDAV/image_filter/MMDB/MP4/FLV/GeoIP etc): empty_gif location-only (http/server reject), exact43 bytes base64 R0lGODlhAQABAIABAAAAAP///yH5BAEAAAEALAAAAAABAAEAAAICTAEAOw==, 200 image/gif CL43 Last-Modified Mon,28Sep1970 06:00:00 GMT, no ETag/Range/Accept-Ranges; GET/HEAD only other405; conditional IMS/INM304, If-Match/If-Unmodified-Since412; no root/file read; after access/internal/limit_except/auth_basic; rewrite last internal works; repeated empty_gif location accepted; combinations proxy/grpc/app reject; try_files/index not executed. Browser modern_browser/ancient_browser/modern_browser_value/ancient_browser_value http/server/location; built-in masks exactly nginx opera,msie,gecko,safari,konqueror (firefox/chrome NOT masks reject unknown); versions X/X.X/X.X.X/X.X.X.X, sorting Opera first, auto Opera version4001000000, unlisted,netscape4; values default1; inheritance own modern/ancient set replaces inherited values inherited separately; unlisted without explicit rules not inherit parent modern list. Vars $modern_browser,$ancient_browser,$msie only (no $gecko); $msie ngx_process_user_agent "MSIE "+char no Opera case-sensitive. Work in rewrite/if/return/add_header/proxy/fastcgi/access_log; server-level if Site.extra. Referer valid_referers none|blocked|server_names|exact|*.example.com (only subdomains)|.example.com (apex+sub)|example.*|example.com/ok URI prefix|regex ~...; caseless search after scheme; lowercase host/port dropped/userinfo invalid; path from first / after host[:port] case-sensitive; shorter11 bytes not recognized scheme→blocked; regex-only allowed. Config server/location only (http error), multiple same level accumulate, own location replaces inherited, none/blocked without host rule reject, conflicting keys reject, server_names uses enclosing server names finalize. $invalid_referer "1" invalid else empty; rewrite/if/return/add_header/server if/access_log; implicit403 for static/DAV existing project extension preserved; proxy locations do not auto-block like nginx. referer_hash_bucket_size/max unknown per directives.tsv memory/buffers. Site.extra + LogSnapshot.extra wiring/Site literals updated. Limits regex Rust bytes PCRE subset (backrefs config error); access-log snapshot location by original decoded URI (internal redirect other rules may log original); empty_gif try_files/index not executed. +10 tests 902→912 covering all. Last built image iter49.

## Зависимости

Крейт `regex`. Ключ кэша и заголовки прокси берут шаблон отсюда.

## Журнал

`$http_authorization` можно подставить в ответ, в журнал доступа он не пишется. `rewrite_log` не печатает набор заголовков.
