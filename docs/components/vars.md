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

## Зависимости

Крейт `regex`. Ключ кэша и заголовки прокси берут шаблон отсюда.

## Журнал

`$http_authorization` можно подставить в ответ, в журнал доступа он не пишется. `rewrite_log` не печатает набор заголовков.
