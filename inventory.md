# Директивы nginx

Снято со страниц nginx.org 2026-12-12. Источник списка — [алфавитный указатель](https://nginx.org/en/docs/dirindex.html). Синтаксис, значение по умолчанию и контекст взяты со страницы модуля. Сырой HTML лежит в `raw/`.

Колонка среза — первый проход: снято то, что настраивает память, цикл событий и чужие рантаймы. Правило и списки — в `dropped.md`. Оставшееся — в `kept.md`.

Всего записей: 1011.

## ngx_http_access_module

Страница: https://nginx.org/en/docs/http/ngx_http_access_module.html

- `allow` — остаётся — открытый код. Синтаксис: `allow address | CIDR | unix: | all;` По умолчанию: —. Контекст: http, server, location, limit_except.
- `deny` — остаётся — открытый код. Синтаксис: `deny address | CIDR | unix: | all;` По умолчанию: —. Контекст: http, server, location, limit_except.

## ngx_http_acme_module

Страница: https://nginx.org/en/docs/http/ngx_http_acme_module.html

Пометка на странице: The source code of the module is available here. Download and install instructions are available here. The module is also available in a prebuilt nginx-module-acme package and in nginx-plus-module-acme package as part of our commercial subscription since 1.

- `accept_terms_of_service` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `accept_terms_of_service;` По умолчанию: —. Контекст: acme_issuer.
- `account_key` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `account_key alg[:size] | file;` По умолчанию: —. Контекст: acme_issuer.
- `acme_certificate` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `acme_certificate issuer [identifier ...] [key=alg[:size]];` По умолчанию: —. Контекст: server.
- `acme_issuer` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `acme_issuer name { ... }` По умолчанию: —. Контекст: http.
- `acme_shared_zone` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `acme_shared_zone zone=name:size;` По умолчанию: acme_shared_zone zone=ngx_acme_shared:256k;. Контекст: http.
- `challenge` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `challenge type;` По умолчанию: challenge http-01;. Контекст: acme_issuer.
- `common_name_in_csr` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `common_name_in_csr on | off;` По умолчанию: common_name_in_csr off;. Контекст: acme_issuer.
- `contact` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `contact URL;` По умолчанию: —. Контекст: acme_issuer.
- `external_account_key` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `external_account_key kid file;` По умолчанию: —. Контекст: acme_issuer.
- `preferred_chain` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `preferred_chain name;` По умолчанию: —. Контекст: acme_issuer.
- `profile` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `profile name [require];` По умолчанию: —. Контекст: acme_issuer.
- `ssl_trusted_certificate` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `ssl_trusted_certificate file;` По умолчанию: —. Контекст: acme_issuer.
- `ssl_verify` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `ssl_verify on | off;` По умолчанию: ssl_verify on;. Контекст: acme_issuer.
- `state_path` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `state_path path | off;` По умолчанию: state_path acme_<issuer>;. Контекст: acme_issuer.
- `uri` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `uri uri;` По умолчанию: —. Контекст: acme_issuer.

## ngx_http_addition_module

Страница: https://nginx.org/en/docs/http/ngx_http_addition_module.html

- `add_after_body` — остаётся — открытый код. Синтаксис: `add_after_body uri;` По умолчанию: —. Контекст: http, server, location.
- `add_before_body` — остаётся — открытый код. Синтаксис: `add_before_body uri;` По умолчанию: —. Контекст: http, server, location.
- `addition_types` — остаётся — открытый код. Синтаксис: `addition_types mime-type ...;` По умолчанию: addition_types text/html;. Контекст: http, server, location.

## ngx_http_api_module

Страница: https://nginx.org/en/docs/http/ngx_http_api_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `api` — остаётся — NGINX Plus. Синтаксис: `api [write=on|off];` По умолчанию: —. Контекст: location.
- `status_zone` — остаётся — NGINX Plus. Синтаксис: `status_zone zone;` По умолчанию: —. Контекст: server, location, if in location.

## ngx_http_auth_basic_module

Страница: https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html

- `auth_basic` — остаётся — открытый код. Синтаксис: `auth_basic string | off;` По умолчанию: auth_basic off;. Контекст: http, server, location, limit_except.
- `auth_basic_user_file` — остаётся — открытый код. Синтаксис: `auth_basic_user_file file;` По умолчанию: —. Контекст: http, server, location, limit_except.

## ngx_http_auth_jwt_module

Страница: https://nginx.org/en/docs/http/ngx_http_auth_jwt_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `auth_jwt` — остаётся — NGINX Plus. Синтаксис: `auth_jwt string [token=$variable] | off;` По умолчанию: auth_jwt off;. Контекст: http, server, location, limit_except.
- `auth_jwt_claim_set` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_claim_set $variable name ...;` По умолчанию: —. Контекст: http.
- `auth_jwt_header_set` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_header_set $variable name ...;` По умолчанию: —. Контекст: http.
- `auth_jwt_key_cache` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_key_cache time [refresh_on_miss];` По умолчанию: auth_jwt_key_cache 0;. Контекст: http, server, location.
- `auth_jwt_key_file` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_key_file file;` По умолчанию: —. Контекст: http, server, location, limit_except.
- `auth_jwt_key_request` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_key_request uri;` По умолчанию: —. Контекст: http, server, location, limit_except.
- `auth_jwt_leeway` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_leeway time;` По умолчанию: auth_jwt_leeway 0s;. Контекст: http, server, location.
- `auth_jwt_require` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_require $value ... [error=401 | 403] ;` По умолчанию: —. Контекст: http, server, location, limit_except.
- `auth_jwt_type` — остаётся — NGINX Plus. Синтаксис: `auth_jwt_type signed | encrypted | nested;` По умолчанию: auth_jwt_type signed;. Контекст: http, server, location, limit_except.

## ngx_http_auth_request_module

Страница: https://nginx.org/en/docs/http/ngx_http_auth_request_module.html

- `auth_request` — остаётся — открытый код. Синтаксис: `auth_request uri | off;` По умолчанию: auth_request off;. Контекст: http, server, location.
- `auth_request_set` — остаётся — открытый код. Синтаксис: `auth_request_set $variable value;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_auth_require_module

Страница: https://nginx.org/en/docs/http/ngx_http_auth_require_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `auth_require` — остаётся — NGINX Plus. Синтаксис: `auth_require $value ... [error=4xx | 5xx] ;` По умолчанию: auth_require off;. Контекст: http, server, location, limit_except.

## ngx_http_autoindex_module

Страница: https://nginx.org/en/docs/http/ngx_http_autoindex_module.html

- `autoindex` — остаётся — открытый код. Синтаксис: `autoindex on | off;` По умолчанию: autoindex off;. Контекст: http, server, location.
- `autoindex_exact_size` — остаётся — открытый код. Синтаксис: `autoindex_exact_size on | off;` По умолчанию: autoindex_exact_size on;. Контекст: http, server, location.
- `autoindex_format` — остаётся — открытый код. Синтаксис: `autoindex_format html | xml | json | jsonp;` По умолчанию: autoindex_format html;. Контекст: http, server, location.
- `autoindex_localtime` — остаётся — открытый код. Синтаксис: `autoindex_localtime on | off;` По умолчанию: autoindex_localtime off;. Контекст: http, server, location.

## ngx_http_browser_module

Страница: https://nginx.org/en/docs/http/ngx_http_browser_module.html

- `ancient_browser` — остаётся — открытый код. Синтаксис: `ancient_browser string ...;` По умолчанию: —. Контекст: http, server, location.
- `ancient_browser_value` — остаётся — открытый код. Синтаксис: `ancient_browser_value string;` По умолчанию: ancient_browser_value 1;. Контекст: http, server, location.
- `modern_browser` — остаётся — открытый код. Синтаксис: `modern_browser browser version; modern_browser unlisted;` По умолчанию: —. Контекст: http, server, location.
- `modern_browser_value` — остаётся — открытый код. Синтаксис: `modern_browser_value string;` По умолчанию: modern_browser_value 1;. Контекст: http, server, location.

## ngx_http_charset_module

Страница: https://nginx.org/en/docs/http/ngx_http_charset_module.html

- `charset` — остаётся — открытый код. Синтаксис: `charset charset | off;` По умолчанию: charset off;. Контекст: http, server, location, if in location.
- `charset_map` — остаётся — открытый код. Синтаксис: `charset_map charset1 charset2 { ... }` По умолчанию: —. Контекст: http.
- `charset_types` — остаётся — открытый код. Синтаксис: `charset_types mime-type ...;` По умолчанию: charset_types text/html text/xml text/plain text/vnd.wap.wml application/javascript application/rss+xml;. Контекст: http, server, location.
- `override_charset` — остаётся — открытый код. Синтаксис: `override_charset on | off;` По умолчанию: override_charset off;. Контекст: http, server, location, if in location.
- `source_charset` — остаётся — открытый код. Синтаксис: `source_charset charset;` По умолчанию: —. Контекст: http, server, location, if in location.

## ngx_http_core_module

Страница: https://nginx.org/en/docs/http/ngx_http_core_module.html

- `absolute_redirect` — остаётся — открытый код. Синтаксис: `absolute_redirect on | off;` По умолчанию: absolute_redirect on;. Контекст: http, server, location.
- `aio` — снят: память и буферы — открытый код. Синтаксис: `aio on | off | threads[=pool];` По умолчанию: aio off;. Контекст: http, server, location.
- `aio_write` — снят: память и буферы — открытый код. Синтаксис: `aio_write on | off;` По умолчанию: aio_write off;. Контекст: http, server, location.
- `alias` — остаётся — открытый код. Синтаксис: `alias path;` По умолчанию: —. Контекст: location.
- `auth_delay` — остаётся — открытый код. Синтаксис: `auth_delay time;` По умолчанию: auth_delay 0s;. Контекст: http, server, location.
- `chunked_transfer_encoding` — остаётся — открытый код. Синтаксис: `chunked_transfer_encoding on | off;` По умолчанию: chunked_transfer_encoding on;. Контекст: http, server, location.
- `client_body_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `client_body_buffer_size size;` По умолчанию: client_body_buffer_size 8k|16k;. Контекст: http, server, location.
- `client_body_early_read` — остаётся — открытый код. Синтаксис: `client_body_early_read string ...;` По умолчанию: —. Контекст: http, server.
- `client_body_in_file_only` — остаётся — открытый код. Синтаксис: `client_body_in_file_only on | clean | off;` По умолчанию: client_body_in_file_only off;. Контекст: http, server, location.
- `client_body_in_single_buffer` — снят: память и буферы — открытый код. Синтаксис: `client_body_in_single_buffer on | off;` По умолчанию: client_body_in_single_buffer off;. Контекст: http, server, location.
- `client_body_temp_path` — остаётся — открытый код. Синтаксис: `client_body_temp_path path [level1 [level2 [level3]]];` По умолчанию: client_body_temp_path client_body_temp;. Контекст: http, server, location.
- `client_body_timeout` — остаётся — открытый код. Синтаксис: `client_body_timeout time;` По умолчанию: client_body_timeout 60s;. Контекст: http, server, location.
- `client_header_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `client_header_buffer_size size;` По умолчанию: client_header_buffer_size 1k;. Контекст: http, server.
- `client_header_timeout` — остаётся — открытый код. Синтаксис: `client_header_timeout time;` По умолчанию: client_header_timeout 60s;. Контекст: http, server.
- `client_max_body_size` — остаётся — открытый код. Синтаксис: `client_max_body_size size;` По умолчанию: client_max_body_size 1m;. Контекст: http, server, location.
- `connection_pool_size` — снят: память и буферы — открытый код. Синтаксис: `connection_pool_size size;` По умолчанию: connection_pool_size 256|512;. Контекст: http, server.
- `default_type` — остаётся — открытый код. Синтаксис: `default_type mime-type;` По умолчанию: default_type text/plain;. Контекст: http, server, location.
- `directio` — снят: память и буферы — открытый код. Синтаксис: `directio size | off;` По умолчанию: directio off;. Контекст: http, server, location.
- `directio_alignment` — снят: память и буферы — открытый код. Синтаксис: `directio_alignment size;` По умолчанию: directio_alignment 512;. Контекст: http, server, location.
- `disable_symlinks` — остаётся — открытый код. Синтаксис: `disable_symlinks off; disable_symlinks on | if_not_owner [from=part];` По умолчанию: disable_symlinks off;. Контекст: http, server, location.
- `early_hints` — остаётся — открытый код. Синтаксис: `early_hints string ...;` По умолчанию: —. Контекст: http, server, location.
- `error_log_tag` — остаётся — директива только в NGINX Plus. Синтаксис: `error_log_tag name value;` По умолчанию: —. Контекст: http, server, location.
- `error_page` — остаётся — открытый код. Синтаксис: `error_page code ... [=[response]] uri;` По умолчанию: —. Контекст: http, server, location, if in location.
- `etag` — остаётся — открытый код. Синтаксис: `etag on | off;` По умолчанию: etag on;. Контекст: http, server, location.
- `http` — остаётся — открытый код. Синтаксис: `http { ... }` По умолчанию: —. Контекст: main.
- `if_modified_since` — остаётся — открытый код. Синтаксис: `if_modified_since off | exact | before;` По умолчанию: if_modified_since exact;. Контекст: http, server, location.
- `ignore_invalid_headers` — остаётся — открытый код. Синтаксис: `ignore_invalid_headers on | off;` По умолчанию: ignore_invalid_headers on;. Контекст: http, server.
- `internal` — остаётся — открытый код. Синтаксис: `internal;` По умолчанию: —. Контекст: location.
- `keepalive_disable` — остаётся — открытый код. Синтаксис: `keepalive_disable none | browser ...;` По умолчанию: keepalive_disable msie6;. Контекст: http, server, location.
- `keepalive_min_timeout` — остаётся — открытый код. Синтаксис: `keepalive_min_timeout timeout;` По умолчанию: keepalive_min_timeout 0;. Контекст: http, server, location.
- `keepalive_requests` — остаётся — открытый код. Синтаксис: `keepalive_requests number;` По умолчанию: keepalive_requests 1000;. Контекст: http, server, location.
- `keepalive_time` — остаётся — открытый код. Синтаксис: `keepalive_time time;` По умолчанию: keepalive_time 1h;. Контекст: http, server, location.
- `keepalive_timeout` — остаётся — открытый код. Синтаксис: `keepalive_timeout timeout [header_timeout];` По умолчанию: keepalive_timeout 75s;. Контекст: http, server, location.
- `large_client_header_buffers` — снят: память и буферы — открытый код. Синтаксис: `large_client_header_buffers number size;` По умолчанию: large_client_header_buffers 4 8k;. Контекст: http, server.
- `limit_except` — остаётся — открытый код. Синтаксис: `limit_except method ... { ... }` По умолчанию: —. Контекст: location.
- `limit_rate` — остаётся — открытый код. Синтаксис: `limit_rate rate;` По умолчанию: limit_rate 0;. Контекст: http, server, location, if in location.
- `limit_rate_after` — остаётся — открытый код. Синтаксис: `limit_rate_after size;` По умолчанию: limit_rate_after 0;. Контекст: http, server, location, if in location.
- `lingering_close` — остаётся — открытый код. Синтаксис: `lingering_close off | on | always;` По умолчанию: lingering_close on;. Контекст: http, server, location.
- `lingering_time` — остаётся — открытый код. Синтаксис: `lingering_time time;` По умолчанию: lingering_time 30s;. Контекст: http, server, location.
- `lingering_timeout` — остаётся — открытый код. Синтаксис: `lingering_timeout time;` По умолчанию: lingering_timeout 5s;. Контекст: http, server, location.
- `listen` — остаётся — открытый код. Синтаксис: `listen address[:port] [default_server] [ssl] [http2 | quic] [proxy_protocol] [setfib=number] [fastopen=number] [backlog=number] [rcvbuf=size] [sndbuf=size] [accept_filter=filter] [deferred] [bind] [ipv6only=on|off] [reuseport] [multipath] [so_keepalive=on|off|[keepidle]:[keepintvl]:[keepcnt]]; listen port [default_server] [ssl] [http2 | quic] [proxy_protocol] [setfib=number] [fastopen=number] [backlog=number] [rcvbuf=size] [sndbuf=size] [accept_filter=filter] [deferred] [bind] [ipv6only=on|off] [reuseport] [multipath] [so_keepalive=on|off|[keepidle]:[keepintvl]:[keepcnt]]; listen unix:path [default_server] [ssl] [http2 | quic] [proxy_protocol] [backlog=number] [rcvbuf=size] [sndbuf=size] [accept_filter=filter] [deferred] [bind] [so_keepalive=on|off|[keepidle]:[keepintvl]:[keepcnt]];` По умолчанию: listen *:80 | *:8000;. Контекст: server.
- `location` — остаётся — открытый код. Синтаксис: `location [ = | ~ | ~* | ^~ ] uri { ... } location $variable { ... } location @name { ... }` По умолчанию: —. Контекст: server, location.
- `log_not_found` — остаётся — открытый код. Синтаксис: `log_not_found on | off;` По умолчанию: log_not_found on;. Контекст: http, server, location.
- `log_subrequest` — остаётся — открытый код. Синтаксис: `log_subrequest on | off;` По умолчанию: log_subrequest off;. Контекст: http, server, location.
- `max_headers` — остаётся — открытый код. Синтаксис: `max_headers number;` По умолчанию: max_headers 1000;. Контекст: http, server.
- `max_ranges` — остаётся — открытый код. Синтаксис: `max_ranges number;` По умолчанию: —. Контекст: http, server, location.
- `merge_slashes` — остаётся — открытый код. Синтаксис: `merge_slashes on | off;` По умолчанию: merge_slashes on;. Контекст: http, server.
- `msie_padding` — остаётся — открытый код. Синтаксис: `msie_padding on | off;` По умолчанию: msie_padding on;. Контекст: http, server, location.
- `msie_refresh` — остаётся — открытый код. Синтаксис: `msie_refresh on | off;` По умолчанию: msie_refresh off;. Контекст: http, server, location.
- `open_file_cache` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache off; open_file_cache max=N [inactive=time];` По умолчанию: open_file_cache off;. Контекст: http, server, location.
- `open_file_cache_errors` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache_errors on | off;` По умолчанию: open_file_cache_errors off;. Контекст: http, server, location.
- `open_file_cache_min_uses` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache_min_uses number;` По умолчанию: open_file_cache_min_uses 1;. Контекст: http, server, location.
- `open_file_cache_valid` — снят: память и буферы — открытый код. Синтаксис: `open_file_cache_valid time;` По умолчанию: open_file_cache_valid 60s;. Контекст: http, server, location.
- `output_buffers` — снят: память и буферы — открытый код. Синтаксис: `output_buffers number size;` По умолчанию: output_buffers 2 32k;. Контекст: http, server, location.
- `port_in_redirect` — остаётся — открытый код. Синтаксис: `port_in_redirect on | off;` По умолчанию: port_in_redirect on;. Контекст: http, server, location.
- `postpone_output` — снят: память и буферы — открытый код. Синтаксис: `postpone_output size;` По умолчанию: postpone_output 1460;. Контекст: http, server, location.
- `read_ahead` — снят: память и буферы — открытый код. Синтаксис: `read_ahead size;` По умолчанию: read_ahead 0;. Контекст: http, server, location.
- `recursive_error_pages` — остаётся — открытый код. Синтаксис: `recursive_error_pages on | off;` По умолчанию: recursive_error_pages off;. Контекст: http, server, location.
- `request_pool_size` — снят: память и буферы — открытый код. Синтаксис: `request_pool_size size;` По умолчанию: request_pool_size 4k;. Контекст: http, server.
- `reset_timedout_connection` — остаётся — открытый код. Синтаксис: `reset_timedout_connection on | off;` По умолчанию: reset_timedout_connection off;. Контекст: http, server, location.
- `resolver` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `resolver address ... [valid=time] [ipv4=on|off] [ipv6=on|off] [status_zone=zone];` По умолчанию: —. Контекст: http, server, location.
- `resolver_timeout` — остаётся — открытый код. Синтаксис: `resolver_timeout time;` По умолчанию: resolver_timeout 30s;. Контекст: http, server, location.
- `root` — остаётся — открытый код. Синтаксис: `root path;` По умолчанию: root html;. Контекст: http, server, location, if in location.
- `satisfy` — остаётся — открытый код. Синтаксис: `satisfy all | any;` По умолчанию: satisfy all;. Контекст: http, server, location.
- `send_lowat` — снят: память и буферы — открытый код. Синтаксис: `send_lowat size;` По умолчанию: send_lowat 0;. Контекст: http, server, location.
- `send_timeout` — остаётся — открытый код. Синтаксис: `send_timeout time;` По умолчанию: send_timeout 60s;. Контекст: http, server, location.
- `sendfile` — снят: память и буферы — открытый код. Синтаксис: `sendfile on | off;` По умолчанию: sendfile off;. Контекст: http, server, location, if in location.
- `sendfile_max_chunk` — снят: память и буферы — открытый код. Синтаксис: `sendfile_max_chunk size;` По умолчанию: sendfile_max_chunk 2m;. Контекст: http, server, location.
- `server` — остаётся — открытый код. Синтаксис: `server { ... }` По умолчанию: —. Контекст: http.
- `server_name` — остаётся — открытый код. Синтаксис: `server_name name ...;` По умолчанию: server_name "";. Контекст: server.
- `server_name_in_redirect` — остаётся — открытый код. Синтаксис: `server_name_in_redirect on | off;` По умолчанию: server_name_in_redirect off;. Контекст: http, server, location.
- `server_names_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_bucket_size size;` По умолчанию: server_names_hash_bucket_size 32|64|128;. Контекст: http.
- `server_names_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_max_size size;` По умолчанию: server_names_hash_max_size 512;. Контекст: http.
- `server_tokens` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `server_tokens on | off | build | string;` По умолчанию: server_tokens on;. Контекст: http, server, location.
- `subrequest_output_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `subrequest_output_buffer_size size;` По умолчанию: subrequest_output_buffer_size 4k|8k;. Контекст: http, server, location.
- `tcp_nodelay` — остаётся — открытый код. Синтаксис: `tcp_nodelay on | off;` По умолчанию: tcp_nodelay on;. Контекст: http, server, location.
- `tcp_nopush` — снят: процесс и цикл событий — открытый код. Синтаксис: `tcp_nopush on | off;` По умолчанию: tcp_nopush off;. Контекст: http, server, location.
- `try_files` — остаётся — открытый код. Синтаксис: `try_files file ... uri; try_files file ... =code;` По умолчанию: —. Контекст: server, location.
- `types` — остаётся — открытый код. Синтаксис: `types { ... }` По умолчанию: types { text/html html; image/gif gif; image/jpeg jpg; }. Контекст: http, server, location.
- `types_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `types_hash_bucket_size size;` По умолчанию: types_hash_bucket_size 64;. Контекст: http, server, location.
- `types_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `types_hash_max_size size;` По умолчанию: types_hash_max_size 1024;. Контекст: http, server, location.
- `underscores_in_headers` — остаётся — открытый код. Синтаксис: `underscores_in_headers on | off;` По умолчанию: underscores_in_headers off;. Контекст: http, server.
- `variables_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `variables_hash_bucket_size size;` По умолчанию: variables_hash_bucket_size 64;. Контекст: http.
- `variables_hash_max_size` — снят: память и буферы — открытый код, в описании есть возможности Plus. Синтаксис: `variables_hash_max_size size;` По умолчанию: variables_hash_max_size 1024;. Контекст: http.

## ngx_http_dav_module

Страница: https://nginx.org/en/docs/http/ngx_http_dav_module.html

- `create_full_put_path` — остаётся — открытый код. Синтаксис: `create_full_put_path on | off;` По умолчанию: create_full_put_path off;. Контекст: http, server, location.
- `dav_access` — остаётся — открытый код. Синтаксис: `dav_access users:permissions ...;` По умолчанию: dav_access user:rw;. Контекст: http, server, location.
- `dav_methods` — остаётся — открытый код. Синтаксис: `dav_methods off | method ...;` По умолчанию: dav_methods off;. Контекст: http, server, location.
- `min_delete_depth` — остаётся — открытый код. Синтаксис: `min_delete_depth number;` По умолчанию: min_delete_depth 0;. Контекст: http, server, location.

## ngx_http_db_module

Страница: https://nginx.org/en/docs/http/ngx_http_db_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `db_auth` — остаётся — NGINX Plus. Синтаксис: `db_auth string;` По умолчанию: —. Контекст: location, if in location.
- `db_bind` — остаётся — NGINX Plus. Синтаксис: `db_bind address [transparent] | off;` По умолчанию: —. Контекст: http, server, location.
- `db_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `db_buffer_size size;` По умолчанию: db_buffer_size 4k|8k;. Контекст: http, server, location.
- `db_cache` — остаётся — NGINX Plus. Синтаксис: `db_cache zone [timeout=time] [max_size=size] [not_found=on|off|time] ;` По умолчанию: —. Контекст: location, if in location.
- `db_connect_timeout` — остаётся — NGINX Plus. Синтаксис: `db_connect_timeout time;` По умолчанию: db_connect_timeout 60s;. Контекст: http, server, location.
- `db_get` — остаётся — NGINX Plus. Синтаксис: `db_get key;` По умолчанию: —. Контекст: location, if in location.
- `db_name` — остаётся — NGINX Plus. Синтаксис: `db_name string;` По умолчанию: —. Контекст: location, if in location.
- `db_next_upstream` — остаётся — NGINX Plus. Синтаксис: `db_next_upstream error | timeout | invalid_response | not_found off ...; db_next_upstream off;` По умолчанию: db_next_upstream error timeout;. Контекст: http, server, location.
- `db_next_upstream_timeout` — остаётся — NGINX Plus. Синтаксис: `db_next_upstream_timeout time;` По умолчанию: db_next_upstream_timeout 0;. Контекст: http, server, location.
- `db_next_upstream_tries` — остаётся — NGINX Plus. Синтаксис: `db_next_upstream_tries number;` По умолчанию: db_next_upstream_tries 0;. Контекст: http, server, location.
- `db_pass` — остаётся — NGINX Plus. Синтаксис: `db_pass name;` По умолчанию: —. Контекст: location, if in location.
- `db_read_timeout` — остаётся — NGINX Plus. Синтаксис: `db_read_timeout time;` По умолчанию: db_read_timeout 60s;. Контекст: http, server, location.
- `db_send_timeout` — остаётся — NGINX Plus. Синтаксис: `db_send_timeout time;` По умолчанию: db_send_timeout 60s;. Контекст: http, server, location.
- `db_socket_keepalive` — остаётся — NGINX Plus. Синтаксис: `db_socket_keepalive on | off;` По умолчанию: db_socket_keepalive off;. Контекст: http, server, location.
- `db_ssl` — остаётся — NGINX Plus. Синтаксис: `db_ssl on | off;` По умолчанию: db_ssl off;. Контекст: http, server, location.
- `db_ssl_certificate` — остаётся — NGINX Plus. Синтаксис: `db_ssl_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_certificate_cache` — остаётся — NGINX Plus. Синтаксис: `db_ssl_certificate_cache off; db_ssl_certificate_cache max=number [inactive=time] [valid=time] ;` По умолчанию: db_ssl_certificate_cache off;. Контекст: http, server, location.
- `db_ssl_certificate_key` — остаётся — NGINX Plus. Синтаксис: `db_ssl_certificate_key file;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_ciphers` — остаётся — NGINX Plus. Синтаксис: `db_ssl_ciphers ciphers;` По умолчанию: db_ssl_ciphers DEFAULT;. Контекст: http, server, location.
- `db_ssl_conf_command` — снят: чужой рантайм — NGINX Plus. Синтаксис: `db_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_crl` — остаётся — NGINX Plus. Синтаксис: `db_ssl_crl file;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_key_log` — остаётся — NGINX Plus. Синтаксис: `db_ssl_key_log file;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_name` — остаётся — NGINX Plus. Синтаксис: `db_ssl_name name;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_password_file` — остаётся — NGINX Plus. Синтаксис: `db_ssl_password_file file;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_protocols` — остаётся — NGINX Plus. Синтаксис: `db_ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: db_ssl_protocols TLSv1.2 TLSv1.3;. Контекст: http, server, location.
- `db_ssl_server_name` — остаётся — NGINX Plus. Синтаксис: `db_ssl_server_name on | off;` По умолчанию: db_ssl_server_name off;. Контекст: http, server, location.
- `db_ssl_session_reuse` — остаётся — NGINX Plus. Синтаксис: `db_ssl_session_reuse on | off;` По умолчанию: db_ssl_session_reuse on;. Контекст: http, server, location.
- `db_ssl_trusted_certificate` — остаётся — NGINX Plus. Синтаксис: `db_ssl_trusted_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `db_ssl_verify` — остаётся — NGINX Plus. Синтаксис: `db_ssl_verify on | off;` По умолчанию: db_ssl_verify off;. Контекст: http, server, location.
- `db_ssl_verify_depth` — остаётся — NGINX Plus. Синтаксис: `db_ssl_verify_depth number;` По умолчанию: db_ssl_verify_depth 1;. Контекст: http, server, location.
- `db_type` — остаётся — NGINX Plus. Синтаксис: `db_type type;` По умолчанию: —. Контекст: upstream.
- `db_var` — остаётся — NGINX Plus. Синтаксис: `db_var $variable location=URI query=string [default=string];` По умолчанию: —. Контекст: server, location, if in location.

## ngx_http_empty_gif_module

Страница: https://nginx.org/en/docs/http/ngx_http_empty_gif_module.html

- `empty_gif` — остаётся — открытый код. Синтаксис: `empty_gif;` По умолчанию: —. Контекст: location.

## ngx_http_f4f_module

Страница: https://nginx.org/en/docs/http/ngx_http_f4f_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `f4f` — остаётся — NGINX Plus. Синтаксис: `f4f;` По умолчанию: —. Контекст: location.
- `f4f_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `f4f_buffer_size size;` По умолчанию: f4f_buffer_size 512k;. Контекст: http, server, location.

## ngx_http_fastcgi_module

Страница: https://nginx.org/en/docs/http/ngx_http_fastcgi_module.html

- `fastcgi_allow_upstream` — остаётся — директива только в NGINX Plus. Синтаксис: `fastcgi_allow_upstream string ...;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_bind` — остаётся — открытый код. Синтаксис: `fastcgi_bind address [transparent] | off;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `fastcgi_bind_dynamic on | off;` По умолчанию: fastcgi_bind_dynamic off;. Контекст: http, server, location.
- `fastcgi_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_buffer_size size;` По умолчанию: fastcgi_buffer_size 4k|8k;. Контекст: http, server, location.
- `fastcgi_buffering` — остаётся — открытый код. Синтаксис: `fastcgi_buffering on | off;` По умолчанию: fastcgi_buffering on;. Контекст: http, server, location.
- `fastcgi_buffers` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_buffers number size;` По умолчанию: fastcgi_buffers 8 4k|8k;. Контекст: http, server, location.
- `fastcgi_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_busy_buffers_size size;` По умолчанию: fastcgi_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `fastcgi_cache` — остаётся — открытый код. Синтаксис: `fastcgi_cache zone | off;` По умолчанию: fastcgi_cache off;. Контекст: http, server, location.
- `fastcgi_cache_background_update` — остаётся — открытый код. Синтаксис: `fastcgi_cache_background_update on | off;` По умолчанию: fastcgi_cache_background_update off;. Контекст: http, server, location.
- `fastcgi_cache_bypass` — остаётся — открытый код. Синтаксис: `fastcgi_cache_bypass string ...;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_cache_key` — остаётся — открытый код. Синтаксис: `fastcgi_cache_key string;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_cache_lock` — остаётся — открытый код. Синтаксис: `fastcgi_cache_lock on | off;` По умолчанию: fastcgi_cache_lock off;. Контекст: http, server, location.
- `fastcgi_cache_lock_age` — остаётся — открытый код. Синтаксис: `fastcgi_cache_lock_age time;` По умолчанию: fastcgi_cache_lock_age 5s;. Контекст: http, server, location.
- `fastcgi_cache_lock_timeout` — остаётся — открытый код. Синтаксис: `fastcgi_cache_lock_timeout time;` По умолчанию: fastcgi_cache_lock_timeout 5s;. Контекст: http, server, location.
- `fastcgi_cache_max_range_offset` — остаётся — открытый код. Синтаксис: `fastcgi_cache_max_range_offset number;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_cache_methods` — остаётся — открытый код. Синтаксис: `fastcgi_cache_methods GET | HEAD | POST ...;` По умолчанию: fastcgi_cache_methods GET HEAD;. Контекст: http, server, location.
- `fastcgi_cache_min_uses` — остаётся — открытый код. Синтаксис: `fastcgi_cache_min_uses number;` По умолчанию: fastcgi_cache_min_uses 1;. Контекст: http, server, location.
- `fastcgi_cache_path` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `fastcgi_cache_path path [levels=levels] [use_temp_path=on|off] keys_zone=name:size [inactive=time] [max_size=size] [min_free=size] [manager_files=number] [manager_sleep=time] [manager_threshold=time] [loader_files=number] [loader_sleep=time] [loader_threshold=time] [purger=on|off] [purger_files=number] [purger_sleep=time] [purger_threshold=time];` По умолчанию: —. Контекст: http.
- `fastcgi_cache_purge` — остаётся — директива только в NGINX Plus. Синтаксис: `fastcgi_cache_purge string ...;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_cache_revalidate` — остаётся — открытый код. Синтаксис: `fastcgi_cache_revalidate on | off;` По умолчанию: fastcgi_cache_revalidate off;. Контекст: http, server, location.
- `fastcgi_cache_use_stale` — остаётся — открытый код. Синтаксис: `fastcgi_cache_use_stale error | timeout | invalid_header | updating | http_500 | http_503 | http_403 | http_404 | http_429 | off ...;` По умолчанию: fastcgi_cache_use_stale off;. Контекст: http, server, location.
- `fastcgi_cache_valid` — остаётся — открытый код. Синтаксис: `fastcgi_cache_valid [code ...] time;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_catch_stderr` — остаётся — открытый код. Синтаксис: `fastcgi_catch_stderr string;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_connect_timeout` — остаётся — открытый код. Синтаксис: `fastcgi_connect_timeout time;` По умолчанию: fastcgi_connect_timeout 60s;. Контекст: http, server, location.
- `fastcgi_force_ranges` — остаётся — открытый код. Синтаксис: `fastcgi_force_ranges on | off;` По умолчанию: fastcgi_force_ranges off;. Контекст: http, server, location.
- `fastcgi_hide_header` — остаётся — открытый код. Синтаксис: `fastcgi_hide_header field;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_ignore_client_abort` — остаётся — открытый код. Синтаксис: `fastcgi_ignore_client_abort on | off;` По умолчанию: fastcgi_ignore_client_abort off;. Контекст: http, server, location.
- `fastcgi_ignore_headers` — остаётся — открытый код. Синтаксис: `fastcgi_ignore_headers field ...;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_index` — остаётся — открытый код. Синтаксис: `fastcgi_index name;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_intercept_errors` — остаётся — открытый код. Синтаксис: `fastcgi_intercept_errors on | off;` По умолчанию: fastcgi_intercept_errors off;. Контекст: http, server, location.
- `fastcgi_keep_conn` — остаётся — открытый код. Синтаксис: `fastcgi_keep_conn on | off;` По умолчанию: fastcgi_keep_conn off;. Контекст: http, server, location.
- `fastcgi_limit_rate` — остаётся — открытый код. Синтаксис: `fastcgi_limit_rate rate;` По умолчанию: fastcgi_limit_rate 0;. Контекст: http, server, location.
- `fastcgi_max_temp_file_size` — остаётся — открытый код. Синтаксис: `fastcgi_max_temp_file_size size;` По умолчанию: fastcgi_max_temp_file_size 1024m;. Контекст: http, server, location.
- `fastcgi_next_upstream` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `fastcgi_next_upstream error | timeout | denied | invalid_header | http_500 | http_503 | http_403 | http_404 | http_429 | non_idempotent | off ...;` По умолчанию: fastcgi_next_upstream error timeout;. Контекст: http, server, location.
- `fastcgi_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `fastcgi_next_upstream_timeout time;` По умолчанию: fastcgi_next_upstream_timeout 0;. Контекст: http, server, location.
- `fastcgi_next_upstream_tries` — остаётся — открытый код. Синтаксис: `fastcgi_next_upstream_tries number;` По умолчанию: fastcgi_next_upstream_tries 0;. Контекст: http, server, location.
- `fastcgi_no_cache` — остаётся — открытый код. Синтаксис: `fastcgi_no_cache string ...;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_param` — остаётся — открытый код. Синтаксис: `fastcgi_param parameter value [if_not_empty];` По умолчанию: fastcgi_param HTTP_HOST $host$is_request_port$request_port;. Контекст: http, server, location.
- `fastcgi_pass` — остаётся — открытый код. Синтаксис: `fastcgi_pass address;` По умолчанию: —. Контекст: location, if in location.
- `fastcgi_pass_header` — остаётся — открытый код. Синтаксис: `fastcgi_pass_header field;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_pass_request_body` — остаётся — открытый код. Синтаксис: `fastcgi_pass_request_body on | off;` По умолчанию: fastcgi_pass_request_body on;. Контекст: http, server, location.
- `fastcgi_pass_request_headers` — остаётся — открытый код. Синтаксис: `fastcgi_pass_request_headers on | off;` По умолчанию: fastcgi_pass_request_headers on;. Контекст: http, server, location.
- `fastcgi_read_timeout` — остаётся — открытый код. Синтаксис: `fastcgi_read_timeout time;` По умолчанию: fastcgi_read_timeout 60s;. Контекст: http, server, location.
- `fastcgi_request_buffering` — остаётся — открытый код. Синтаксис: `fastcgi_request_buffering on | off;` По умолчанию: fastcgi_request_buffering on;. Контекст: http, server, location.
- `fastcgi_request_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `fastcgi_request_dynamic on | off;` По умолчанию: fastcgi_request_dynamic off;. Контекст: http, server, location.
- `fastcgi_send_lowat` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_send_lowat size;` По умолчанию: fastcgi_send_lowat 0;. Контекст: http, server, location.
- `fastcgi_send_timeout` — остаётся — открытый код. Синтаксис: `fastcgi_send_timeout time;` По умолчанию: fastcgi_send_timeout 60s;. Контекст: http, server, location.
- `fastcgi_socket_keepalive` — остаётся — открытый код. Синтаксис: `fastcgi_socket_keepalive on | off;` По умолчанию: fastcgi_socket_keepalive off;. Контекст: http, server, location.
- `fastcgi_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `fastcgi_split_path_info` — остаётся — открытый код. Синтаксис: `fastcgi_split_path_info regex;` По умолчанию: —. Контекст: location.
- `fastcgi_store` — остаётся — открытый код. Синтаксис: `fastcgi_store on | off | string;` По умолчанию: fastcgi_store off;. Контекст: http, server, location.
- `fastcgi_store_access` — остаётся — открытый код. Синтаксис: `fastcgi_store_access users:permissions ...;` По умолчанию: fastcgi_store_access user:rw;. Контекст: http, server, location.
- `fastcgi_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `fastcgi_temp_file_write_size size;` По умолчанию: fastcgi_temp_file_write_size 8k|16k;. Контекст: http, server, location.
- `fastcgi_temp_path` — остаётся — открытый код. Синтаксис: `fastcgi_temp_path path [level1 [level2 [level3]]];` По умолчанию: fastcgi_temp_path fastcgi_temp;. Контекст: http, server, location.

## ngx_http_flv_module

Страница: https://nginx.org/en/docs/http/ngx_http_flv_module.html

- `flv` — остаётся — открытый код. Синтаксис: `flv;` По умолчанию: —. Контекст: location.

## ngx_http_geo_module

Страница: https://nginx.org/en/docs/http/ngx_http_geo_module.html

- `geo` — остаётся — открытый код. Синтаксис: `geo [$address] $variable { ... }` По умолчанию: —. Контекст: http.

## ngx_http_geoip_module

Страница: https://nginx.org/en/docs/http/ngx_http_geoip_module.html

- `geoip_city` — остаётся — открытый код. Синтаксис: `geoip_city file;` По умолчанию: —. Контекст: http.
- `geoip_country` — остаётся — открытый код. Синтаксис: `geoip_country file;` По умолчанию: —. Контекст: http.
- `geoip_org` — остаётся — открытый код. Синтаксис: `geoip_org file;` По умолчанию: —. Контекст: http.
- `geoip_proxy` — остаётся — открытый код. Синтаксис: `geoip_proxy address | CIDR;` По умолчанию: —. Контекст: http.
- `geoip_proxy_recursive` — остаётся — открытый код. Синтаксис: `geoip_proxy_recursive on | off;` По умолчанию: geoip_proxy_recursive off;. Контекст: http.

## ngx_http_grpc_module

Страница: https://nginx.org/en/docs/http/ngx_http_grpc_module.html

- `grpc_allow_upstream` — остаётся — директива только в NGINX Plus. Синтаксис: `grpc_allow_upstream address;` По умолчанию: —. Контекст: http, server, location.
- `grpc_bind` — остаётся — открытый код. Синтаксис: `grpc_bind address [transparent ] | off;` По умолчанию: —. Контекст: http, server, location.
- `grpc_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `grpc_bind_dynamic on | off;` По умолчанию: grpc_bind_dynamic off;. Контекст: http, server, location.
- `grpc_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `grpc_buffer_size size;` По умолчанию: grpc_buffer_size 4k|8k;. Контекст: http, server, location.
- `grpc_connect_timeout` — остаётся — открытый код. Синтаксис: `grpc_connect_timeout time;` По умолчанию: grpc_connect_timeout 60s;. Контекст: http, server, location.
- `grpc_hide_header` — остаётся — открытый код. Синтаксис: `grpc_hide_header field;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ignore_headers` — остаётся — открытый код. Синтаксис: `grpc_ignore_headers field ...;` По умолчанию: —. Контекст: http, server, location.
- `grpc_intercept_errors` — остаётся — открытый код. Синтаксис: `grpc_intercept_errors on | off;` По умолчанию: grpc_intercept_errors off;. Контекст: http, server, location.
- `grpc_next_upstream` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `grpc_next_upstream error | timeout | denied | invalid_header | http_500 | http_502 | http_503 | http_504 | http_403 | http_404 | http_429 | non_idempotent | off ...;` По умолчанию: grpc_next_upstream error timeout;. Контекст: http, server, location.
- `grpc_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `grpc_next_upstream_timeout time;` По умолчанию: grpc_next_upstream_timeout 0;. Контекст: http, server, location.
- `grpc_next_upstream_tries` — остаётся — открытый код. Синтаксис: `grpc_next_upstream_tries number;` По умолчанию: grpc_next_upstream_tries 0;. Контекст: http, server, location.
- `grpc_pass` — остаётся — открытый код. Синтаксис: `grpc_pass address;` По умолчанию: —. Контекст: location, if in location.
- `grpc_pass_header` — остаётся — открытый код. Синтаксис: `grpc_pass_header field;` По умолчанию: —. Контекст: http, server, location.
- `grpc_read_timeout` — остаётся — открытый код. Синтаксис: `grpc_read_timeout time;` По умолчанию: grpc_read_timeout 60s;. Контекст: http, server, location.
- `grpc_request_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `grpc_request_dynamic on | off;` По умолчанию: grpc_request_dynamic off;. Контекст: http, server, location.
- `grpc_send_timeout` — остаётся — открытый код. Синтаксис: `grpc_send_timeout time;` По умолчанию: grpc_send_timeout 60s;. Контекст: http, server, location.
- `grpc_set_header` — остаётся — открытый код. Синтаксис: `grpc_set_header field value;` По умолчанию: grpc_set_header Content-Length $content_length;. Контекст: http, server, location.
- `grpc_socket_keepalive` — остаётся — открытый код. Синтаксис: `grpc_socket_keepalive on | off;` По умолчанию: grpc_socket_keepalive off;. Контекст: http, server, location.
- `grpc_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `grpc_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `grpc_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `grpc_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_certificate` — остаётся — открытый код. Синтаксис: `grpc_ssl_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_certificate_cache` — остаётся — открытый код. Синтаксис: `grpc_ssl_certificate_cache off; grpc_ssl_certificate_cache max=N [inactive=time] [valid=time];` По умолчанию: grpc_ssl_certificate_cache off;. Контекст: http, server, location.
- `grpc_ssl_certificate_key` — остаётся — открытый код. Синтаксис: `grpc_ssl_certificate_key file;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_ciphers` — остаётся — открытый код. Синтаксис: `grpc_ssl_ciphers ciphers;` По умолчанию: grpc_ssl_ciphers DEFAULT;. Контекст: http, server, location.
- `grpc_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `grpc_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_crl` — остаётся — открытый код. Синтаксис: `grpc_ssl_crl file;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_key_log` — остаётся — директива только в NGINX Plus. Синтаксис: `grpc_ssl_key_log path;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_name` — остаётся — открытый код. Синтаксис: `grpc_ssl_name name;` По умолчанию: grpc_ssl_name host from grpc_pass;. Контекст: http, server, location.
- `grpc_ssl_password_file` — остаётся — открытый код. Синтаксис: `grpc_ssl_password_file file;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_protocols` — остаётся — открытый код. Синтаксис: `grpc_ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: grpc_ssl_protocols TLSv1.2 TLSv1.3;. Контекст: http, server, location.
- `grpc_ssl_server_name` — остаётся — открытый код. Синтаксис: `grpc_ssl_server_name on | off;` По умолчанию: grpc_ssl_server_name off;. Контекст: http, server, location.
- `grpc_ssl_session_reuse` — остаётся — открытый код. Синтаксис: `grpc_ssl_session_reuse on | off;` По умолчанию: grpc_ssl_session_reuse on;. Контекст: http, server, location.
- `grpc_ssl_trusted_certificate` — остаётся — открытый код. Синтаксис: `grpc_ssl_trusted_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `grpc_ssl_verify` — остаётся — открытый код. Синтаксис: `grpc_ssl_verify on | off;` По умолчанию: grpc_ssl_verify off;. Контекст: http, server, location.
- `grpc_ssl_verify_depth` — остаётся — открытый код. Синтаксис: `grpc_ssl_verify_depth number;` По умолчанию: grpc_ssl_verify_depth 1;. Контекст: http, server, location.

## ngx_http_gunzip_module

Страница: https://nginx.org/en/docs/http/ngx_http_gunzip_module.html

- `gunzip` — остаётся — открытый код. Синтаксис: `gunzip on | off;` По умолчанию: gunzip off;. Контекст: http, server, location.
- `gunzip_buffers` — снят: память и буферы — открытый код. Синтаксис: `gunzip_buffers number size;` По умолчанию: gunzip_buffers 32 4k|16 8k;. Контекст: http, server, location.

## ngx_http_gzip_module

Страница: https://nginx.org/en/docs/http/ngx_http_gzip_module.html

- `gzip` — остаётся — открытый код. Синтаксис: `gzip on | off;` По умолчанию: gzip off;. Контекст: http, server, location, if in location.
- `gzip_buffers` — снят: память и буферы — открытый код. Синтаксис: `gzip_buffers number size;` По умолчанию: gzip_buffers 32 4k|16 8k;. Контекст: http, server, location.
- `gzip_comp_level` — остаётся — открытый код. Синтаксис: `gzip_comp_level level;` По умолчанию: gzip_comp_level 1;. Контекст: http, server, location.
- `gzip_disable` — остаётся — открытый код. Синтаксис: `gzip_disable regex ...;` По умолчанию: —. Контекст: http, server, location.
- `gzip_http_version` — остаётся — открытый код. Синтаксис: `gzip_http_version 1.0 | 1.1;` По умолчанию: gzip_http_version 1.1;. Контекст: http, server, location.
- `gzip_min_length` — остаётся — открытый код. Синтаксис: `gzip_min_length length;` По умолчанию: gzip_min_length 20;. Контекст: http, server, location.
- `gzip_proxied` — остаётся — открытый код. Синтаксис: `gzip_proxied off | expired | no-cache | no-store | private | no_last_modified | no_etag | auth | any ...;` По умолчанию: gzip_proxied off;. Контекст: http, server, location.
- `gzip_types` — остаётся — открытый код. Синтаксис: `gzip_types mime-type ...;` По умолчанию: gzip_types text/html;. Контекст: http, server, location.
- `gzip_vary` — остаётся — открытый код. Синтаксис: `gzip_vary on | off;` По умолчанию: gzip_vary off;. Контекст: http, server, location.

## ngx_http_gzip_static_module

Страница: https://nginx.org/en/docs/http/ngx_http_gzip_static_module.html

- `gzip_static` — остаётся — открытый код. Синтаксис: `gzip_static on | off | always;` По умолчанию: gzip_static off;. Контекст: http, server, location.

## ngx_http_headers_module

Страница: https://nginx.org/en/docs/http/ngx_http_headers_module.html

- `add_header` — остаётся — открытый код. Синтаксис: `add_header name value [always];` По умолчанию: —. Контекст: http, server, location, if in location.
- `add_header_inherit` — остаётся — открытый код. Синтаксис: `add_header_inherit on | off | merge;` По умолчанию: add_header_inherit on;. Контекст: http, server, location, if in location.
- `add_trailer` — остаётся — открытый код. Синтаксис: `add_trailer name value [always];` По умолчанию: —. Контекст: http, server, location, if in location.
- `add_trailer_inherit` — остаётся — открытый код. Синтаксис: `add_trailer_inherit on | off | merge;` По умолчанию: add_trailer_inherit on;. Контекст: http, server, location, if in location.
- `expires` — остаётся — открытый код. Синтаксис: `expires [modified] time; expires epoch | max | off;` По умолчанию: expires off;. Контекст: http, server, location, if in location.

## ngx_http_hls_module

Страница: https://nginx.org/en/docs/http/ngx_http_hls_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `hls` — остаётся — NGINX Plus. Синтаксис: `hls;` По умолчанию: —. Контекст: location.
- `hls_buffers` — снят: память и буферы — NGINX Plus. Синтаксис: `hls_buffers number size;` По умолчанию: hls_buffers 8 2m;. Контекст: http, server, location.
- `hls_forward_args` — остаётся — NGINX Plus. Синтаксис: `hls_forward_args on | off;` По умолчанию: hls_forward_args off;. Контекст: http, server, location.
- `hls_fragment` — остаётся — NGINX Plus. Синтаксис: `hls_fragment time;` По умолчанию: hls_fragment 5s;. Контекст: http, server, location.
- `hls_mp4_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `hls_mp4_buffer_size size;` По умолчанию: hls_mp4_buffer_size 512k;. Контекст: http, server, location.
- `hls_mp4_max_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `hls_mp4_max_buffer_size size;` По умолчанию: hls_mp4_max_buffer_size 10m;. Контекст: http, server, location.

## ngx_http_image_filter_module

Страница: https://nginx.org/en/docs/http/ngx_http_image_filter_module.html

- `image_filter` — остаётся — открытый код. Синтаксис: `image_filter off; image_filter test; image_filter size; image_filter rotate 90 | 180 | 270; image_filter resize width height; image_filter crop width height;` По умолчанию: image_filter off;. Контекст: location.
- `image_filter_buffer` — снят: память и буферы — открытый код. Синтаксис: `image_filter_buffer size;` По умолчанию: image_filter_buffer 1M;. Контекст: http, server, location.
- `image_filter_interlace` — остаётся — открытый код. Синтаксис: `image_filter_interlace on | off;` По умолчанию: image_filter_interlace off;. Контекст: http, server, location.
- `image_filter_jpeg_quality` — остаётся — открытый код. Синтаксис: `image_filter_jpeg_quality quality;` По умолчанию: image_filter_jpeg_quality 75;. Контекст: http, server, location.
- `image_filter_sharpen` — остаётся — открытый код. Синтаксис: `image_filter_sharpen percent;` По умолчанию: image_filter_sharpen 0;. Контекст: http, server, location.
- `image_filter_transparency` — остаётся — открытый код. Синтаксис: `image_filter_transparency on|off;` По умолчанию: image_filter_transparency on;. Контекст: http, server, location.
- `image_filter_webp_quality` — остаётся — открытый код. Синтаксис: `image_filter_webp_quality quality;` По умолчанию: image_filter_webp_quality 80;. Контекст: http, server, location.

## ngx_http_index_module

Страница: https://nginx.org/en/docs/http/ngx_http_index_module.html

- `index` — остаётся — открытый код. Синтаксис: `index file ...;` По умолчанию: index index.html;. Контекст: http, server, location.

## ngx_http_internal_redirect_module

Страница: https://nginx.org/en/docs/http/ngx_http_internal_redirect_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `internal_redirect` — остаётся — NGINX Plus. Синтаксис: `internal_redirect uri;` По умолчанию: —. Контекст: server, location.

## ngx_http_js_module

Страница: https://nginx.org/en/docs/http/ngx_http_js_module.html

- `js_access` — снят: чужой рантайм — открытый код. Синтаксис: `js_access module.function;` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_body_filter` — снят: чужой рантайм — открытый код. Синтаксис: `js_body_filter module.function [buffer_type=string | buffer];` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_content` — снят: чужой рантайм — открытый код. Синтаксис: `js_content module.function;` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_context_reuse` — снят: чужой рантайм — открытый код. Синтаксис: `js_context_reuse number;` По умолчанию: js_context_reuse 128;. Контекст: http, server, location.
- `js_engine` — снят: чужой рантайм — открытый код. Синтаксис: `js_engine njs | qjs;` По умолчанию: js_engine njs;. Контекст: http, server, location.
- `js_fetch_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_buffer_size size;` По умолчанию: js_fetch_buffer_size 16k;. Контекст: http, server, location.
- `js_fetch_ciphers` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_ciphers ciphers;` По умолчанию: js_fetch_ciphers HIGH:!aNULL:!MD5;. Контекст: http, server, location.
- `js_fetch_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_conf_command name value;` По умолчанию: —. Контекст: http, server, location.
- `js_fetch_keepalive` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive connections;` По умолчанию: js_fetch_keepalive 0;. Контекст: http, server, location.
- `js_fetch_keepalive_requests` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_requests number;` По умолчанию: js_fetch_keepalive_requests 1000;. Контекст: http, server, location.
- `js_fetch_keepalive_time` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_time time;` По умолчанию: js_fetch_keepalive_time 1h;. Контекст: http, server, location.
- `js_fetch_keepalive_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_timeout time;` По умолчанию: js_fetch_keepalive_timeout 60s;. Контекст: http, server, location.
- `js_fetch_max_response_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_max_response_buffer_size size;` По умолчанию: js_fetch_max_response_buffer_size 1m;. Контекст: http, server, location.
- `js_fetch_protocols` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_protocols [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: js_fetch_protocols TLSv1.2 TLSv1.3;. Контекст: http, server, location.
- `js_fetch_proxy` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_proxy url;` По умолчанию: —. Контекст: http, server, location.
- `js_fetch_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_timeout time;` По умолчанию: js_fetch_timeout 60s;. Контекст: http, server, location.
- `js_fetch_trusted_certificate` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_trusted_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `js_fetch_verify` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify on | off;` По умолчанию: js_fetch_verify on;. Контекст: http, server, location.
- `js_fetch_verify_depth` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify_depth number;` По умолчанию: js_fetch_verify_depth 100;. Контекст: http, server, location.
- `js_header_filter` — снят: чужой рантайм — открытый код. Синтаксис: `js_header_filter module.function;` По умолчанию: —. Контекст: location, if in location, limit_except.
- `js_import` — снят: чужой рантайм — открытый код. Синтаксис: `js_import module.js | export_name from module.js;` По умолчанию: —. Контекст: http, server, location.
- `js_include` — снят: чужой рантайм — открытый код. Синтаксис: `js_include file;` По умолчанию: —. Контекст: http.
- `js_load_http_native_module` — снят: чужой рантайм — открытый код. Синтаксис: `js_load_http_native_module path [as name];` По умолчанию: —. Контекст: main.
- `js_path` — снят: чужой рантайм — открытый код. Синтаксис: `js_path path;` По умолчанию: —. Контекст: http, server, location.
- `js_periodic` — снят: чужой рантайм — открытый код. Синтаксис: `js_periodic module.function [interval=time] [jitter=number] [worker_affinity=mask];` По умолчанию: —. Контекст: location.
- `js_preload_object` — снят: чужой рантайм — открытый код. Синтаксис: `js_preload_object name.json | name from file.json;` По умолчанию: —. Контекст: http, server, location.
- `js_set` — снят: чужой рантайм — открытый код. Синтаксис: `js_set $variable module.function [nocache];` По умолчанию: —. Контекст: http, server, location.
- `js_shared_dict_zone` — снят: чужой рантайм — открытый код. Синтаксис: `js_shared_dict_zone zone=name:size [timeout=time] [type=string|number] [evict] [state=file];` По умолчанию: —. Контекст: http.
- `js_var` — снят: чужой рантайм — открытый код. Синтаксис: `js_var $variable [value];` По умолчанию: —. Контекст: http, server, location.

## ngx_http_json_module

Страница: https://nginx.org/en/docs/http/ngx_http_json_module.html

- `json_max_depth` — остаётся — открытый код. Синтаксис: `json_max_depth number;` По умолчанию: json_max_depth 32;. Контекст: http.
- `json_set` — остаётся — открытый код. Синтаксис: `json_set $variable $source path;` По умолчанию: —. Контекст: http.

## ngx_http_keyval_module

Страница: https://nginx.org/en/docs/http/ngx_http_keyval_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `keyval` — остаётся — NGINX Plus. Синтаксис: `keyval key $variable zone=name;` По умолчанию: —. Контекст: http.
- `keyval_zone` — остаётся — NGINX Plus. Синтаксис: `keyval_zone zone=name:size [state=file] [timeout=time] [type=string|ip|prefix] [sync];` По умолчанию: —. Контекст: http.

## ngx_http_limit_conn_module

Страница: https://nginx.org/en/docs/http/ngx_http_limit_conn_module.html

- `limit_conn` — остаётся — открытый код. Синтаксис: `limit_conn zone number;` По умолчанию: —. Контекст: http, server, location.
- `limit_conn_dry_run` — остаётся — открытый код. Синтаксис: `limit_conn_dry_run on | off;` По умолчанию: limit_conn_dry_run off;. Контекст: http, server, location.
- `limit_conn_log_level` — остаётся — открытый код. Синтаксис: `limit_conn_log_level info | notice | warn | error;` По умолчанию: limit_conn_log_level error;. Контекст: http, server, location.
- `limit_conn_status` — остаётся — открытый код. Синтаксис: `limit_conn_status code;` По умолчанию: limit_conn_status 503;. Контекст: http, server, location.
- `limit_conn_zone` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `limit_conn_zone key zone=name:size;` По умолчанию: —. Контекст: http.
- `limit_zone` — остаётся — открытый код. Синтаксис: `limit_zone name $variable size;` По умолчанию: —. Контекст: http.

## ngx_http_limit_req_module

Страница: https://nginx.org/en/docs/http/ngx_http_limit_req_module.html

- `limit_req` — остаётся — открытый код. Синтаксис: `limit_req zone=name [burst=number] [nodelay | delay=number];` По умолчанию: —. Контекст: http, server, location.
- `limit_req_dry_run` — остаётся — открытый код. Синтаксис: `limit_req_dry_run on | off;` По умолчанию: limit_req_dry_run off;. Контекст: http, server, location.
- `limit_req_log_level` — остаётся — открытый код. Синтаксис: `limit_req_log_level info | notice | warn | error;` По умолчанию: limit_req_log_level error;. Контекст: http, server, location.
- `limit_req_status` — остаётся — открытый код. Синтаксис: `limit_req_status code;` По умолчанию: limit_req_status 503;. Контекст: http, server, location.
- `limit_req_zone` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `limit_req_zone key zone=name:size rate=rate [sync];` По умолчанию: —. Контекст: http.

## ngx_http_log_module

Страница: https://nginx.org/en/docs/http/ngx_http_log_module.html

- `access_log` — остаётся — открытый код. Синтаксис: `access_log path [format [buffer=size] [gzip[=level]] [flush=time] [if=condition]]; access_log off;` По умолчанию: access_log logs/access.log combined;. Контекст: http, server, location, if in location, limit_except.
- `log_format` — остаётся — открытый код. Синтаксис: `log_format name [escape=default|json|none] string ...;` По умолчанию: log_format combined "...";. Контекст: http.
- `open_log_file_cache` — снят: память и буферы — открытый код. Синтаксис: `open_log_file_cache max=N [inactive=time] [min_uses=N] [valid=time]; open_log_file_cache off;` По умолчанию: open_log_file_cache off;. Контекст: http, server, location.

## ngx_http_map_module

Страница: https://nginx.org/en/docs/http/ngx_http_map_module.html

- `map` — остаётся — открытый код. Синтаксис: `map string $variable { ... }` По умолчанию: —. Контекст: http.
- `map_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_bucket_size size;` По умолчанию: map_hash_bucket_size 32|64|128;. Контекст: http.
- `map_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_max_size size;` По умолчанию: map_hash_max_size 2048;. Контекст: http.

## ngx_http_memcached_module

Страница: https://nginx.org/en/docs/http/ngx_http_memcached_module.html

- `memcached_allow_upstream` — остаётся — директива только в NGINX Plus. Синтаксис: `memcached_allow_upstream string ...;` По умолчанию: —. Контекст: http, server, location.
- `memcached_bind` — остаётся — открытый код. Синтаксис: `memcached_bind address [transparent ] | off;` По умолчанию: —. Контекст: http, server, location.
- `memcached_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `memcached_bind_dynamic on | off;` По умолчанию: memcached_bind_dynamic off;. Контекст: http, server, location.
- `memcached_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `memcached_buffer_size size;` По умолчанию: memcached_buffer_size 4k|8k;. Контекст: http, server, location.
- `memcached_connect_timeout` — остаётся — открытый код. Синтаксис: `memcached_connect_timeout time;` По умолчанию: memcached_connect_timeout 60s;. Контекст: http, server, location.
- `memcached_gzip_flag` — остаётся — открытый код. Синтаксис: `memcached_gzip_flag flag;` По умолчанию: —. Контекст: http, server, location.
- `memcached_next_upstream` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `memcached_next_upstream error | timeout | denied | invalid_response | not_found | off ...;` По умолчанию: memcached_next_upstream error timeout;. Контекст: http, server, location.
- `memcached_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `memcached_next_upstream_timeout time;` По умолчанию: memcached_next_upstream_timeout 0;. Контекст: http, server, location.
- `memcached_next_upstream_tries` — остаётся — открытый код. Синтаксис: `memcached_next_upstream_tries number;` По умолчанию: memcached_next_upstream_tries 0;. Контекст: http, server, location.
- `memcached_pass` — остаётся — открытый код. Синтаксис: `memcached_pass address;` По умолчанию: —. Контекст: location, if in location.
- `memcached_read_timeout` — остаётся — открытый код. Синтаксис: `memcached_read_timeout time;` По умолчанию: memcached_read_timeout 60s;. Контекст: http, server, location.
- `memcached_send_timeout` — остаётся — открытый код. Синтаксис: `memcached_send_timeout time;` По умолчанию: memcached_send_timeout 60s;. Контекст: http, server, location.
- `memcached_socket_keepalive` — остаётся — открытый код. Синтаксис: `memcached_socket_keepalive on | off;` По умолчанию: memcached_socket_keepalive off;. Контекст: http, server, location.

## ngx_http_mirror_module

Страница: https://nginx.org/en/docs/http/ngx_http_mirror_module.html

- `mirror` — остаётся — открытый код. Синтаксис: `mirror uri | off;` По умолчанию: mirror off;. Контекст: http, server, location.
- `mirror_request_body` — остаётся — открытый код. Синтаксис: `mirror_request_body on | off;` По умолчанию: mirror_request_body on;. Контекст: http, server, location.

## ngx_http_mp4_module

Страница: https://nginx.org/en/docs/http/ngx_http_mp4_module.html

- `mp4` — остаётся — открытый код. Синтаксис: `mp4;` По умолчанию: —. Контекст: location.
- `mp4_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `mp4_buffer_size size;` По умолчанию: mp4_buffer_size 512K;. Контекст: http, server, location.
- `mp4_limit_rate` — остаётся — директива только в NGINX Plus. Синтаксис: `mp4_limit_rate on | off | factor;` По умолчанию: mp4_limit_rate off;. Контекст: http, server, location.
- `mp4_limit_rate_after` — остаётся — директива только в NGINX Plus. Синтаксис: `mp4_limit_rate_after time;` По умолчанию: mp4_limit_rate_after 60s;. Контекст: http, server, location.
- `mp4_max_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `mp4_max_buffer_size size;` По умолчанию: mp4_max_buffer_size 10M;. Контекст: http, server, location.
- `mp4_start_key_frame` — остаётся — открытый код. Синтаксис: `mp4_start_key_frame on | off;` По умолчанию: mp4_start_key_frame off;. Контекст: http, server, location.

## ngx_http_num_map_module

Страница: https://nginx.org/en/docs/http/ngx_http_num_map_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `num_map` — остаётся — NGINX Plus. Синтаксис: `num_map [$number] $variable { ... }` По умолчанию: —. Контекст: http.

## ngx_http_oidc_module

Страница: https://nginx.org/en/docs/http/ngx_http_oidc_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `auth_oidc` — остаётся — NGINX Plus. Синтаксис: `auth_oidc name | off;` По умолчанию: auth_oidc off;. Контекст: http, server, location.
- `client_id` — остаётся — NGINX Plus. Синтаксис: `client_id string;` По умолчанию: —. Контекст: oidc_provider.
- `client_secret` — остаётся — NGINX Plus. Синтаксис: `client_secret string;` По умолчанию: —. Контекст: oidc_provider.
- `config_url` — остаётся — NGINX Plus. Синтаксис: `config_url URL;` По умолчанию: config_url <issuer>/.well-known/openid-configuration;. Контекст: oidc_provider.
- `cookie_name` — остаётся — NGINX Plus. Синтаксис: `cookie_name name;` По умолчанию: cookie_name NGX_OIDC_SESSION;. Контекст: oidc_provider.
- `extra_auth_args` — остаётся — NGINX Plus. Синтаксис: `extra_auth_args string;` По умолчанию: —. Контекст: oidc_provider.
- `frontchannel_logout_uri` — остаётся — NGINX Plus. Синтаксис: `frontchannel_logout_uri uri;` По умолчанию: —. Контекст: oidc_provider.
- `issuer` — остаётся — NGINX Plus. Синтаксис: `issuer URL;` По умолчанию: —. Контекст: oidc_provider.
- `logout_token_hint` — остаётся — NGINX Plus. Синтаксис: `logout_token_hint on | off;` По умолчанию: logout_token_hint off;. Контекст: oidc_provider.
- `logout_uri` — остаётся — NGINX Plus. Синтаксис: `logout_uri uri;` По умолчанию: —. Контекст: oidc_provider.
- `oidc_provider` — остаётся — NGINX Plus. Синтаксис: `oidc_provider name { ... }` По умолчанию: —. Контекст: http.
- `pkce` — остаётся — NGINX Plus. Синтаксис: `pkce on | off;` По умолчанию: —. Контекст: oidc_provider.
- `post_logout_uri` — остаётся — NGINX Plus. Синтаксис: `post_logout_uri uri;` По умолчанию: —. Контекст: oidc_provider.
- `redirect_uri` — остаётся — NGINX Plus. Синтаксис: `redirect_uri uri;` По умолчанию: redirect_uri /oidc_callback;. Контекст: oidc_provider.
- `scope` — остаётся — NGINX Plus. Синтаксис: `scope scope ...;` По умолчанию: scope openid;. Контекст: oidc_provider.
- `session_store` — остаётся — NGINX Plus. Синтаксис: `session_store name;` По умолчанию: —. Контекст: oidc_provider.
- `session_sync_leeway` — остаётся — NGINX Plus. Синтаксис: `session_sync_leeway time;` По умолчанию: session_sync_leeway 0;. Контекст: oidc_provider.
- `session_timeout` — остаётся — NGINX Plus. Синтаксис: `session_timeout time;` По умолчанию: session_timeout 8h;. Контекст: oidc_provider.
- `ssl_crl` — остаётся — NGINX Plus. Синтаксис: `ssl_crl file;` По умолчанию: —. Контекст: oidc_provider.
- `ssl_trusted_certificate` — остаётся — NGINX Plus. Синтаксис: `ssl_trusted_certificate file;` По умолчанию: ssl_trusted_certificate system CA bundle;. Контекст: oidc_provider.
- `userinfo` — остаётся — NGINX Plus. Синтаксис: `userinfo on | off;` По умолчанию: userinfo off;. Контекст: oidc_provider.

## ngx_http_perl_module

Страница: https://nginx.org/en/docs/http/ngx_http_perl_module.html

- `perl` — снят: чужой рантайм — открытый код. Синтаксис: `perl module::function|'sub { ... }';` По умолчанию: —. Контекст: location, limit_except.
- `perl_modules` — снят: чужой рантайм — открытый код. Синтаксис: `perl_modules path;` По умолчанию: —. Контекст: http.
- `perl_require` — снят: чужой рантайм — открытый код. Синтаксис: `perl_require module;` По умолчанию: —. Контекст: http.
- `perl_set` — снят: чужой рантайм — открытый код. Синтаксис: `perl_set $variable module::function|'sub { ... }';` По умолчанию: —. Контекст: http.

## ngx_http_proxy_module

Страница: https://nginx.org/en/docs/http/ngx_http_proxy_module.html

- `proxy_allow_upstream` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_allow_upstream string ...;` По умолчанию: —. Контекст: http, server, location.
- `proxy_bind` — остаётся — открытый код. Синтаксис: `proxy_bind address [transparent] | off;` По умолчанию: —. Контекст: http, server, location.
- `proxy_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_bind_dynamic on | off;` По умолчанию: proxy_bind_dynamic off;. Контекст: http, server, location.
- `proxy_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffer_size size;` По умолчанию: proxy_buffer_size 4k|8k;. Контекст: http, server, location.
- `proxy_buffering` — остаётся — открытый код. Синтаксис: `proxy_buffering on | off;` По умолчанию: proxy_buffering on;. Контекст: http, server, location.
- `proxy_buffers` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffers number size;` По умолчанию: proxy_buffers 8 4k|8k;. Контекст: http, server, location.
- `proxy_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_busy_buffers_size size;` По умолчанию: proxy_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `proxy_cache` — остаётся — открытый код. Синтаксис: `proxy_cache zone | off;` По умолчанию: proxy_cache off;. Контекст: http, server, location.
- `proxy_cache_background_update` — остаётся — открытый код. Синтаксис: `proxy_cache_background_update on | off;` По умолчанию: proxy_cache_background_update off;. Контекст: http, server, location.
- `proxy_cache_bypass` — остаётся — открытый код. Синтаксис: `proxy_cache_bypass string ...;` По умолчанию: —. Контекст: http, server, location.
- `proxy_cache_convert_head` — остаётся — открытый код. Синтаксис: `proxy_cache_convert_head on | off;` По умолчанию: proxy_cache_convert_head on;. Контекст: http, server, location.
- `proxy_cache_key` — остаётся — открытый код. Синтаксис: `proxy_cache_key string;` По умолчанию: proxy_cache_key $scheme$proxy_host$request_uri;. Контекст: http, server, location.
- `proxy_cache_lock` — остаётся — открытый код. Синтаксис: `proxy_cache_lock on | off;` По умолчанию: proxy_cache_lock off;. Контекст: http, server, location.
- `proxy_cache_lock_age` — остаётся — открытый код. Синтаксис: `proxy_cache_lock_age time;` По умолчанию: proxy_cache_lock_age 5s;. Контекст: http, server, location.
- `proxy_cache_lock_timeout` — остаётся — открытый код. Синтаксис: `proxy_cache_lock_timeout time;` По умолчанию: proxy_cache_lock_timeout 5s;. Контекст: http, server, location.
- `proxy_cache_max_range_offset` — остаётся — открытый код. Синтаксис: `proxy_cache_max_range_offset number;` По умолчанию: —. Контекст: http, server, location.
- `proxy_cache_methods` — остаётся — открытый код. Синтаксис: `proxy_cache_methods GET | HEAD | POST ...;` По умолчанию: proxy_cache_methods GET HEAD;. Контекст: http, server, location.
- `proxy_cache_min_uses` — остаётся — открытый код. Синтаксис: `proxy_cache_min_uses number;` По умолчанию: proxy_cache_min_uses 1;. Контекст: http, server, location.
- `proxy_cache_path` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `proxy_cache_path path [levels=levels] [use_temp_path=on|off] keys_zone=name:size [inactive=time] [max_size=size] [min_free=size] [manager_files=number] [manager_sleep=time] [manager_threshold=time] [loader_files=number] [loader_sleep=time] [loader_threshold=time] [purger=on|off] [purger_files=number] [purger_sleep=time] [purger_threshold=time];` По умолчанию: —. Контекст: http.
- `proxy_cache_purge` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_cache_purge string ...;` По умолчанию: —. Контекст: http, server, location.
- `proxy_cache_revalidate` — остаётся — открытый код. Синтаксис: `proxy_cache_revalidate on | off;` По умолчанию: proxy_cache_revalidate off;. Контекст: http, server, location.
- `proxy_cache_use_stale` — остаётся — открытый код. Синтаксис: `proxy_cache_use_stale error | timeout | invalid_header | updating | http_500 | http_502 | http_503 | http_504 | http_403 | http_404 | http_429 | off ...;` По умолчанию: proxy_cache_use_stale off;. Контекст: http, server, location.
- `proxy_cache_valid` — остаётся — открытый код. Синтаксис: `proxy_cache_valid [code ...] time;` По умолчанию: —. Контекст: http, server, location.
- `proxy_connect_timeout` — остаётся — открытый код. Синтаксис: `proxy_connect_timeout time;` По умолчанию: proxy_connect_timeout 60s;. Контекст: http, server, location.
- `proxy_cookie_domain` — остаётся — открытый код. Синтаксис: `proxy_cookie_domain off; proxy_cookie_domain domain replacement;` По умолчанию: proxy_cookie_domain off;. Контекст: http, server, location.
- `proxy_cookie_flags` — остаётся — открытый код. Синтаксис: `proxy_cookie_flags off | cookie [flag ...];` По умолчанию: proxy_cookie_flags off;. Контекст: http, server, location.
- `proxy_cookie_path` — остаётся — открытый код. Синтаксис: `proxy_cookie_path off; proxy_cookie_path path replacement;` По умолчанию: proxy_cookie_path off;. Контекст: http, server, location.
- `proxy_force_ranges` — остаётся — открытый код. Синтаксис: `proxy_force_ranges on | off;` По умолчанию: proxy_force_ranges off;. Контекст: http, server, location.
- `proxy_headers_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_headers_hash_bucket_size size;` По умолчанию: proxy_headers_hash_bucket_size 64;. Контекст: http, server, location.
- `proxy_headers_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_headers_hash_max_size size;` По умолчанию: proxy_headers_hash_max_size 512;. Контекст: http, server, location.
- `proxy_hide_header` — остаётся — открытый код. Синтаксис: `proxy_hide_header field;` По умолчанию: —. Контекст: http, server, location.
- `proxy_http_version` — остаётся — открытый код. Синтаксис: `proxy_http_version 1.0 | 1.1 | 2;` По умолчанию: proxy_http_version 1.1;. Контекст: http, server, location.
- `proxy_ignore_client_abort` — остаётся — открытый код. Синтаксис: `proxy_ignore_client_abort on | off;` По умолчанию: proxy_ignore_client_abort off;. Контекст: http, server, location.
- `proxy_ignore_headers` — остаётся — открытый код. Синтаксис: `proxy_ignore_headers field ...;` По умолчанию: —. Контекст: http, server, location.
- `proxy_intercept_errors` — остаётся — открытый код. Синтаксис: `proxy_intercept_errors on | off;` По умолчанию: proxy_intercept_errors off;. Контекст: http, server, location.
- `proxy_limit_rate` — остаётся — открытый код. Синтаксис: `proxy_limit_rate rate;` По умолчанию: proxy_limit_rate 0;. Контекст: http, server, location.
- `proxy_max_temp_file_size` — остаётся — открытый код. Синтаксис: `proxy_max_temp_file_size size;` По умолчанию: proxy_max_temp_file_size 1024m;. Контекст: http, server, location.
- `proxy_method` — остаётся — открытый код. Синтаксис: `proxy_method method;` По умолчанию: —. Контекст: http, server, location.
- `proxy_next_upstream` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `proxy_next_upstream error | timeout | denied | invalid_header | http_500 | http_502 | http_503 | http_504 | http_403 | http_404 | http_429 | non_idempotent | off ...;` По умолчанию: proxy_next_upstream error timeout;. Контекст: http, server, location.
- `proxy_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `proxy_next_upstream_timeout time;` По умолчанию: proxy_next_upstream_timeout 0;. Контекст: http, server, location.
- `proxy_next_upstream_tries` — остаётся — открытый код. Синтаксис: `proxy_next_upstream_tries number;` По умолчанию: proxy_next_upstream_tries 0;. Контекст: http, server, location.
- `proxy_no_cache` — остаётся — открытый код. Синтаксис: `proxy_no_cache string ...;` По умолчанию: —. Контекст: http, server, location.
- `proxy_pass` — остаётся — открытый код. Синтаксис: `proxy_pass URL;` По умолчанию: —. Контекст: location, if in location, limit_except.
- `proxy_pass_header` — остаётся — открытый код. Синтаксис: `proxy_pass_header field;` По умолчанию: —. Контекст: http, server, location.
- `proxy_pass_request_body` — остаётся — открытый код. Синтаксис: `proxy_pass_request_body on | off;` По умолчанию: proxy_pass_request_body on;. Контекст: http, server, location.
- `proxy_pass_request_headers` — остаётся — открытый код. Синтаксис: `proxy_pass_request_headers on | off;` По умолчанию: proxy_pass_request_headers on;. Контекст: http, server, location.
- `proxy_pass_trailers` — остаётся — открытый код. Синтаксис: `proxy_pass_trailers on | off;` По умолчанию: proxy_pass_trailers off;. Контекст: http, server, location.
- `proxy_read_timeout` — остаётся — открытый код. Синтаксис: `proxy_read_timeout time;` По умолчанию: proxy_read_timeout 60s;. Контекст: http, server, location.
- `proxy_redirect` — остаётся — открытый код. Синтаксис: `proxy_redirect default; proxy_redirect off; proxy_redirect redirect replacement;` По умолчанию: proxy_redirect default;. Контекст: http, server, location.
- `proxy_request_buffering` — остаётся — открытый код. Синтаксис: `proxy_request_buffering on | off;` По умолчанию: proxy_request_buffering on;. Контекст: http, server, location.
- `proxy_request_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_request_dynamic on | off;` По умолчанию: proxy_request_dynamic off;. Контекст: http, server, location.
- `proxy_send_lowat` — снят: память и буферы — открытый код. Синтаксис: `proxy_send_lowat size;` По умолчанию: proxy_send_lowat 0;. Контекст: http, server, location.
- `proxy_send_timeout` — остаётся — открытый код. Синтаксис: `proxy_send_timeout time;` По умолчанию: proxy_send_timeout 60s;. Контекст: http, server, location.
- `proxy_set_body` — остаётся — открытый код. Синтаксис: `proxy_set_body value;` По умолчанию: —. Контекст: http, server, location.
- `proxy_set_header` — остаётся — открытый код. Синтаксис: `proxy_set_header field value;` По умолчанию: proxy_set_header Host $proxy_host;proxy_set_header Connection close;. Контекст: http, server, location.
- `proxy_socket_keepalive` — остаётся — открытый код. Синтаксис: `proxy_socket_keepalive on | off;` По умолчанию: proxy_socket_keepalive off;. Контекст: http, server, location.
- `proxy_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `proxy_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_certificate` — остаётся — открытый код. Синтаксис: `proxy_ssl_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_certificate_cache` — остаётся — открытый код. Синтаксис: `proxy_ssl_certificate_cache off; proxy_ssl_certificate_cache max=N [inactive=time] [valid=time];` По умолчанию: proxy_ssl_certificate_cache off;. Контекст: http, server, location.
- `proxy_ssl_certificate_key` — остаётся — открытый код. Синтаксис: `proxy_ssl_certificate_key file;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_ciphers` — остаётся — открытый код. Синтаксис: `proxy_ssl_ciphers ciphers;` По умолчанию: proxy_ssl_ciphers DEFAULT;. Контекст: http, server, location.
- `proxy_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `proxy_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_crl` — остаётся — открытый код. Синтаксис: `proxy_ssl_crl file;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_key_log` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_ssl_key_log path;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_name` — остаётся — открытый код. Синтаксис: `proxy_ssl_name name;` По умолчанию: proxy_ssl_name $proxy_host;. Контекст: http, server, location.
- `proxy_ssl_password_file` — остаётся — открытый код. Синтаксис: `proxy_ssl_password_file file;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_protocols` — остаётся — открытый код. Синтаксис: `proxy_ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: proxy_ssl_protocols TLSv1.2 TLSv1.3;. Контекст: http, server, location.
- `proxy_ssl_server_name` — остаётся — открытый код. Синтаксис: `proxy_ssl_server_name on | off;` По умолчанию: proxy_ssl_server_name off;. Контекст: http, server, location.
- `proxy_ssl_session_reuse` — остаётся — открытый код. Синтаксис: `proxy_ssl_session_reuse on | off;` По умолчанию: proxy_ssl_session_reuse on;. Контекст: http, server, location.
- `proxy_ssl_trusted_certificate` — остаётся — открытый код. Синтаксис: `proxy_ssl_trusted_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `proxy_ssl_verify` — остаётся — открытый код. Синтаксис: `proxy_ssl_verify on | off;` По умолчанию: proxy_ssl_verify off;. Контекст: http, server, location.
- `proxy_ssl_verify_depth` — остаётся — открытый код. Синтаксис: `proxy_ssl_verify_depth number;` По умолчанию: proxy_ssl_verify_depth 1;. Контекст: http, server, location.
- `proxy_store` — остаётся — открытый код. Синтаксис: `proxy_store on | off | string;` По умолчанию: proxy_store off;. Контекст: http, server, location.
- `proxy_store_access` — остаётся — открытый код. Синтаксис: `proxy_store_access users:permissions ...;` По умолчанию: proxy_store_access user:rw;. Контекст: http, server, location.
- `proxy_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_temp_file_write_size size;` По умолчанию: proxy_temp_file_write_size 8k|16k;. Контекст: http, server, location.
- `proxy_temp_path` — остаётся — открытый код. Синтаксис: `proxy_temp_path path [level1 [level2 [level3]]];` По умолчанию: proxy_temp_path proxy_temp;. Контекст: http, server, location.

## ngx_http_random_index_module

Страница: https://nginx.org/en/docs/http/ngx_http_random_index_module.html

- `random_index` — остаётся — открытый код. Синтаксис: `random_index on | off;` По умолчанию: random_index off;. Контекст: location.

## ngx_http_realip_module

Страница: https://nginx.org/en/docs/http/ngx_http_realip_module.html

- `real_ip_header` — остаётся — открытый код. Синтаксис: `real_ip_header field | X-Real-IP | X-Forwarded-For | proxy_protocol;` По умолчанию: real_ip_header X-Real-IP;. Контекст: http, server, location.
- `real_ip_recursive` — остаётся — открытый код. Синтаксис: `real_ip_recursive on | off;` По умолчанию: real_ip_recursive off;. Контекст: http, server, location.
- `set_real_ip_from` — остаётся — открытый код. Синтаксис: `set_real_ip_from address | CIDR | unix:;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_referer_module

Страница: https://nginx.org/en/docs/http/ngx_http_referer_module.html

- `referer_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `referer_hash_bucket_size size;` По умолчанию: referer_hash_bucket_size 64;. Контекст: server, location.
- `referer_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `referer_hash_max_size size;` По умолчанию: referer_hash_max_size 2048;. Контекст: server, location.
- `valid_referers` — остаётся — открытый код. Синтаксис: `valid_referers none | blocked | server_names | string ...;` По умолчанию: —. Контекст: server, location.

## ngx_http_rewrite_module

Страница: https://nginx.org/en/docs/http/ngx_http_rewrite_module.html

- `break` — остаётся — открытый код. Синтаксис: `break;` По умолчанию: —. Контекст: server, location, if.
- `if` — остаётся — открытый код. Синтаксис: `if (condition) { ... }` По умолчанию: —. Контекст: server, location.
- `return` — остаётся — открытый код. Синтаксис: `return code [text]; return code URL; return URL;` По умолчанию: —. Контекст: server, location, if.
- `rewrite` — остаётся — открытый код. Синтаксис: `rewrite regex replacement [flag];` По умолчанию: —. Контекст: server, location, if.
- `rewrite_log` — остаётся — открытый код. Синтаксис: `rewrite_log on | off;` По умолчанию: rewrite_log off;. Контекст: http, server, location, if.
- `set` — остаётся — открытый код. Синтаксис: `set $variable value;` По умолчанию: —. Контекст: server, location, if.
- `uninitialized_variable_warn` — остаётся — открытый код. Синтаксис: `uninitialized_variable_warn on | off;` По умолчанию: uninitialized_variable_warn on;. Контекст: http, server, location, if.

## ngx_http_scgi_module

Страница: https://nginx.org/en/docs/http/ngx_http_scgi_module.html

- `scgi_allow_upstream` — остаётся — директива только в NGINX Plus. Синтаксис: `scgi_allow_upstream string ...;` По умолчанию: —. Контекст: http, server, location.
- `scgi_bind` — остаётся — открытый код. Синтаксис: `scgi_bind address [transparent] | off;` По умолчанию: —. Контекст: http, server, location.
- `scgi_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `scgi_bind_dynamic on | off;` По умолчанию: scgi_bind_dynamic off;. Контекст: http, server, location.
- `scgi_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `scgi_buffer_size size;` По умолчанию: scgi_buffer_size 4k|8k;. Контекст: http, server, location.
- `scgi_buffering` — остаётся — открытый код. Синтаксис: `scgi_buffering on | off;` По умолчанию: scgi_buffering on;. Контекст: http, server, location.
- `scgi_buffers` — снят: память и буферы — открытый код. Синтаксис: `scgi_buffers number size;` По умолчанию: scgi_buffers 8 4k|8k;. Контекст: http, server, location.
- `scgi_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `scgi_busy_buffers_size size;` По умолчанию: scgi_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `scgi_cache` — остаётся — открытый код. Синтаксис: `scgi_cache zone | off;` По умолчанию: scgi_cache off;. Контекст: http, server, location.
- `scgi_cache_background_update` — остаётся — открытый код. Синтаксис: `scgi_cache_background_update on | off;` По умолчанию: scgi_cache_background_update off;. Контекст: http, server, location.
- `scgi_cache_bypass` — остаётся — открытый код. Синтаксис: `scgi_cache_bypass string ...;` По умолчанию: —. Контекст: http, server, location.
- `scgi_cache_key` — остаётся — открытый код. Синтаксис: `scgi_cache_key string;` По умолчанию: —. Контекст: http, server, location.
- `scgi_cache_lock` — остаётся — открытый код. Синтаксис: `scgi_cache_lock on | off;` По умолчанию: scgi_cache_lock off;. Контекст: http, server, location.
- `scgi_cache_lock_age` — остаётся — открытый код. Синтаксис: `scgi_cache_lock_age time;` По умолчанию: scgi_cache_lock_age 5s;. Контекст: http, server, location.
- `scgi_cache_lock_timeout` — остаётся — открытый код. Синтаксис: `scgi_cache_lock_timeout time;` По умолчанию: scgi_cache_lock_timeout 5s;. Контекст: http, server, location.
- `scgi_cache_max_range_offset` — остаётся — открытый код. Синтаксис: `scgi_cache_max_range_offset number;` По умолчанию: —. Контекст: http, server, location.
- `scgi_cache_methods` — остаётся — открытый код. Синтаксис: `scgi_cache_methods GET | HEAD | POST ...;` По умолчанию: scgi_cache_methods GET HEAD;. Контекст: http, server, location.
- `scgi_cache_min_uses` — остаётся — открытый код. Синтаксис: `scgi_cache_min_uses number;` По умолчанию: scgi_cache_min_uses 1;. Контекст: http, server, location.
- `scgi_cache_path` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `scgi_cache_path path [levels=levels] [use_temp_path=on|off] keys_zone=name:size [inactive=time] [max_size=size] [min_free=size] [manager_files=number] [manager_sleep=time] [manager_threshold=time] [loader_files=number] [loader_sleep=time] [loader_threshold=time] [purger=on|off] [purger_files=number] [purger_sleep=time] [purger_threshold=time];` По умолчанию: —. Контекст: http.
- `scgi_cache_purge` — остаётся — директива только в NGINX Plus. Синтаксис: `scgi_cache_purge string ...;` По умолчанию: —. Контекст: http, server, location.
- `scgi_cache_revalidate` — остаётся — открытый код. Синтаксис: `scgi_cache_revalidate on | off;` По умолчанию: scgi_cache_revalidate off;. Контекст: http, server, location.
- `scgi_cache_use_stale` — остаётся — открытый код. Синтаксис: `scgi_cache_use_stale error | timeout | invalid_header | updating | http_500 | http_503 | http_403 | http_404 | http_429 | off ...;` По умолчанию: scgi_cache_use_stale off;. Контекст: http, server, location.
- `scgi_cache_valid` — остаётся — открытый код. Синтаксис: `scgi_cache_valid [code ...] time;` По умолчанию: —. Контекст: http, server, location.
- `scgi_connect_timeout` — остаётся — открытый код. Синтаксис: `scgi_connect_timeout time;` По умолчанию: scgi_connect_timeout 60s;. Контекст: http, server, location.
- `scgi_force_ranges` — остаётся — открытый код. Синтаксис: `scgi_force_ranges on | off;` По умолчанию: scgi_force_ranges off;. Контекст: http, server, location.
- `scgi_hide_header` — остаётся — открытый код. Синтаксис: `scgi_hide_header field;` По умолчанию: —. Контекст: http, server, location.
- `scgi_ignore_client_abort` — остаётся — открытый код. Синтаксис: `scgi_ignore_client_abort on | off;` По умолчанию: scgi_ignore_client_abort off;. Контекст: http, server, location.
- `scgi_ignore_headers` — остаётся — открытый код. Синтаксис: `scgi_ignore_headers field ...;` По умолчанию: —. Контекст: http, server, location.
- `scgi_intercept_errors` — остаётся — открытый код. Синтаксис: `scgi_intercept_errors on | off;` По умолчанию: scgi_intercept_errors off;. Контекст: http, server, location.
- `scgi_limit_rate` — остаётся — открытый код. Синтаксис: `scgi_limit_rate rate;` По умолчанию: scgi_limit_rate 0;. Контекст: http, server, location.
- `scgi_max_temp_file_size` — остаётся — открытый код. Синтаксис: `scgi_max_temp_file_size size;` По умолчанию: scgi_max_temp_file_size 1024m;. Контекст: http, server, location.
- `scgi_next_upstream` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `scgi_next_upstream error | timeout | denied | invalid_header | http_500 | http_503 | http_403 | http_404 | http_429 | non_idempotent | off ...;` По умолчанию: scgi_next_upstream error timeout;. Контекст: http, server, location.
- `scgi_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `scgi_next_upstream_timeout time;` По умолчанию: scgi_next_upstream_timeout 0;. Контекст: http, server, location.
- `scgi_next_upstream_tries` — остаётся — открытый код. Синтаксис: `scgi_next_upstream_tries number;` По умолчанию: scgi_next_upstream_tries 0;. Контекст: http, server, location.
- `scgi_no_cache` — остаётся — открытый код. Синтаксис: `scgi_no_cache string ...;` По умолчанию: —. Контекст: http, server, location.
- `scgi_param` — остаётся — открытый код. Синтаксис: `scgi_param parameter value [if_not_empty];` По умолчанию: scgi_param HTTP_HOST $host$is_request_port$request_port;. Контекст: http, server, location.
- `scgi_pass` — остаётся — открытый код. Синтаксис: `scgi_pass address;` По умолчанию: —. Контекст: location, if in location.
- `scgi_pass_header` — остаётся — открытый код. Синтаксис: `scgi_pass_header field;` По умолчанию: —. Контекст: http, server, location.
- `scgi_pass_request_body` — остаётся — открытый код. Синтаксис: `scgi_pass_request_body on | off;` По умолчанию: scgi_pass_request_body on;. Контекст: http, server, location.
- `scgi_pass_request_headers` — остаётся — открытый код. Синтаксис: `scgi_pass_request_headers on | off;` По умолчанию: scgi_pass_request_headers on;. Контекст: http, server, location.
- `scgi_read_timeout` — остаётся — открытый код. Синтаксис: `scgi_read_timeout time;` По умолчанию: scgi_read_timeout 60s;. Контекст: http, server, location.
- `scgi_request_buffering` — остаётся — открытый код. Синтаксис: `scgi_request_buffering on | off;` По умолчанию: scgi_request_buffering on;. Контекст: http, server, location.
- `scgi_request_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `scgi_request_dynamic on | off;` По умолчанию: scgi_request_dynamic off;. Контекст: http, server, location.
- `scgi_send_timeout` — остаётся — открытый код. Синтаксис: `scgi_send_timeout time;` По умолчанию: scgi_send_timeout 60s;. Контекст: http, server, location.
- `scgi_socket_keepalive` — остаётся — открытый код. Синтаксис: `scgi_socket_keepalive on | off;` По умолчанию: scgi_socket_keepalive off;. Контекст: http, server, location.
- `scgi_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `scgi_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `scgi_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `scgi_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `scgi_store` — остаётся — открытый код. Синтаксис: `scgi_store on | off | string;` По умолчанию: scgi_store off;. Контекст: http, server, location.
- `scgi_store_access` — остаётся — открытый код. Синтаксис: `scgi_store_access users:permissions ...;` По умолчанию: scgi_store_access user:rw;. Контекст: http, server, location.
- `scgi_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `scgi_temp_file_write_size size;` По умолчанию: scgi_temp_file_write_size 8k|16k;. Контекст: http, server, location.
- `scgi_temp_path` — остаётся — открытый код. Синтаксис: `scgi_temp_path path [level1 [level2 [level3]]];` По умолчанию: scgi_temp_path scgi_temp;. Контекст: http, server, location.

## ngx_http_secure_link_module

Страница: https://nginx.org/en/docs/http/ngx_http_secure_link_module.html

- `secure_link` — остаётся — открытый код. Синтаксис: `secure_link expression;` По умолчанию: —. Контекст: http, server, location.
- `secure_link_md5` — остаётся — открытый код. Синтаксис: `secure_link_md5 expression;` По умолчанию: —. Контекст: http, server, location.
- `secure_link_secret` — остаётся — открытый код. Синтаксис: `secure_link_secret word;` По умолчанию: —. Контекст: location.

## ngx_http_session_log_module

Страница: https://nginx.org/en/docs/http/ngx_http_session_log_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `session_log` — остаётся — NGINX Plus. Синтаксис: `session_log name | off;` По умолчанию: session_log off;. Контекст: http, server, location.
- `session_log_format` — остаётся — NGINX Plus. Синтаксис: `session_log_format name string ...;` По умолчанию: session_log_format combined "...";. Контекст: http.
- `session_log_zone` — остаётся — NGINX Plus. Синтаксис: `session_log_zone path zone=name:size [format=format] [timeout=time] [id=id] [md5=md5] ;` По умолчанию: —. Контекст: http.

## ngx_http_slice_module

Страница: https://nginx.org/en/docs/http/ngx_http_slice_module.html

- `slice` — остаётся — открытый код. Синтаксис: `slice size;` По умолчанию: slice 0;. Контекст: http, server, location.

## ngx_http_split_clients_module

Страница: https://nginx.org/en/docs/http/ngx_http_split_clients_module.html

- `split_clients` — остаётся — открытый код. Синтаксис: `split_clients string $variable { ... }` По умолчанию: —. Контекст: http.

## ngx_http_ssi_module

Страница: https://nginx.org/en/docs/http/ngx_http_ssi_module.html

- `ssi` — остаётся — открытый код. Синтаксис: `ssi on | off;` По умолчанию: ssi off;. Контекст: http, server, location, if in location.
- `ssi_last_modified` — остаётся — открытый код. Синтаксис: `ssi_last_modified on | off;` По умолчанию: ssi_last_modified off;. Контекст: http, server, location.
- `ssi_min_file_chunk` — снят: память и буферы — открытый код. Синтаксис: `ssi_min_file_chunk size;` По умолчанию: ssi_min_file_chunk 1k;. Контекст: http, server, location.
- `ssi_silent_errors` — остаётся — открытый код. Синтаксис: `ssi_silent_errors on | off;` По умолчанию: ssi_silent_errors off;. Контекст: http, server, location.
- `ssi_types` — остаётся — открытый код. Синтаксис: `ssi_types mime-type ...;` По умолчанию: ssi_types text/html;. Контекст: http, server, location.
- `ssi_value_length` — остаётся — открытый код. Синтаксис: `ssi_value_length length;` По умолчанию: ssi_value_length 256;. Контекст: http, server, location.

## ngx_http_ssl_module

Страница: https://nginx.org/en/docs/http/ngx_http_ssl_module.html

- `ssl` — остаётся — открытый код. Синтаксис: `ssl on | off;` По умолчанию: ssl off;. Контекст: http, server.
- `ssl_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `ssl_buffer_size size;` По умолчанию: ssl_buffer_size 16k;. Контекст: http, server.
- `ssl_certificate` — остаётся — открытый код. Синтаксис: `ssl_certificate file;` По умолчанию: —. Контекст: http, server.
- `ssl_certificate_cache` — остаётся — открытый код. Синтаксис: `ssl_certificate_cache off; ssl_certificate_cache max=N [inactive=time] [valid=time];` По умолчанию: ssl_certificate_cache off;. Контекст: http, server.
- `ssl_certificate_compression` — остаётся — открытый код. Синтаксис: `ssl_certificate_compression on | off;` По умолчанию: ssl_certificate_compression off;. Контекст: http, server.
- `ssl_certificate_key` — остаётся — открытый код. Синтаксис: `ssl_certificate_key file;` По умолчанию: —. Контекст: http, server.
- `ssl_ciphers` — остаётся — открытый код. Синтаксис: `ssl_ciphers ciphers;` По умолчанию: ssl_ciphers HIGH:!aNULL:!MD5;. Контекст: http, server.
- `ssl_client_certificate` — остаётся — открытый код. Синтаксис: `ssl_client_certificate file;` По умолчанию: —. Контекст: http, server.
- `ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_conf_command name value;` По умолчанию: —. Контекст: http, server.
- `ssl_crl` — остаётся — открытый код. Синтаксис: `ssl_crl file;` По умолчанию: —. Контекст: http, server.
- `ssl_dhparam` — остаётся — открытый код. Синтаксис: `ssl_dhparam file;` По умолчанию: —. Контекст: http, server.
- `ssl_early_data` — остаётся — открытый код. Синтаксис: `ssl_early_data on | off;` По умолчанию: ssl_early_data off;. Контекст: http, server.
- `ssl_ecdh_curve` — остаётся — открытый код. Синтаксис: `ssl_ecdh_curve curve;` По умолчанию: ssl_ecdh_curve auto;. Контекст: http, server.
- `ssl_ech_file` — остаётся — открытый код. Синтаксис: `ssl_ech_file file;` По умолчанию: —. Контекст: http, server.
- `ssl_key_log` — остаётся — директива только в NGINX Plus. Синтаксис: `ssl_key_log path;` По умолчанию: —. Контекст: http, server.
- `ssl_ocsp` — остаётся — открытый код. Синтаксис: `ssl_ocsp on | off | leaf;` По умолчанию: ssl_ocsp off;. Контекст: http, server.
- `ssl_ocsp_cache` — остаётся — открытый код. Синтаксис: `ssl_ocsp_cache off | [shared:name:size];` По умолчанию: ssl_ocsp_cache off;. Контекст: http, server.
- `ssl_ocsp_responder` — остаётся — открытый код. Синтаксис: `ssl_ocsp_responder url;` По умолчанию: —. Контекст: http, server.
- `ssl_password_file` — остаётся — открытый код. Синтаксис: `ssl_password_file file;` По умолчанию: —. Контекст: http, server.
- `ssl_prefer_server_ciphers` — остаётся — открытый код. Синтаксис: `ssl_prefer_server_ciphers on | off;` По умолчанию: ssl_prefer_server_ciphers off;. Контекст: http, server.
- `ssl_protocols` — остаётся — открытый код. Синтаксис: `ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: ssl_protocols TLSv1.2 TLSv1.3;. Контекст: http, server.
- `ssl_reject_handshake` — остаётся — открытый код. Синтаксис: `ssl_reject_handshake on | off;` По умолчанию: ssl_reject_handshake off;. Контекст: http, server.
- `ssl_session_cache` — остаётся — открытый код. Синтаксис: `ssl_session_cache off | none | [builtin[:size]] [shared:name:size];` По умолчанию: ssl_session_cache none;. Контекст: http, server.
- `ssl_session_ticket_key` — остаётся — открытый код. Синтаксис: `ssl_session_ticket_key file;` По умолчанию: —. Контекст: http, server.
- `ssl_session_tickets` — остаётся — открытый код. Синтаксис: `ssl_session_tickets on | off;` По умолчанию: ssl_session_tickets on;. Контекст: http, server.
- `ssl_session_timeout` — остаётся — открытый код. Синтаксис: `ssl_session_timeout time;` По умолчанию: ssl_session_timeout 5m;. Контекст: http, server.
- `ssl_stapling` — остаётся — открытый код. Синтаксис: `ssl_stapling on | off;` По умолчанию: ssl_stapling off;. Контекст: http, server.
- `ssl_stapling_file` — остаётся — открытый код. Синтаксис: `ssl_stapling_file file;` По умолчанию: —. Контекст: http, server.
- `ssl_stapling_responder` — остаётся — открытый код. Синтаксис: `ssl_stapling_responder url;` По умолчанию: —. Контекст: http, server.
- `ssl_stapling_verify` — остаётся — открытый код. Синтаксис: `ssl_stapling_verify on | off;` По умолчанию: ssl_stapling_verify off;. Контекст: http, server.
- `ssl_trusted_certificate` — остаётся — открытый код. Синтаксис: `ssl_trusted_certificate file;` По умолчанию: —. Контекст: http, server.
- `ssl_verify_client` — остаётся — открытый код. Синтаксис: `ssl_verify_client on | off | optional | optional_no_ca;` По умолчанию: ssl_verify_client off;. Контекст: http, server.
- `ssl_verify_depth` — остаётся — открытый код. Синтаксис: `ssl_verify_depth number;` По умолчанию: ssl_verify_depth 1;. Контекст: http, server.

## ngx_http_status_module

Страница: https://nginx.org/en/docs/http/ngx_http_status_module.html

Пометка на странице: This module was available as part of our commercial subscription until 1.

- `status` — остаётся — исторический Plus, модуль заменён. Синтаксис: `status;` По умолчанию: —. Контекст: location.
- `status_format` — остаётся — исторический Plus, модуль заменён. Синтаксис: `status_format json; status_format jsonp [callback];` По умолчанию: status_format json;. Контекст: http, server, location.
- `status_zone` — остаётся — исторический Plus, модуль заменён. Синтаксис: `status_zone zone;` По умолчанию: —. Контекст: server.

## ngx_http_stub_status_module

Страница: https://nginx.org/en/docs/http/ngx_http_stub_status_module.html

- `stub_status` — остаётся — открытый код. Синтаксис: `stub_status;` По умолчанию: —. Контекст: server, location.

## ngx_http_sub_module

Страница: https://nginx.org/en/docs/http/ngx_http_sub_module.html

- `sub_filter` — остаётся — открытый код. Синтаксис: `sub_filter string replacement;` По умолчанию: —. Контекст: http, server, location.
- `sub_filter_last_modified` — остаётся — открытый код. Синтаксис: `sub_filter_last_modified on | off;` По умолчанию: sub_filter_last_modified off;. Контекст: http, server, location.
- `sub_filter_once` — остаётся — открытый код. Синтаксис: `sub_filter_once on | off;` По умолчанию: sub_filter_once on;. Контекст: http, server, location.
- `sub_filter_types` — остаётся — открытый код. Синтаксис: `sub_filter_types mime-type ...;` По умолчанию: sub_filter_types text/html;. Контекст: http, server, location.

## ngx_http_tunnel_module

Страница: https://nginx.org/en/docs/http/ngx_http_tunnel_module.html

- `tunnel_allow_upstream` — остаётся — директива только в NGINX Plus. Синтаксис: `tunnel_allow_upstream string ...;` По умолчанию: —. Контекст: http, server, location.
- `tunnel_bind` — остаётся — открытый код. Синтаксис: `tunnel_bind address | off;` По умолчанию: —. Контекст: http, server, location.
- `tunnel_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `tunnel_bind_dynamic on | off;` По умолчанию: tunnel_bind_dynamic off;. Контекст: http, server, location.
- `tunnel_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `tunnel_buffer_size size;` По умолчанию: tunnel_buffer_size 16k;. Контекст: http, server, location.
- `tunnel_connect_timeout` — остаётся — открытый код. Синтаксис: `tunnel_connect_timeout time;` По умолчанию: tunnel_connect_timeout 60s;. Контекст: http, server, location.
- `tunnel_next_upstream` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `tunnel_next_upstream error | timeout | denied | off ...;` По умолчанию: tunnel_next_upstream error timeout;. Контекст: http, server, location.
- `tunnel_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `tunnel_next_upstream_timeout time;` По умолчанию: tunnel_next_upstream_timeout 0;. Контекст: http, server, location.
- `tunnel_next_upstream_tries` — остаётся — открытый код. Синтаксис: `tunnel_next_upstream_tries number;` По умолчанию: tunnel_next_upstream_tries 0;. Контекст: http, server, location.
- `tunnel_pass` — остаётся — открытый код. Синтаксис: `tunnel_pass [address];` По умолчанию: —. Контекст: server, location, if in location.
- `tunnel_read_timeout` — остаётся — открытый код. Синтаксис: `tunnel_read_timeout time;` По умолчанию: tunnel_read_timeout 60s;. Контекст: http, server, location.
- `tunnel_send_lowat` — снят: память и буферы — открытый код. Синтаксис: `tunnel_send_lowat size;` По умолчанию: tunnel_send_lowat 0;. Контекст: http, server, location.
- `tunnel_send_timeout` — остаётся — открытый код. Синтаксис: `tunnel_send_timeout time;` По умолчанию: tunnel_send_timeout 60s;. Контекст: http, server, location.
- `tunnel_socket_keepalive` — остаётся — открытый код. Синтаксис: `tunnel_socket_keepalive on | off;` По умолчанию: tunnel_socket_keepalive off;. Контекст: http, server, location.
- `tunnel_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `tunnel_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `tunnel_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `tunnel_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.

## ngx_http_upstream_conf_module

Страница: https://nginx.org/en/docs/http/ngx_http_upstream_conf_module.html

Пометка на странице: This module was available as part of our commercial subscription until 1.

- `upstream_conf` — остаётся — исторический Plus, модуль заменён. Синтаксис: `upstream_conf;` По умолчанию: —. Контекст: location.

## ngx_http_upstream_hc_module

Страница: https://nginx.org/en/docs/http/ngx_http_upstream_hc_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `health_check` — остаётся — NGINX Plus. Синтаксис: `health_check [parameters];` По умолчанию: —. Контекст: location.
- `match` — остаётся — NGINX Plus. Синтаксис: `match name { ... }` По умолчанию: —. Контекст: http.

## ngx_http_upstream_module

Страница: https://nginx.org/en/docs/http/ngx_http_upstream_module.html

- `hash` — остаётся — открытый код. Синтаксис: `hash key [consistent];` По умолчанию: —. Контекст: upstream.
- `ip_hash` — остаётся — открытый код. Синтаксис: `ip_hash;` По умолчанию: —. Контекст: upstream.
- `keepalive` — остаётся — открытый код. Синтаксис: `keepalive connections [local];` По умолчанию: keepalive 32 local;. Контекст: upstream.
- `keepalive_requests` — остаётся — открытый код. Синтаксис: `keepalive_requests number;` По умолчанию: keepalive_requests 1000;. Контекст: upstream.
- `keepalive_time` — остаётся — открытый код. Синтаксис: `keepalive_time time;` По умолчанию: keepalive_time 1h;. Контекст: upstream.
- `keepalive_timeout` — остаётся — открытый код. Синтаксис: `keepalive_timeout timeout;` По умолчанию: keepalive_timeout 60s;. Контекст: upstream.
- `least_conn` — остаётся — открытый код. Синтаксис: `least_conn;` По умолчанию: —. Контекст: upstream.
- `least_time` — остаётся — открытый код, раньше только Plus. Синтаксис: `least_time header | last_byte [inflight];` По умолчанию: —. Контекст: upstream.
- `ntlm` — остаётся — директива только в NGINX Plus. Синтаксис: `ntlm;` По умолчанию: —. Контекст: upstream.
- `queue` — остаётся — директива только в NGINX Plus. Синтаксис: `queue number [timeout=time];` По умолчанию: —. Контекст: upstream.
- `random` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `random [two [method]];` По умолчанию: —. Контекст: upstream.
- `resolver` — остаётся — открытый код, раньше только Plus. Синтаксис: `resolver address ... [valid=time] [ipv4=on|off] [ipv6=on|off] [status_zone=zone];` По умолчанию: —. Контекст: upstream.
- `resolver_timeout` — остаётся — открытый код, раньше только Plus. Синтаксис: `resolver_timeout time;` По умолчанию: resolver_timeout 30s;. Контекст: upstream.
- `server` — остаётся — открытый код, раньше только Plus, часть ещё в Plus. Синтаксис: `server address [parameters];` По умолчанию: —. Контекст: upstream.
- `state` — остаётся — директива только в NGINX Plus. Синтаксис: `state file;` По умолчанию: —. Контекст: upstream.
- `sticky` — остаётся — открытый код, раньше только Plus, часть ещё в Plus. Синтаксис: `sticky cookie name [expires=time] [domain=domain] [httponly] [samesite=strict|lax|none|$variable] [secure] [path=path]; sticky route $variable ...; sticky learn create=$variable lookup=$variable zone=name:size [timeout=time] [header] [sync];` По умолчанию: —. Контекст: upstream.
- `upstream` — остаётся — открытый код. Синтаксис: `upstream name { ... }` По умолчанию: —. Контекст: http.
- `zone` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `zone name [size];` По умолчанию: —. Контекст: upstream.

## ngx_http_userid_module

Страница: https://nginx.org/en/docs/http/ngx_http_userid_module.html

- `userid` — остаётся — открытый код. Синтаксис: `userid on | v1 | log | off;` По умолчанию: userid off;. Контекст: http, server, location.
- `userid_domain` — остаётся — открытый код. Синтаксис: `userid_domain name | none;` По умолчанию: userid_domain none;. Контекст: http, server, location.
- `userid_expires` — остаётся — открытый код. Синтаксис: `userid_expires time | max | off;` По умолчанию: userid_expires off;. Контекст: http, server, location.
- `userid_flags` — остаётся — открытый код. Синтаксис: `userid_flags off | flag ...;` По умолчанию: userid_flags off;. Контекст: http, server, location.
- `userid_mark` — остаётся — открытый код. Синтаксис: `userid_mark letter | digit | = | off;` По умолчанию: userid_mark off;. Контекст: http, server, location.
- `userid_name` — остаётся — открытый код. Синтаксис: `userid_name name;` По умолчанию: userid_name uid;. Контекст: http, server, location.
- `userid_p3p` — остаётся — открытый код. Синтаксис: `userid_p3p string | none;` По умолчанию: userid_p3p none;. Контекст: http, server, location.
- `userid_path` — остаётся — открытый код. Синтаксис: `userid_path path;` По умолчанию: userid_path /;. Контекст: http, server, location.
- `userid_service` — остаётся — открытый код. Синтаксис: `userid_service number;` По умолчанию: userid_service IP address of the server;. Контекст: http, server, location.

## ngx_http_uwsgi_module

Страница: https://nginx.org/en/docs/http/ngx_http_uwsgi_module.html

- `uwsgi_allow_upstream` — остаётся — директива только в NGINX Plus. Синтаксис: `uwsgi_allow_upstream string ...;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_bind` — остаётся — открытый код. Синтаксис: `uwsgi_bind address [transparent] | off;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `uwsgi_bind_dynamic on | off;` По умолчанию: uwsgi_bind_dynamic off;. Контекст: http, server, location.
- `uwsgi_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_buffer_size size;` По умолчанию: uwsgi_buffer_size 4k|8k;. Контекст: http, server, location.
- `uwsgi_buffering` — остаётся — открытый код. Синтаксис: `uwsgi_buffering on | off;` По умолчанию: uwsgi_buffering on;. Контекст: http, server, location.
- `uwsgi_buffers` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_buffers number size;` По умолчанию: uwsgi_buffers 8 4k|8k;. Контекст: http, server, location.
- `uwsgi_busy_buffers_size` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_busy_buffers_size size;` По умолчанию: uwsgi_busy_buffers_size 8k|16k;. Контекст: http, server, location.
- `uwsgi_cache` — остаётся — открытый код. Синтаксис: `uwsgi_cache zone | off;` По умолчанию: uwsgi_cache off;. Контекст: http, server, location.
- `uwsgi_cache_background_update` — остаётся — открытый код. Синтаксис: `uwsgi_cache_background_update on | off;` По умолчанию: uwsgi_cache_background_update off;. Контекст: http, server, location.
- `uwsgi_cache_bypass` — остаётся — открытый код. Синтаксис: `uwsgi_cache_bypass string ...;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_cache_key` — остаётся — открытый код. Синтаксис: `uwsgi_cache_key string;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_cache_lock` — остаётся — открытый код. Синтаксис: `uwsgi_cache_lock on | off;` По умолчанию: uwsgi_cache_lock off;. Контекст: http, server, location.
- `uwsgi_cache_lock_age` — остаётся — открытый код. Синтаксис: `uwsgi_cache_lock_age time;` По умолчанию: uwsgi_cache_lock_age 5s;. Контекст: http, server, location.
- `uwsgi_cache_lock_timeout` — остаётся — открытый код. Синтаксис: `uwsgi_cache_lock_timeout time;` По умолчанию: uwsgi_cache_lock_timeout 5s;. Контекст: http, server, location.
- `uwsgi_cache_max_range_offset` — остаётся — открытый код. Синтаксис: `uwsgi_cache_max_range_offset number;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_cache_methods` — остаётся — открытый код. Синтаксис: `uwsgi_cache_methods GET | HEAD | POST ...;` По умолчанию: uwsgi_cache_methods GET HEAD;. Контекст: http, server, location.
- `uwsgi_cache_min_uses` — остаётся — открытый код. Синтаксис: `uwsgi_cache_min_uses number;` По умолчанию: uwsgi_cache_min_uses 1;. Контекст: http, server, location.
- `uwsgi_cache_path` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `uwsgi_cache_path path [levels=levels] [use_temp_path=on|off] keys_zone=name:size [inactive=time] [max_size=size] [min_free=size] [manager_files=number] [manager_sleep=time] [manager_threshold=time] [loader_files=number] [loader_sleep=time] [loader_threshold=time] [purger=on|off] [purger_files=number] [purger_sleep=time] [purger_threshold=time];` По умолчанию: —. Контекст: http.
- `uwsgi_cache_purge` — остаётся — директива только в NGINX Plus. Синтаксис: `uwsgi_cache_purge string ...;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_cache_revalidate` — остаётся — открытый код. Синтаксис: `uwsgi_cache_revalidate on | off;` По умолчанию: uwsgi_cache_revalidate off;. Контекст: http, server, location.
- `uwsgi_cache_use_stale` — остаётся — открытый код. Синтаксис: `uwsgi_cache_use_stale error | timeout | invalid_header | updating | http_500 | http_503 | http_403 | http_404 | http_429 | off ...;` По умолчанию: uwsgi_cache_use_stale off;. Контекст: http, server, location.
- `uwsgi_cache_valid` — остаётся — открытый код. Синтаксис: `uwsgi_cache_valid [code ...] time;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_connect_timeout` — остаётся — открытый код. Синтаксис: `uwsgi_connect_timeout time;` По умолчанию: uwsgi_connect_timeout 60s;. Контекст: http, server, location.
- `uwsgi_force_ranges` — остаётся — открытый код. Синтаксис: `uwsgi_force_ranges on | off;` По умолчанию: uwsgi_force_ranges off;. Контекст: http, server, location.
- `uwsgi_hide_header` — остаётся — открытый код. Синтаксис: `uwsgi_hide_header field;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ignore_client_abort` — остаётся — открытый код. Синтаксис: `uwsgi_ignore_client_abort on | off;` По умолчанию: uwsgi_ignore_client_abort off;. Контекст: http, server, location.
- `uwsgi_ignore_headers` — остаётся — открытый код. Синтаксис: `uwsgi_ignore_headers field ...;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_intercept_errors` — остаётся — открытый код. Синтаксис: `uwsgi_intercept_errors on | off;` По умолчанию: uwsgi_intercept_errors off;. Контекст: http, server, location.
- `uwsgi_limit_rate` — остаётся — открытый код. Синтаксис: `uwsgi_limit_rate rate;` По умолчанию: uwsgi_limit_rate 0;. Контекст: http, server, location.
- `uwsgi_max_temp_file_size` — остаётся — открытый код. Синтаксис: `uwsgi_max_temp_file_size size;` По умолчанию: uwsgi_max_temp_file_size 1024m;. Контекст: http, server, location.
- `uwsgi_modifier1` — остаётся — открытый код. Синтаксис: `uwsgi_modifier1 number;` По умолчанию: uwsgi_modifier1 0;. Контекст: http, server, location.
- `uwsgi_modifier2` — остаётся — открытый код. Синтаксис: `uwsgi_modifier2 number;` По умолчанию: uwsgi_modifier2 0;. Контекст: http, server, location.
- `uwsgi_next_upstream` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `uwsgi_next_upstream error | timeout | denied | invalid_header | http_500 | http_503 | http_403 | http_404 | http_429 | non_idempotent | off ...;` По умолчанию: uwsgi_next_upstream error timeout;. Контекст: http, server, location.
- `uwsgi_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `uwsgi_next_upstream_timeout time;` По умолчанию: uwsgi_next_upstream_timeout 0;. Контекст: http, server, location.
- `uwsgi_next_upstream_tries` — остаётся — открытый код. Синтаксис: `uwsgi_next_upstream_tries number;` По умолчанию: uwsgi_next_upstream_tries 0;. Контекст: http, server, location.
- `uwsgi_no_cache` — остаётся — открытый код. Синтаксис: `uwsgi_no_cache string ...;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_param` — остаётся — открытый код. Синтаксис: `uwsgi_param parameter value [if_not_empty];` По умолчанию: uwsgi_param HTTP_HOST $host$is_request_port$request_port;. Контекст: http, server, location.
- `uwsgi_pass` — остаётся — открытый код. Синтаксис: `uwsgi_pass [protocol://]address;` По умолчанию: —. Контекст: location, if in location.
- `uwsgi_pass_header` — остаётся — открытый код. Синтаксис: `uwsgi_pass_header field;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_pass_request_body` — остаётся — открытый код. Синтаксис: `uwsgi_pass_request_body on | off;` По умолчанию: uwsgi_pass_request_body on;. Контекст: http, server, location.
- `uwsgi_pass_request_headers` — остаётся — открытый код. Синтаксис: `uwsgi_pass_request_headers on | off;` По умолчанию: uwsgi_pass_request_headers on;. Контекст: http, server, location.
- `uwsgi_read_timeout` — остаётся — открытый код. Синтаксис: `uwsgi_read_timeout time;` По умолчанию: uwsgi_read_timeout 60s;. Контекст: http, server, location.
- `uwsgi_request_buffering` — остаётся — открытый код. Синтаксис: `uwsgi_request_buffering on | off;` По умолчанию: uwsgi_request_buffering on;. Контекст: http, server, location.
- `uwsgi_request_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `uwsgi_request_dynamic on | off;` По умолчанию: uwsgi_request_dynamic off;. Контекст: http, server, location.
- `uwsgi_send_timeout` — остаётся — открытый код. Синтаксис: `uwsgi_send_timeout time;` По умолчанию: uwsgi_send_timeout 60s;. Контекст: http, server, location.
- `uwsgi_socket_keepalive` — остаётся — открытый код. Синтаксис: `uwsgi_socket_keepalive on | off;` По умолчанию: uwsgi_socket_keepalive off;. Контекст: http, server, location.
- `uwsgi_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_socket_rcvbuf size;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_socket_sndbuf size;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_certificate` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_certificate_cache` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_certificate_cache off; uwsgi_ssl_certificate_cache max=N [inactive=time] [valid=time];` По умолчанию: uwsgi_ssl_certificate_cache off;. Контекст: http, server, location.
- `uwsgi_ssl_certificate_key` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_certificate_key file;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_ciphers` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_ciphers ciphers;` По умолчанию: uwsgi_ssl_ciphers DEFAULT;. Контекст: http, server, location.
- `uwsgi_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `uwsgi_ssl_conf_command name value;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_crl` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_crl file;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_key_log` — остаётся — директива только в NGINX Plus. Синтаксис: `uwsgi_ssl_key_log path;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_name` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_name name;` По умолчанию: uwsgi_ssl_name host from uwsgi_pass;. Контекст: http, server, location.
- `uwsgi_ssl_password_file` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_password_file file;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_protocols` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: uwsgi_ssl_protocols TLSv1.2 TLSv1.3;. Контекст: http, server, location.
- `uwsgi_ssl_server_name` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_server_name on | off;` По умолчанию: uwsgi_ssl_server_name off;. Контекст: http, server, location.
- `uwsgi_ssl_session_reuse` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_session_reuse on | off;` По умолчанию: uwsgi_ssl_session_reuse on;. Контекст: http, server, location.
- `uwsgi_ssl_trusted_certificate` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_trusted_certificate file;` По умолчанию: —. Контекст: http, server, location.
- `uwsgi_ssl_verify` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_verify on | off;` По умолчанию: uwsgi_ssl_verify off;. Контекст: http, server, location.
- `uwsgi_ssl_verify_depth` — остаётся — открытый код. Синтаксис: `uwsgi_ssl_verify_depth number;` По умолчанию: uwsgi_ssl_verify_depth 1;. Контекст: http, server, location.
- `uwsgi_store` — остаётся — открытый код. Синтаксис: `uwsgi_store on | off | string;` По умолчанию: uwsgi_store off;. Контекст: http, server, location.
- `uwsgi_store_access` — остаётся — открытый код. Синтаксис: `uwsgi_store_access users:permissions ...;` По умолчанию: uwsgi_store_access user:rw;. Контекст: http, server, location.
- `uwsgi_temp_file_write_size` — снят: память и буферы — открытый код. Синтаксис: `uwsgi_temp_file_write_size size;` По умолчанию: uwsgi_temp_file_write_size 8k|16k;. Контекст: http, server, location.
- `uwsgi_temp_path` — остаётся — открытый код. Синтаксис: `uwsgi_temp_path path [level1 [level2 [level3]]];` По умолчанию: uwsgi_temp_path uwsgi_temp;. Контекст: http, server, location.

## ngx_http_v2_module

Страница: https://nginx.org/en/docs/http/ngx_http_v2_module.html

- `http2` — остаётся — открытый код. Синтаксис: `http2 on | off;` По умолчанию: http2 off;. Контекст: http, server.
- `http2_body_preread_size` — снят: память и буферы — открытый код. Синтаксис: `http2_body_preread_size size;` По умолчанию: http2_body_preread_size 64k;. Контекст: http, server.
- `http2_chunk_size` — остаётся — открытый код. Синтаксис: `http2_chunk_size size;` По умолчанию: http2_chunk_size 8k;. Контекст: http, server, location.
- `http2_idle_timeout` — остаётся — открытый код. Синтаксис: `http2_idle_timeout time;` По умолчанию: http2_idle_timeout 3m;. Контекст: http, server.
- `http2_max_concurrent_pushes` — остаётся — открытый код. Синтаксис: `http2_max_concurrent_pushes number;` По умолчанию: http2_max_concurrent_pushes 10;. Контекст: http, server.
- `http2_max_concurrent_streams` — остаётся — открытый код. Синтаксис: `http2_max_concurrent_streams number;` По умолчанию: http2_max_concurrent_streams 128;. Контекст: http, server.
- `http2_max_field_size` — остаётся — открытый код. Синтаксис: `http2_max_field_size size;` По умолчанию: http2_max_field_size 4k;. Контекст: http, server.
- `http2_max_header_size` — остаётся — открытый код. Синтаксис: `http2_max_header_size size;` По умолчанию: http2_max_header_size 16k;. Контекст: http, server.
- `http2_max_requests` — остаётся — открытый код. Синтаксис: `http2_max_requests number;` По умолчанию: http2_max_requests 1000;. Контекст: http, server.
- `http2_push` — остаётся — открытый код. Синтаксис: `http2_push uri | off;` По умолчанию: http2_push off;. Контекст: http, server, location.
- `http2_push_preload` — остаётся — открытый код. Синтаксис: `http2_push_preload on | off;` По умолчанию: http2_push_preload off;. Контекст: http, server, location.
- `http2_recv_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `http2_recv_buffer_size size;` По умолчанию: http2_recv_buffer_size 256k;. Контекст: http.
- `http2_recv_timeout` — остаётся — открытый код. Синтаксис: `http2_recv_timeout time;` По умолчанию: http2_recv_timeout 30s;. Контекст: http, server.

## ngx_http_v3_module

Страница: https://nginx.org/en/docs/http/ngx_http_v3_module.html

- `http3` — остаётся — открытый код. Синтаксис: `http3 on | off;` По умолчанию: http3 on;. Контекст: http, server.
- `http3_hq` — остаётся — открытый код. Синтаксис: `http3_hq on | off;` По умолчанию: http3_hq off;. Контекст: http, server.
- `http3_max_concurrent_streams` — остаётся — открытый код. Синтаксис: `http3_max_concurrent_streams number;` По умолчанию: http3_max_concurrent_streams 128;. Контекст: http, server.
- `http3_stream_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `http3_stream_buffer_size size;` По умолчанию: http3_stream_buffer_size 64k;. Контекст: http, server.
- `quic_active_connection_id_limit` — остаётся — открытый код. Синтаксис: `quic_active_connection_id_limit number;` По умолчанию: quic_active_connection_id_limit 2;. Контекст: http, server.
- `quic_bpf` — снят: чужой рантайм — открытый код. Синтаксис: `quic_bpf on | off;` По умолчанию: quic_bpf off;. Контекст: main.
- `quic_gso` — снят: чужой рантайм — открытый код. Синтаксис: `quic_gso on | off;` По умолчанию: quic_gso off;. Контекст: http, server.
- `quic_host_key` — остаётся — открытый код. Синтаксис: `quic_host_key file;` По умолчанию: —. Контекст: http, server.
- `quic_retry` — остаётся — открытый код. Синтаксис: `quic_retry on | off;` По умолчанию: quic_retry off;. Контекст: http, server.

## ngx_http_xslt_module

Страница: https://nginx.org/en/docs/http/ngx_http_xslt_module.html

- `xml_entities` — остаётся — открытый код. Синтаксис: `xml_entities path;` По умолчанию: —. Контекст: http, server, location.
- `xml_external_entities` — остаётся — открытый код. Синтаксис: `xml_external_entities on | off;` По умолчанию: xml_external_entities off;. Контекст: http, server, location.
- `xslt_last_modified` — остаётся — открытый код. Синтаксис: `xslt_last_modified on | off;` По умолчанию: xslt_last_modified off;. Контекст: http, server, location.
- `xslt_param` — остаётся — открытый код. Синтаксис: `xslt_param parameter value;` По умолчанию: —. Контекст: http, server, location.
- `xslt_string_param` — остаётся — открытый код. Синтаксис: `xslt_string_param parameter value;` По умолчанию: —. Контекст: http, server, location.
- `xslt_stylesheet` — остаётся — открытый код. Синтаксис: `xslt_stylesheet stylesheet [parameter=value ...];` По умолчанию: —. Контекст: location.
- `xslt_types` — остаётся — открытый код. Синтаксис: `xslt_types mime-type ...;` По умолчанию: xslt_types text/xml;. Контекст: http, server, location.

## ngx_mail_auth_http_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_auth_http_module.html

- `auth_http` — остаётся — открытый код. Синтаксис: `auth_http URL;` По умолчанию: —. Контекст: mail, server.
- `auth_http_header` — остаётся — открытый код. Синтаксис: `auth_http_header header value;` По умолчанию: —. Контекст: mail, server.
- `auth_http_pass_client_cert` — остаётся — открытый код. Синтаксис: `auth_http_pass_client_cert on | off;` По умолчанию: auth_http_pass_client_cert off;. Контекст: mail, server.
- `auth_http_timeout` — остаётся — открытый код. Синтаксис: `auth_http_timeout time;` По умолчанию: auth_http_timeout 60s;. Контекст: mail, server.

## ngx_mail_core_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_core_module.html

- `listen` — остаётся — открытый код. Синтаксис: `listen address:port [ssl] [proxy_protocol] [backlog=number] [rcvbuf=size] [sndbuf=size] [bind] [ipv6only=on|off] [multipath] [so_keepalive=on|off|[keepidle]:[keepintvl]:[keepcnt]];` По умолчанию: —. Контекст: server.
- `mail` — остаётся — открытый код. Синтаксис: `mail { ... }` По умолчанию: —. Контекст: main.
- `max_errors` — остаётся — открытый код. Синтаксис: `max_errors number;` По умолчанию: max_errors 5;. Контекст: mail, server.
- `protocol` — остаётся — открытый код. Синтаксис: `protocol imap | pop3 | smtp;` По умолчанию: —. Контекст: server.
- `resolver` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `resolver address ... [valid=time] [ipv4=on|off] [ipv6=on|off] [status_zone=zone]; resolver off;` По умолчанию: resolver off;. Контекст: mail, server.
- `resolver_timeout` — остаётся — открытый код. Синтаксис: `resolver_timeout time;` По умолчанию: resolver_timeout 30s;. Контекст: mail, server.
- `server` — остаётся — открытый код. Синтаксис: `server { ... }` По умолчанию: —. Контекст: mail.
- `server_name` — остаётся — открытый код. Синтаксис: `server_name name;` По умолчанию: server_name hostname;. Контекст: mail, server.
- `timeout` — остаётся — открытый код. Синтаксис: `timeout time;` По умолчанию: timeout 60s;. Контекст: mail, server.

## ngx_mail_imap_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_imap_module.html

- `imap_auth` — остаётся — открытый код. Синтаксис: `imap_auth method ...;` По умолчанию: imap_auth plain;. Контекст: mail, server.
- `imap_capabilities` — остаётся — открытый код. Синтаксис: `imap_capabilities extension ...;` По умолчанию: imap_capabilities IMAP4 IMAP4rev1 UIDPLUS;. Контекст: mail, server.
- `imap_client_buffer` — снят: память и буферы — открытый код. Синтаксис: `imap_client_buffer size;` По умолчанию: imap_client_buffer 4k|8k;. Контекст: mail, server.

## ngx_mail_pop3_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_pop3_module.html

- `pop3_auth` — остаётся — открытый код. Синтаксис: `pop3_auth method ...;` По умолчанию: pop3_auth plain;. Контекст: mail, server.
- `pop3_capabilities` — остаётся — открытый код. Синтаксис: `pop3_capabilities extension ...;` По умолчанию: pop3_capabilities TOP USER UIDL;. Контекст: mail, server.

## ngx_mail_proxy_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_proxy_module.html

- `proxy_buffer` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffer size;` По умолчанию: proxy_buffer 4k|8k;. Контекст: mail, server.
- `proxy_pass_error_message` — остаётся — открытый код. Синтаксис: `proxy_pass_error_message on | off;` По умолчанию: proxy_pass_error_message off;. Контекст: mail, server.
- `proxy_protocol` — остаётся — открытый код. Синтаксис: `proxy_protocol on | off | v2;` По умолчанию: proxy_protocol off;. Контекст: mail, server.
- `proxy_smtp_auth` — остаётся — открытый код. Синтаксис: `proxy_smtp_auth on | off;` По умолчанию: proxy_smtp_auth off;. Контекст: mail, server.
- `proxy_timeout` — остаётся — открытый код. Синтаксис: `proxy_timeout timeout;` По умолчанию: proxy_timeout 24h;. Контекст: mail, server.
- `xclient` — остаётся — открытый код. Синтаксис: `xclient on | off;` По умолчанию: xclient on;. Контекст: mail, server.

## ngx_mail_realip_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_realip_module.html

- `set_real_ip_from` — остаётся — открытый код. Синтаксис: `set_real_ip_from address | CIDR | unix:;` По умолчанию: —. Контекст: mail, server.

## ngx_mail_smtp_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_smtp_module.html

- `smtp_auth` — остаётся — открытый код. Синтаксис: `smtp_auth method ...;` По умолчанию: smtp_auth plain login;. Контекст: mail, server.
- `smtp_capabilities` — остаётся — открытый код. Синтаксис: `smtp_capabilities extension ...;` По умолчанию: —. Контекст: mail, server.
- `smtp_client_buffer` — снят: память и буферы — открытый код. Синтаксис: `smtp_client_buffer size;` По умолчанию: smtp_client_buffer 4k|8k;. Контекст: mail, server.
- `smtp_greeting_delay` — остаётся — открытый код. Синтаксис: `smtp_greeting_delay time;` По умолчанию: smtp_greeting_delay 0;. Контекст: mail, server.

## ngx_mail_ssl_module

Страница: https://nginx.org/en/docs/mail/ngx_mail_ssl_module.html

- `ssl` — остаётся — открытый код. Синтаксис: `ssl on | off;` По умолчанию: ssl off;. Контекст: mail, server.
- `ssl_certificate` — остаётся — открытый код. Синтаксис: `ssl_certificate file;` По умолчанию: —. Контекст: mail, server.
- `ssl_certificate_compression` — остаётся — открытый код. Синтаксис: `ssl_certificate_compression on | off;` По умолчанию: ssl_certificate_compression off;. Контекст: mail, server.
- `ssl_certificate_key` — остаётся — открытый код. Синтаксис: `ssl_certificate_key file;` По умолчанию: —. Контекст: mail, server.
- `ssl_ciphers` — остаётся — открытый код. Синтаксис: `ssl_ciphers ciphers;` По умолчанию: ssl_ciphers HIGH:!aNULL:!MD5;. Контекст: mail, server.
- `ssl_client_certificate` — остаётся — открытый код. Синтаксис: `ssl_client_certificate file;` По умолчанию: —. Контекст: mail, server.
- `ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_conf_command name value;` По умолчанию: —. Контекст: mail, server.
- `ssl_crl` — остаётся — открытый код. Синтаксис: `ssl_crl file;` По умолчанию: —. Контекст: mail, server.
- `ssl_dhparam` — остаётся — открытый код. Синтаксис: `ssl_dhparam file;` По умолчанию: —. Контекст: mail, server.
- `ssl_ecdh_curve` — остаётся — открытый код. Синтаксис: `ssl_ecdh_curve curve;` По умолчанию: ssl_ecdh_curve auto;. Контекст: mail, server.
- `ssl_password_file` — остаётся — открытый код. Синтаксис: `ssl_password_file file;` По умолчанию: —. Контекст: mail, server.
- `ssl_prefer_server_ciphers` — остаётся — открытый код. Синтаксис: `ssl_prefer_server_ciphers on | off;` По умолчанию: ssl_prefer_server_ciphers off;. Контекст: mail, server.
- `ssl_protocols` — остаётся — открытый код. Синтаксис: `ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: ssl_protocols TLSv1.2 TLSv1.3;. Контекст: mail, server.
- `ssl_session_cache` — остаётся — открытый код. Синтаксис: `ssl_session_cache off | none | [builtin[:size]] [shared:name:size];` По умолчанию: ssl_session_cache none;. Контекст: mail, server.
- `ssl_session_ticket_key` — остаётся — открытый код. Синтаксис: `ssl_session_ticket_key file;` По умолчанию: —. Контекст: mail, server.
- `ssl_session_tickets` — остаётся — открытый код. Синтаксис: `ssl_session_tickets on | off;` По умолчанию: ssl_session_tickets on;. Контекст: mail, server.
- `ssl_session_timeout` — остаётся — открытый код. Синтаксис: `ssl_session_timeout time;` По умолчанию: ssl_session_timeout 5m;. Контекст: mail, server.
- `ssl_trusted_certificate` — остаётся — открытый код. Синтаксис: `ssl_trusted_certificate file;` По умолчанию: —. Контекст: mail, server.
- `ssl_verify_client` — остаётся — открытый код. Синтаксис: `ssl_verify_client on | off | optional | optional_no_ca;` По умолчанию: ssl_verify_client off;. Контекст: mail, server.
- `ssl_verify_depth` — остаётся — открытый код. Синтаксис: `ssl_verify_depth number;` По умолчанию: ssl_verify_depth 1;. Контекст: mail, server.
- `starttls` — остаётся — открытый код. Синтаксис: `starttls on | off | only;` По умолчанию: starttls off;. Контекст: mail, server.

## ngx_core_module

Страница: https://nginx.org/en/docs/ngx_core_module.html

- `accept_mutex` — снят: процесс и цикл событий — открытый код. Синтаксис: `accept_mutex on | off;` По умолчанию: accept_mutex off;. Контекст: events.
- `accept_mutex_delay` — снят: процесс и цикл событий — открытый код. Синтаксис: `accept_mutex_delay time;` По умолчанию: accept_mutex_delay 500ms;. Контекст: events.
- `daemon` — снят: процесс и цикл событий — открытый код. Синтаксис: `daemon on | off;` По умолчанию: daemon on;. Контекст: main.
- `debug_connection` — снят: процесс и цикл событий — открытый код. Синтаксис: `debug_connection address | CIDR | unix:;` По умолчанию: —. Контекст: events.
- `debug_points` — снят: процесс и цикл событий — открытый код. Синтаксис: `debug_points abort | stop;` По умолчанию: —. Контекст: main.
- `env` — снят: процесс и цикл событий — открытый код. Синтаксис: `env variable[=value];` По умолчанию: env TZ;. Контекст: main.
- `error_log` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `error_log file [level] [json];` По умолчанию: error_log logs/error.log error;. Контекст: main, http, mail, stream, server, location.
- `events` — снят: процесс и цикл событий — открытый код. Синтаксис: `events { ... }` По умолчанию: —. Контекст: main.
- `include` — остаётся — открытый код. Синтаксис: `include file | mask;` По умолчанию: —. Контекст: any.
- `load_module` — снят: чужой рантайм — открытый код. Синтаксис: `load_module file;` По умолчанию: —. Контекст: main.
- `lock_file` — снят: процесс и цикл событий — открытый код. Синтаксис: `lock_file file;` По умолчанию: lock_file logs/nginx.lock;. Контекст: main.
- `master_process` — снят: процесс и цикл событий — открытый код. Синтаксис: `master_process on | off;` По умолчанию: master_process on;. Контекст: main.
- `multi_accept` — снят: процесс и цикл событий — открытый код. Синтаксис: `multi_accept on | off;` По умолчанию: multi_accept off;. Контекст: events.
- `pcre_jit` — снят: процесс и цикл событий — открытый код. Синтаксис: `pcre_jit on | off;` По умолчанию: pcre_jit off;. Контекст: main.
- `pid` — снят: процесс и цикл событий — открытый код. Синтаксис: `pid file;` По умолчанию: pid logs/nginx.pid;. Контекст: main.
- `ssl_engine` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_engine device;` По умолчанию: —. Контекст: main.
- `ssl_object_cache_inheritable` — снят: процесс и цикл событий — открытый код. Синтаксис: `ssl_object_cache_inheritable on | off;` По умолчанию: ssl_object_cache_inheritable on;. Контекст: main.
- `stall_threshold` — остаётся — директива только в NGINX Plus. Синтаксис: `stall_threshold time;` По умолчанию: stall_threshold 1000ms;. Контекст: events.
- `thread_pool` — снят: процесс и цикл событий — открытый код. Синтаксис: `thread_pool name threads=number [max_queue=number];` По умолчанию: thread_pool default threads=32 max_queue=65536;. Контекст: main.
- `timer_resolution` — снят: процесс и цикл событий — открытый код. Синтаксис: `timer_resolution interval;` По умолчанию: —. Контекст: main.
- `use` — снят: процесс и цикл событий — открытый код. Синтаксис: `use method;` По умолчанию: —. Контекст: events.
- `user` — остаётся — открытый код. Синтаксис: `user user [group];` По умолчанию: user nobody nobody;. Контекст: main.
- `worker_aio_requests` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_aio_requests number;` По умолчанию: worker_aio_requests 32;. Контекст: events.
- `worker_connections` — остаётся — открытый код. Синтаксис: `worker_connections number;` По умолчанию: worker_connections 512;. Контекст: events.
- `worker_cpu_affinity` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_cpu_affinity cpumask ...; worker_cpu_affinity auto [cpumask];` По умолчанию: —. Контекст: main.
- `worker_priority` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_priority number;` По умолчанию: worker_priority 0;. Контекст: main.
- `worker_processes` — остаётся — открытый код. Синтаксис: `worker_processes number | auto;` По умолчанию: worker_processes 1;. Контекст: main.
- `worker_rlimit_core` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_rlimit_core size;` По умолчанию: —. Контекст: main.
- `worker_rlimit_nofile` — снят: процесс и цикл событий — открытый код. Синтаксис: `worker_rlimit_nofile number;` По умолчанию: —. Контекст: main.
- `worker_shutdown_timeout` — остаётся — открытый код. Синтаксис: `worker_shutdown_timeout time;` По умолчанию: —. Контекст: main.
- `working_directory` — снят: процесс и цикл событий — открытый код. Синтаксис: `working_directory directory;` По умолчанию: —. Контекст: main.

## ngx_google_perftools_module

Страница: https://nginx.org/en/docs/ngx_google_perftools_module.html

- `google_perftools_profiles` — снят: процесс и цикл событий — открытый код. Синтаксис: `google_perftools_profiles file;` По умолчанию: —. Контекст: main.

## ngx_mgmt_module

Страница: https://nginx.org/en/docs/ngx_mgmt_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `enforce_initial_report` — остаётся — NGINX Plus. Синтаксис: `enforce_initial_report on | off;` По умолчанию: enforce_initial_report on;. Контекст: mgmt.
- `license_pending_token` — остаётся — NGINX Plus. Синтаксис: `license_pending_token file | off;` По умолчанию: —. Контекст: mgmt.
- `license_token` — остаётся — NGINX Plus. Синтаксис: `license_token file;` По умолчанию: license_token license.jwt;. Контекст: mgmt.
- `mgmt` — остаётся — NGINX Plus. Синтаксис: `mgmt { ... }` По умолчанию: —. Контекст: main.
- `proxy` — остаётся — NGINX Plus. Синтаксис: `proxy host:port;` По умолчанию: —. Контекст: mgmt.
- `proxy_password` — остаётся — NGINX Plus. Синтаксис: `proxy_password string;` По умолчанию: —. Контекст: mgmt.
- `proxy_username` — остаётся — NGINX Plus. Синтаксис: `proxy_username string;` По умолчанию: —. Контекст: mgmt.
- `resolver` — остаётся — NGINX Plus. Синтаксис: `resolver address ... [valid=time] [ipv4=on|off] [ipv6=on|off] [status_zone=zone];` По умолчанию: —. Контекст: mgmt.
- `ssl_crl` — остаётся — NGINX Plus. Синтаксис: `ssl_crl file;` По умолчанию: —. Контекст: mgmt.
- `ssl_trusted_certificate` — остаётся — NGINX Plus. Синтаксис: `ssl_trusted_certificate file;` По умолчанию: ssl_trusted_certificate system CA bundle;. Контекст: mgmt.
- `ssl_verify` — остаётся — NGINX Plus. Синтаксис: `ssl_verify on | off;` По умолчанию: ssl_verify on;. Контекст: mgmt.
- `state_path` — остаётся — NGINX Plus. Синтаксис: `state_path path;` По умолчанию: —. Контекст: mgmt.
- `usage_report` — остаётся — NGINX Plus. Синтаксис: `usage_report [endpoint=address] [interval=time];` По умолчанию: usage_report endpoint=product.connect.nginx.com interval=1h;. Контекст: mgmt.

## ngx_otel_module

Страница: https://nginx.org/en/docs/ngx_otel_module.html

Пометка на странице: The source code of the module is available here. Download and install instructions are available here. The module is also available in a prebuilt nginx-module-otel package since 1.25.3 and in nginx-plus-module-otel package as part of our commercial subscription since 1.

- `otel_exporter` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `otel_exporter { ... }` По умолчанию: —. Контекст: http.
- `otel_resource_attr` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `otel_resource_attr name value;` По умолчанию: —. Контекст: http.
- `otel_service_name` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `otel_service_name name;` По умолчанию: otel_service_name unknown_service:nginx;. Контекст: http.
- `otel_span_attr` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `otel_span_attr name value;` По умолчанию: —. Контекст: http, server, location.
- `otel_span_name` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `otel_span_name name;` По умолчанию: —. Контекст: http, server, location.
- `otel_trace` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `otel_trace on | off | $variable;` По умолчанию: otel_trace off;. Контекст: http, server, location.
- `otel_trace_context` — остаётся — открытый код, пакет есть и в Plus. Синтаксис: `otel_trace_context extract | inject | propagate | ignore;` По умолчанию: otel_trace_context ignore;. Контекст: http, server, location.

## ngx_stream_access_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_access_module.html

- `allow` — остаётся — открытый код. Синтаксис: `allow address | CIDR | unix: | all;` По умолчанию: —. Контекст: stream, server.
- `deny` — остаётся — открытый код. Синтаксис: `deny address | CIDR | unix: | all;` По умолчанию: —. Контекст: stream, server.

## ngx_stream_core_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_core_module.html

- `listen` — остаётся — открытый код. Синтаксис: `listen address:port [default_server] [ssl] [udp] [proxy_protocol] [setfib=number] [fastopen=number] [backlog=number] [rcvbuf=size] [sndbuf=size] [accept_filter=filter] [deferred] [bind] [ipv6only=on|off] [reuseport] [multipath] [so_keepalive=on|off|[keepidle]:[keepintvl]:[keepcnt]];` По умолчанию: —. Контекст: server.
- `preread_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `preread_buffer_size size;` По умолчанию: preread_buffer_size 16k;. Контекст: stream, server.
- `preread_timeout` — остаётся — открытый код. Синтаксис: `preread_timeout timeout;` По умолчанию: preread_timeout 30s;. Контекст: stream, server.
- `proxy_protocol_timeout` — остаётся — открытый код. Синтаксис: `proxy_protocol_timeout timeout;` По умолчанию: proxy_protocol_timeout 30s;. Контекст: stream, server.
- `resolver` — остаётся — открытый код, раньше только Plus. Синтаксис: `resolver address ... [valid=time] [ipv4=on|off] [ipv6=on|off] [status_zone=zone];` По умолчанию: —. Контекст: stream, server.
- `resolver_timeout` — остаётся — открытый код, раньше только Plus. Синтаксис: `resolver_timeout time;` По умолчанию: resolver_timeout 30s;. Контекст: stream, server.
- `server` — остаётся — открытый код. Синтаксис: `server { ... }` По умолчанию: —. Контекст: stream.
- `server_name` — остаётся — открытый код. Синтаксис: `server_name name ...;` По умолчанию: server_name "";. Контекст: server.
- `server_names_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_bucket_size size;` По умолчанию: server_names_hash_bucket_size 32|64|128;. Контекст: stream.
- `server_names_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `server_names_hash_max_size size;` По умолчанию: server_names_hash_max_size 512;. Контекст: stream.
- `stream` — остаётся — открытый код. Синтаксис: `stream { ... }` По умолчанию: —. Контекст: main.
- `tcp_nodelay` — остаётся — открытый код. Синтаксис: `tcp_nodelay on | off;` По умолчанию: tcp_nodelay on;. Контекст: stream, server.
- `variables_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `variables_hash_bucket_size size;` По умолчанию: variables_hash_bucket_size 64;. Контекст: stream.
- `variables_hash_max_size` — снят: память и буферы — открытый код, в описании есть возможности Plus. Синтаксис: `variables_hash_max_size size;` По умолчанию: variables_hash_max_size 1024;. Контекст: stream.

## ngx_stream_geo_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_geo_module.html

- `geo` — остаётся — открытый код. Синтаксис: `geo [$address] $variable { ... }` По умолчанию: —. Контекст: stream.

## ngx_stream_geoip_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_geoip_module.html

- `geoip_city` — остаётся — открытый код. Синтаксис: `geoip_city file;` По умолчанию: —. Контекст: stream.
- `geoip_country` — остаётся — открытый код. Синтаксис: `geoip_country file;` По умолчанию: —. Контекст: stream.
- `geoip_org` — остаётся — открытый код. Синтаксис: `geoip_org file;` По умолчанию: —. Контекст: stream.

## ngx_stream_js_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_js_module.html

- `js_access` — снят: чужой рантайм — открытый код. Синтаксис: `js_access module.function;` По умолчанию: —. Контекст: stream, server.
- `js_context_reuse` — снят: чужой рантайм — открытый код. Синтаксис: `js_context_reuse number;` По умолчанию: js_context_reuse 128;. Контекст: stream, server.
- `js_engine` — снят: чужой рантайм — открытый код. Синтаксис: `js_engine njs | qjs;` По умолчанию: js_engine njs;. Контекст: stream, server.
- `js_fetch_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_buffer_size size;` По умолчанию: js_fetch_buffer_size 16k;. Контекст: stream, server.
- `js_fetch_ciphers` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_ciphers ciphers;` По умолчанию: js_fetch_ciphers HIGH:!aNULL:!MD5;. Контекст: stream, server.
- `js_fetch_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_conf_command name value;` По умолчанию: —. Контекст: stream, server.
- `js_fetch_keepalive` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive connections;` По умолчанию: js_fetch_keepalive 0;. Контекст: stream, server.
- `js_fetch_keepalive_requests` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_requests number;` По умолчанию: js_fetch_keepalive_requests 1000;. Контекст: stream, server.
- `js_fetch_keepalive_time` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_time time;` По умолчанию: js_fetch_keepalive_time 1h;. Контекст: stream, server.
- `js_fetch_keepalive_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_keepalive_timeout time;` По умолчанию: js_fetch_keepalive_timeout 60s;. Контекст: stream, server.
- `js_fetch_max_response_buffer_size` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_max_response_buffer_size size;` По умолчанию: js_fetch_max_response_buffer_size 1m;. Контекст: stream, server.
- `js_fetch_protocols` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_protocols [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: js_fetch_protocols TLSv1.2 TLSv1.3;. Контекст: stream, server.
- `js_fetch_proxy` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_proxy url;` По умолчанию: —. Контекст: stream, server.
- `js_fetch_timeout` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_timeout time;` По умолчанию: js_fetch_timeout 60s;. Контекст: stream, server.
- `js_fetch_trusted_certificate` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_trusted_certificate file;` По умолчанию: —. Контекст: stream, server.
- `js_fetch_verify` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify on | off;` По умолчанию: js_fetch_verify on;. Контекст: stream, server.
- `js_fetch_verify_depth` — снят: чужой рантайм — открытый код. Синтаксис: `js_fetch_verify_depth number;` По умолчанию: js_fetch_verify_depth 100;. Контекст: stream, server.
- `js_filter` — снят: чужой рантайм — открытый код. Синтаксис: `js_filter module.function;` По умолчанию: —. Контекст: stream, server.
- `js_import` — снят: чужой рантайм — открытый код. Синтаксис: `js_import module.js | export_name from module.js;` По умолчанию: —. Контекст: stream, server.
- `js_include` — снят: чужой рантайм — открытый код. Синтаксис: `js_include file;` По умолчанию: —. Контекст: stream.
- `js_load_stream_native_module` — снят: чужой рантайм — открытый код. Синтаксис: `js_load_stream_native_module path [as name];` По умолчанию: —. Контекст: main.
- `js_path` — снят: чужой рантайм — открытый код. Синтаксис: `js_path path;` По умолчанию: —. Контекст: stream, server.
- `js_periodic` — снят: чужой рантайм — открытый код. Синтаксис: `js_periodic module.function [interval=time] [jitter=number] [worker_affinity=mask];` По умолчанию: —. Контекст: server.
- `js_preload_object` — снят: чужой рантайм — открытый код. Синтаксис: `js_preload_object name.json | name from file.json;` По умолчанию: —. Контекст: stream, server.
- `js_preread` — снят: чужой рантайм — открытый код. Синтаксис: `js_preread module.function;` По умолчанию: —. Контекст: stream, server.
- `js_set` — снят: чужой рантайм — открытый код. Синтаксис: `js_set $variable module.function [nocache];` По умолчанию: —. Контекст: stream, server.
- `js_shared_dict_zone` — снят: чужой рантайм — открытый код. Синтаксис: `js_shared_dict_zone zone=name:size [timeout=time] [type=string|number] [evict] [state=file];` По умолчанию: —. Контекст: stream.
- `js_var` — снят: чужой рантайм — открытый код. Синтаксис: `js_var $variable [value];` По умолчанию: —. Контекст: stream, server.

## ngx_stream_keyval_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_keyval_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `keyval` — остаётся — NGINX Plus. Синтаксис: `keyval key $variable zone=name;` По умолчанию: —. Контекст: stream.
- `keyval_zone` — остаётся — NGINX Plus. Синтаксис: `keyval_zone zone=name:size [state=file] [timeout=time] [type=string|ip|prefix] [sync];` По умолчанию: —. Контекст: stream.

## ngx_stream_limit_conn_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_limit_conn_module.html

- `limit_conn` — остаётся — открытый код. Синтаксис: `limit_conn zone number;` По умолчанию: —. Контекст: stream, server.
- `limit_conn_dry_run` — остаётся — открытый код. Синтаксис: `limit_conn_dry_run on | off;` По умолчанию: limit_conn_dry_run off;. Контекст: stream, server.
- `limit_conn_log_level` — остаётся — открытый код. Синтаксис: `limit_conn_log_level info | notice | warn | error;` По умолчанию: limit_conn_log_level error;. Контекст: stream, server.
- `limit_conn_zone` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `limit_conn_zone key zone=name:size;` По умолчанию: —. Контекст: stream.

## ngx_stream_log_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_log_module.html

- `access_log` — остаётся — открытый код. Синтаксис: `access_log path format [buffer=size] [gzip[=level]] [flush=time] [if=condition]; access_log off;` По умолчанию: access_log off;. Контекст: stream, server.
- `log_format` — остаётся — открытый код. Синтаксис: `log_format name [escape=default|json|none] string ...;` По умолчанию: —. Контекст: stream.
- `open_log_file_cache` — снят: память и буферы — открытый код. Синтаксис: `open_log_file_cache max=N [inactive=time] [min_uses=N] [valid=time]; open_log_file_cache off;` По умолчанию: open_log_file_cache off;. Контекст: stream, server.

## ngx_stream_map_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_map_module.html

- `map` — остаётся — открытый код. Синтаксис: `map string $variable { ... }` По умолчанию: —. Контекст: stream.
- `map_hash_bucket_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_bucket_size size;` По умолчанию: map_hash_bucket_size 32|64|128;. Контекст: stream.
- `map_hash_max_size` — снят: память и буферы — открытый код. Синтаксис: `map_hash_max_size size;` По умолчанию: map_hash_max_size 2048;. Контекст: stream.

## ngx_stream_mqtt_filter_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_mqtt_filter_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `mqtt` — остаётся — NGINX Plus. Синтаксис: `mqtt on | off;` По умолчанию: mqtt off;. Контекст: stream, server.
- `mqtt_buffers` — снят: память и буферы — NGINX Plus. Синтаксис: `mqtt_buffers number size;` По умолчанию: mqtt_buffers 100 1k;. Контекст: stream, server.
- `mqtt_rewrite_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `mqtt_rewrite_buffer_size size;` По умолчанию: mqtt_rewrite_buffer_size 4k|8k;. Контекст: server.
- `mqtt_set_connect` — остаётся — NGINX Plus. Синтаксис: `mqtt_set_connect field value;` По умолчанию: —. Контекст: server.

## ngx_stream_mqtt_preread_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_mqtt_preread_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `mqtt_preread` — остаётся — NGINX Plus. Синтаксис: `mqtt_preread on | off;` По умолчанию: mqtt_preread off;. Контекст: stream, server.

## ngx_stream_num_map_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_num_map_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `num_map` — остаётся — NGINX Plus. Синтаксис: `num_map [$number] $variable { ... }` По умолчанию: —. Контекст: stream.

## ngx_stream_pass_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_pass_module.html

- `pass` — остаётся — открытый код. Синтаксис: `pass address;` По умолчанию: —. Контекст: server.

## ngx_stream_proxy_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_proxy_module.html

- `proxy_bind` — остаётся — открытый код. Синтаксис: `proxy_bind address [transparent] | off;` По умолчанию: —. Контекст: stream, server.
- `proxy_bind_dynamic` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_bind_dynamic on | off;` По умолчанию: proxy_bind_dynamic off;. Контекст: stream, server.
- `proxy_buffer_size` — снят: память и буферы — открытый код. Синтаксис: `proxy_buffer_size size;` По умолчанию: proxy_buffer_size 16k;. Контекст: stream, server.
- `proxy_connect_timeout` — остаётся — открытый код. Синтаксис: `proxy_connect_timeout time;` По умолчанию: proxy_connect_timeout 60s;. Контекст: stream, server.
- `proxy_download_rate` — остаётся — открытый код. Синтаксис: `proxy_download_rate rate;` По умолчанию: proxy_download_rate 0;. Контекст: stream, server.
- `proxy_half_close` — остаётся — открытый код. Синтаксис: `proxy_half_close on | off;` По умолчанию: proxy_half_close off;. Контекст: stream, server.
- `proxy_next_upstream` — остаётся — открытый код. Синтаксис: `proxy_next_upstream on | off;` По умолчанию: proxy_next_upstream on;. Контекст: stream, server.
- `proxy_next_upstream_timeout` — остаётся — открытый код. Синтаксис: `proxy_next_upstream_timeout time;` По умолчанию: proxy_next_upstream_timeout 0;. Контекст: stream, server.
- `proxy_next_upstream_tries` — остаётся — открытый код. Синтаксис: `proxy_next_upstream_tries number;` По умолчанию: proxy_next_upstream_tries 0;. Контекст: stream, server.
- `proxy_pass` — остаётся — открытый код. Синтаксис: `proxy_pass address;` По умолчанию: —. Контекст: server.
- `proxy_protocol` — остаётся — открытый код. Синтаксис: `proxy_protocol on | off | v2;` По умолчанию: proxy_protocol off;. Контекст: stream, server.
- `proxy_requests` — остаётся — открытый код. Синтаксис: `proxy_requests number;` По умолчанию: proxy_requests 0;. Контекст: stream, server.
- `proxy_responses` — остаётся — открытый код. Синтаксис: `proxy_responses number;` По умолчанию: —. Контекст: stream, server.
- `proxy_session_drop` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_session_drop on | off;` По умолчанию: proxy_session_drop off;. Контекст: stream, server.
- `proxy_socket_keepalive` — остаётся — открытый код. Синтаксис: `proxy_socket_keepalive on | off;` По умолчанию: proxy_socket_keepalive off;. Контекст: stream, server.
- `proxy_socket_rcvbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_rcvbuf size;` По умолчанию: —. Контекст: stream, server.
- `proxy_socket_sndbuf` — снят: память и буферы — открытый код. Синтаксис: `proxy_socket_sndbuf size;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl` — остаётся — открытый код. Синтаксис: `proxy_ssl on | off;` По умолчанию: proxy_ssl off;. Контекст: stream, server.
- `proxy_ssl_alpn` — остаётся — открытый код. Синтаксис: `proxy_ssl_alpn protocol ...;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_certificate` — остаётся — открытый код. Синтаксис: `proxy_ssl_certificate file;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_certificate_cache` — остаётся — открытый код. Синтаксис: `proxy_ssl_certificate_cache off; proxy_ssl_certificate_cache max=N [inactive=time] [valid=time];` По умолчанию: proxy_ssl_certificate_cache off;. Контекст: stream, server.
- `proxy_ssl_certificate_key` — остаётся — открытый код. Синтаксис: `proxy_ssl_certificate_key file;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_ciphers` — остаётся — открытый код. Синтаксис: `proxy_ssl_ciphers ciphers;` По умолчанию: proxy_ssl_ciphers DEFAULT;. Контекст: stream, server.
- `proxy_ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `proxy_ssl_conf_command name value;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_crl` — остаётся — открытый код. Синтаксис: `proxy_ssl_crl file;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_key_log` — остаётся — директива только в NGINX Plus. Синтаксис: `proxy_ssl_key_log path;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_name` — остаётся — открытый код. Синтаксис: `proxy_ssl_name name;` По умолчанию: proxy_ssl_name host from proxy_pass;. Контекст: stream, server.
- `proxy_ssl_password_file` — остаётся — открытый код. Синтаксис: `proxy_ssl_password_file file;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_protocols` — остаётся — открытый код. Синтаксис: `proxy_ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: proxy_ssl_protocols TLSv1.2 TLSv1.3;. Контекст: stream, server.
- `proxy_ssl_server_name` — остаётся — открытый код. Синтаксис: `proxy_ssl_server_name on | off;` По умолчанию: proxy_ssl_server_name off;. Контекст: stream, server.
- `proxy_ssl_session_reuse` — остаётся — открытый код. Синтаксис: `proxy_ssl_session_reuse on | off;` По умолчанию: proxy_ssl_session_reuse on;. Контекст: stream, server.
- `proxy_ssl_trusted_certificate` — остаётся — открытый код. Синтаксис: `proxy_ssl_trusted_certificate file;` По умолчанию: —. Контекст: stream, server.
- `proxy_ssl_verify` — остаётся — открытый код. Синтаксис: `proxy_ssl_verify on | off;` По умолчанию: proxy_ssl_verify off;. Контекст: stream, server.
- `proxy_ssl_verify_depth` — остаётся — открытый код. Синтаксис: `proxy_ssl_verify_depth number;` По умолчанию: proxy_ssl_verify_depth 1;. Контекст: stream, server.
- `proxy_timeout` — остаётся — открытый код. Синтаксис: `proxy_timeout timeout;` По умолчанию: proxy_timeout 10m;. Контекст: stream, server.
- `proxy_upload_rate` — остаётся — открытый код. Синтаксис: `proxy_upload_rate rate;` По умолчанию: proxy_upload_rate 0;. Контекст: stream, server.

## ngx_stream_realip_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_realip_module.html

- `set_real_ip_from` — остаётся — открытый код. Синтаксис: `set_real_ip_from address | CIDR | unix:;` По умолчанию: —. Контекст: stream, server.

## ngx_stream_return_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_return_module.html

- `return` — остаётся — открытый код. Синтаксис: `return value;` По умолчанию: —. Контекст: server.

## ngx_stream_set_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_set_module.html

- `set` — остаётся — открытый код. Синтаксис: `set $variable value;` По умолчанию: —. Контекст: server.

## ngx_stream_split_clients_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_split_clients_module.html

- `split_clients` — остаётся — открытый код. Синтаксис: `split_clients string $variable { ... }` По умолчанию: —. Контекст: stream.

## ngx_stream_ssl_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html

- `ssl_alpn` — остаётся — открытый код. Синтаксис: `ssl_alpn protocol ...;` По умолчанию: —. Контекст: stream, server.
- `ssl_certificate` — остаётся — открытый код. Синтаксис: `ssl_certificate file;` По умолчанию: —. Контекст: stream, server.
- `ssl_certificate_cache` — остаётся — открытый код. Синтаксис: `ssl_certificate_cache off; ssl_certificate_cache max=N [inactive=time] [valid=time];` По умолчанию: ssl_certificate_cache off;. Контекст: stream, server.
- `ssl_certificate_compression` — остаётся — открытый код. Синтаксис: `ssl_certificate_compression on | off;` По умолчанию: ssl_certificate_compression off;. Контекст: stream, server.
- `ssl_certificate_key` — остаётся — открытый код. Синтаксис: `ssl_certificate_key file;` По умолчанию: —. Контекст: stream, server.
- `ssl_ciphers` — остаётся — открытый код. Синтаксис: `ssl_ciphers ciphers;` По умолчанию: ssl_ciphers HIGH:!aNULL:!MD5;. Контекст: stream, server.
- `ssl_client_certificate` — остаётся — открытый код. Синтаксис: `ssl_client_certificate file;` По умолчанию: —. Контекст: stream, server.
- `ssl_conf_command` — снят: чужой рантайм — открытый код. Синтаксис: `ssl_conf_command name value;` По умолчанию: —. Контекст: stream, server.
- `ssl_crl` — остаётся — открытый код. Синтаксис: `ssl_crl file;` По умолчанию: —. Контекст: stream, server.
- `ssl_dhparam` — остаётся — открытый код. Синтаксис: `ssl_dhparam file;` По умолчанию: —. Контекст: stream, server.
- `ssl_ecdh_curve` — остаётся — открытый код. Синтаксис: `ssl_ecdh_curve curve;` По умолчанию: ssl_ecdh_curve auto;. Контекст: stream, server.
- `ssl_ech_file` — остаётся — открытый код. Синтаксис: `ssl_ech_file file;` По умолчанию: —. Контекст: stream, server.
- `ssl_handshake_timeout` — остаётся — открытый код. Синтаксис: `ssl_handshake_timeout time;` По умолчанию: ssl_handshake_timeout 60s;. Контекст: stream, server.
- `ssl_key_log` — остаётся — директива только в NGINX Plus. Синтаксис: `ssl_key_log path;` По умолчанию: —. Контекст: stream, server.
- `ssl_ocsp` — остаётся — открытый код. Синтаксис: `ssl_ocsp on | off | leaf;` По умолчанию: ssl_ocsp off;. Контекст: stream, server.
- `ssl_ocsp_cache` — остаётся — открытый код. Синтаксис: `ssl_ocsp_cache off | [shared:name:size];` По умолчанию: ssl_ocsp_cache off;. Контекст: stream, server.
- `ssl_ocsp_responder` — остаётся — открытый код. Синтаксис: `ssl_ocsp_responder url;` По умолчанию: —. Контекст: stream, server.
- `ssl_password_file` — остаётся — открытый код. Синтаксис: `ssl_password_file file;` По умолчанию: —. Контекст: stream, server.
- `ssl_prefer_server_ciphers` — остаётся — открытый код. Синтаксис: `ssl_prefer_server_ciphers on | off;` По умолчанию: ssl_prefer_server_ciphers off;. Контекст: stream, server.
- `ssl_protocols` — остаётся — открытый код. Синтаксис: `ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: ssl_protocols TLSv1.2 TLSv1.3;. Контекст: stream, server.
- `ssl_reject_handshake` — остаётся — открытый код. Синтаксис: `ssl_reject_handshake on | off;` По умолчанию: ssl_reject_handshake off;. Контекст: stream, server.
- `ssl_session_cache` — остаётся — открытый код. Синтаксис: `ssl_session_cache off | none | [builtin[:size]] [shared:name:size];` По умолчанию: ssl_session_cache none;. Контекст: stream, server.
- `ssl_session_ticket_key` — остаётся — открытый код. Синтаксис: `ssl_session_ticket_key file;` По умолчанию: —. Контекст: stream, server.
- `ssl_session_tickets` — остаётся — открытый код. Синтаксис: `ssl_session_tickets on | off;` По умолчанию: ssl_session_tickets on;. Контекст: stream, server.
- `ssl_session_timeout` — остаётся — открытый код. Синтаксис: `ssl_session_timeout time;` По умолчанию: ssl_session_timeout 5m;. Контекст: stream, server.
- `ssl_stapling` — остаётся — открытый код. Синтаксис: `ssl_stapling on | off;` По умолчанию: ssl_stapling off;. Контекст: stream, server.
- `ssl_stapling_file` — остаётся — открытый код. Синтаксис: `ssl_stapling_file file;` По умолчанию: —. Контекст: stream, server.
- `ssl_stapling_responder` — остаётся — открытый код. Синтаксис: `ssl_stapling_responder url;` По умолчанию: —. Контекст: stream, server.
- `ssl_stapling_verify` — остаётся — открытый код. Синтаксис: `ssl_stapling_verify on | off;` По умолчанию: ssl_stapling_verify off;. Контекст: stream, server.
- `ssl_trusted_certificate` — остаётся — открытый код. Синтаксис: `ssl_trusted_certificate file;` По умолчанию: —. Контекст: stream, server.
- `ssl_verify_client` — остаётся — открытый код. Синтаксис: `ssl_verify_client on | off | optional | optional_no_ca;` По умолчанию: ssl_verify_client off;. Контекст: stream, server.
- `ssl_verify_depth` — остаётся — открытый код. Синтаксис: `ssl_verify_depth number;` По умолчанию: ssl_verify_depth 1;. Контекст: stream, server.

## ngx_stream_ssl_preread_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_ssl_preread_module.html

- `ssl_preread` — остаётся — открытый код. Синтаксис: `ssl_preread on | off;` По умолчанию: ssl_preread off;. Контекст: stream, server.

## ngx_stream_upstream_hc_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_upstream_hc_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `health_check` — остаётся — NGINX Plus. Синтаксис: `health_check [parameters];` По умолчанию: —. Контекст: server.
- `health_check_timeout` — остаётся — NGINX Plus. Синтаксис: `health_check_timeout timeout;` По умолчанию: health_check_timeout 5s;. Контекст: stream, server.
- `match` — остаётся — NGINX Plus. Синтаксис: `match name { ... }` По умолчанию: —. Контекст: stream.

## ngx_stream_upstream_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_upstream_module.html

- `hash` — остаётся — открытый код. Синтаксис: `hash key [consistent];` По умолчанию: —. Контекст: upstream.
- `least_conn` — остаётся — открытый код. Синтаксис: `least_conn;` По умолчанию: —. Контекст: upstream.
- `least_time` — остаётся — открытый код, раньше только Plus. Синтаксис: `least_time connect | first_byte | last_byte [inflight];` По умолчанию: —. Контекст: upstream.
- `random` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `random [two [method]];` По умолчанию: —. Контекст: upstream.
- `resolver` — остаётся — открытый код, раньше только Plus. Синтаксис: `resolver address ... [valid=time] [ipv4=on|off] [ipv6=on|off] [status_zone=zone];` По умолчанию: —. Контекст: upstream.
- `resolver_timeout` — остаётся — открытый код, раньше только Plus, часть ещё в Plus. Синтаксис: `resolver_timeout time;` По умолчанию: resolver_timeout 30s;. Контекст: upstream.
- `server` — остаётся — открытый код, раньше только Plus, часть ещё в Plus. Синтаксис: `server address [parameters];` По умолчанию: —. Контекст: upstream.
- `state` — остаётся — директива только в NGINX Plus. Синтаксис: `state file;` По умолчанию: —. Контекст: upstream.
- `upstream` — остаётся — открытый код. Синтаксис: `upstream name { ... }` По умолчанию: —. Контекст: stream.
- `zone` — остаётся — открытый код, в описании есть возможности Plus. Синтаксис: `zone name [size];` По умолчанию: —. Контекст: upstream.

## ngx_stream_zone_sync_module

Страница: https://nginx.org/en/docs/stream/ngx_stream_zone_sync_module.html

Пометка на странице: This module is available as part of our commercial subscription.

- `zone_sync` — остаётся — NGINX Plus. Синтаксис: `zone_sync;` По умолчанию: —. Контекст: server.
- `zone_sync_buffers` — снят: память и буферы — NGINX Plus. Синтаксис: `zone_sync_buffers number size;` По умолчанию: zone_sync_buffers 8 4k|8k;. Контекст: stream, server.
- `zone_sync_connect_retry_interval` — остаётся — NGINX Plus. Синтаксис: `zone_sync_connect_retry_interval time;` По умолчанию: zone_sync_connect_retry_interval 1s;. Контекст: stream, server.
- `zone_sync_connect_timeout` — остаётся — NGINX Plus. Синтаксис: `zone_sync_connect_timeout time;` По умолчанию: zone_sync_connect_timeout 5s;. Контекст: stream, server.
- `zone_sync_interval` — остаётся — NGINX Plus. Синтаксис: `zone_sync_interval time;` По умолчанию: zone_sync_interval 1s;. Контекст: stream, server.
- `zone_sync_recv_buffer_size` — снят: память и буферы — NGINX Plus. Синтаксис: `zone_sync_recv_buffer_size size;` По умолчанию: zone_sync_recv_buffer_size 4k|8k;. Контекст: stream, server.
- `zone_sync_server` — остаётся — NGINX Plus. Синтаксис: `zone_sync_server address [resolve];` По умолчанию: —. Контекст: server.
- `zone_sync_ssl` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl on | off;` По умолчанию: zone_sync_ssl off;. Контекст: stream, server.
- `zone_sync_ssl_certificate` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_certificate file;` По умолчанию: —. Контекст: stream, server.
- `zone_sync_ssl_certificate_key` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_certificate_key file;` По умолчанию: —. Контекст: stream, server.
- `zone_sync_ssl_ciphers` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_ciphers ciphers;` По умолчанию: zone_sync_ssl_ciphers DEFAULT;. Контекст: stream, server.
- `zone_sync_ssl_conf_command` — снят: чужой рантайм — NGINX Plus. Синтаксис: `zone_sync_ssl_conf_command name value;` По умолчанию: —. Контекст: stream, server.
- `zone_sync_ssl_crl` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_crl file;` По умолчанию: —. Контекст: stream, server.
- `zone_sync_ssl_name` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_name name;` По умолчанию: zone_sync_ssl_name host from zone_sync_server;. Контекст: stream, server.
- `zone_sync_ssl_password_file` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_password_file file;` По умолчанию: —. Контекст: stream, server.
- `zone_sync_ssl_protocols` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_protocols [SSLv2] [SSLv3] [TLSv1] [TLSv1.1] [TLSv1.2] [TLSv1.3];` По умолчанию: zone_sync_ssl_protocols TLSv1.2 TLSv1.3;. Контекст: stream, server.
- `zone_sync_ssl_server_name` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_server_name on | off;` По умолчанию: zone_sync_ssl_server_name off;. Контекст: stream, server.
- `zone_sync_ssl_trusted_certificate` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_trusted_certificate file;` По умолчанию: —. Контекст: stream, server.
- `zone_sync_ssl_verify` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_verify on | off;` По умолчанию: zone_sync_ssl_verify off;. Контекст: stream, server.
- `zone_sync_ssl_verify_depth` — остаётся — NGINX Plus. Синтаксис: `zone_sync_ssl_verify_depth number;` По умолчанию: zone_sync_ssl_verify_depth 1;. Контекст: stream, server.
- `zone_sync_timeout` — остаётся — NGINX Plus. Синтаксис: `zone_sync_timeout timeout;` По умолчанию: zone_sync_timeout 5s;. Контекст: stream, server.
