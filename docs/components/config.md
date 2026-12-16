# Конфиг

**План:** [этапы 1 и 3б](../../plan.md)
**Тесты:** `src/config/`, `src/nginx_conf.rs`, `cargo test`

## Назначение

Читает файл nginx и собирает `Config`. Незнакомая директива, битый файл, цикл `include` и значение вне потолка не дают процессу стартовать.

`load` принимает только текст nginx. `parse` оставлен для старых модульных проверок на TOML.

Каталог разбит на `mod`/`model`/`logs`/`legacy`/`tests`; прежние пути `crate::config::*` реэкспортированы. Nginx-парсер по-прежнему в `src/nginx_conf.rs` и подключается через `#[path = "../nginx_conf.rs"] mod nginx_conf` в `config/mod.rs`.

## Контракты

- Вход: путь к файлу. `include` режется относительно каталога этого файла.
- Выход: `Config` с адресами, лимитами, сайтами, TLS, заданиями ACME, зонами доступа, переменными и отдельными блоками `stream` и `mail`, если они есть.
- Ошибка: `ConfigError` на stderr у процесса, код выхода 1.

PROXY-04: модель `ProxyBuffers` (в `proxy/buffer.rs`) хранит buffering/request_buffering, buffer_size/buffers/buffer_unit_size, busy_buffers_size, max_temp_file_size/temp_file_write_size, temp_path/temp_levels; parser HTTP/сервер/location проверяет merge-инварианты (buffers≥2, temp_write≥size, max_temp 0 или ≥size, busy ≥size и ≤(n−1)*size).

Обязательные потолки, если директива задана: соединения до 1 048 576, заголовок от 1 КиБ до 1 МиБ, тело от 1 байта до 1 ГиБ, таймаут от 1 секунды до 10 минут. Нет директивы — берётся значение nginx, если оно внутри потолка.

HTTP-CORE-01: new HttpCore in Reply model with inheritance http→server→location, defaults, validation/duplicate errors: server_tokens on|off|build; etag on|off; if_modified_since off|exact|before; absolute_redirect/port_in_redirect/server_name_in_redirect; recursive_error_pages; disable_symlinks off|on|if_not_owner [from=literal] (Windows if_not_owner rejected); merge_slashes; underscores_in_headers; ignore_invalid_headers; chunked_transfer_encoding.

VARS-01 remainder: include generic in map/geo/split_clients bodies (prefix-first main config dir, fallback including-file dir; glob/nesting/depth/cycle checks with file:line); map/geo/split_clients model in vars/{eval,runtime}.rs; map duplicate keys/default and geo conflicting/paling ranges are config errors; hostnames/volatile parameters parsed with nginx semantics.

BODY-01: new `client_body_buffer_size` (default16k 64-bit/8k32), `client_body_temp_path` (default OS temp/nginr-client-temp levels[1,2], relative config dir, levels1..3) in http/server/location with inherit/override/duplicate validation. new `Config.max_response_body_bytes` decoupled from request max_body bytes: nginx nonzero client_max_body_size sets both request/response=N; zero sets request u64MAX/response safe1MiB; legacy TOML max_body_bytes sets both N. compat rejected unknown fixture switched from client_body_buffer_size to unsupported client_body_in_file_only.

APPS-01: parser model http/server/location inherit/override/duplicates for `scgi_`/`uwsgi_intercept_errors` (default off), `scgi_`/`uwsgi_next_upstream_timeout` (default0 disabled), `_tries` (default0 unlimited), `scgi_`/`uwsgi_pass_request_headers`/`body` (default on), `uwsgi_modifier1`/`modifier2` 0..255 default0, `scgi_pass`/`uwsgi_pass unix:/path`; memcached unix reject; fastcgi unchanged. next_upstream flags allowlist error|timeout|non_idempotent|off; invalid_header/http_*/updating/denied config errors (P2). No scgi_/uwsgi_keep_conn/socket_keepalive directives.

MEMCACHED-01 model: `memcached_gzip_flag` decimal u32 bitmask default0; `memcached_bind` static IPv4/[IPv6][:port]|off (vars/params reject); `memcached_socket_keepalive on|off` default off; `memcached_next_upstream` open-source set error|timeout|invalid_response|not_found|off (invalid_header/non_idempotent/denied/http_*/updating reject), timeout/_tries default0 RetryBudget; repeated accumulates/off, first local replaces inherited; HEAD allowed with GET. Nonexistent directives memcached_intercept_errors/pass_request_headers/body and Plus allow_upstream/bind_dynamic reject; memcached_buffer_size rejected P2.

EDGE-REALIP-01 model: HTTP listen ... proxy_protocol accepted for plain HTTP and http2 (H2c); ssl|quic|http3+proxy_protocol explicit reject; Unix listen unavailable; same address repeated listens differing proxy_protocol config error; each Endpoint independent; Config.proxy_protocol first listener. `real_ip_header proxy_protocol` accepted; real_ip_recursive no effect for proxy_protocol. Standalone proxy_protocol on; reject.

GRPC-01 parser/config: grpc_bind static literal/off; grpc_socket_keepalive on|off; grpc_intercept_errors default off; grpc_hide_header/grpc_pass_header merge defaults (Date,Server,X-Accel-Expires/Redirect/Limit-Rate/Buffering/Charset; no X-Pad)+explicit/pass stronger; grpc_ignore_headers full9-name mask repeats OR/first local replaces inherited (stored, runtime none); grpc_set_header full vars/templates after access; grpc_ssl_certificate/key, grpc_ssl_crl, grpc_ssl_ciphers exact rustls TLS1.2 allowlist (DHE shim warn), grpc_ssl_verify default on/off allowed warning, session_reuse, grpc_ssl_name vars, grpc_ssl_server_name; verify_depth/password_file explicit reject.

UPSTREAM-01a slice (UPSTREAM-01 remains open): upstream-only parser `keepalive_time` default1h accepts0/ms cap365d; `keepalive_requests` default1000 u32 0 rejected duplicate/invalid; `keepalive_timeout` HTTP now actually enforced default60s convention0=infinite, existing FCGI; `fail_timeout` nginx msec accepts0/250ms cap365d default10s; `max_fails` default1. Group fields; HTTP pool per-connection created-at/requests-used/idle-since through Pooled→Delivered→Recycle; lazy purge pre-checkout timeout/time/requests; release closes after lifetime/request limit; FCGI same metadata/lifetime/requests; Group+peer key unchanged. HTTP pool full remains reject new not LRU. Passive health: half-open single probe after fail_timeout with RAII HealthGuard (client cancel/drop only cancels probe, not peer failure); failure count retained while ejected so failed probe re-ejects; success resets count/time; max_fails=0 disables accounting; fail_timeout=0 immediate probe; single-primary group ignores max_fails/fail_timeout nginx source; removed old relaxed all-failed retry; FastCGI upstream groups health skip ejected/mark final errors/reset success; stale pooled retry transparent not counted. HTTP status failed only when configured in next_status. No active health. +18 tests (846→864). Remaining UPSTREAM-01: upstream zone/resolver/resolver_timeout, sticky route/learn, DNS continuation; passive health only FastCGI among apps (not SCGI/uWSGI/memcached); Plus queue/state/ntlm/active health excluded.


DNS-03-R: resolver/resolver_timeout в http upstream (local own Resolver или inherited http-level nginx1.27.3; override clone/shared Arc; stream reject); `server host:port ... resolve` TTL dynamic hostname slot (numeric IP static, no-resolve hostname startup OS even resolver, resolve without resolver config error; weight/max_fails/fail_timeout/backup/down/route preserved). Runtime DynamicPeer {host,port,resolver,Mutex<last-known sorted addrs+cursor>}; pre-request async DNS core TTL/negative/singleflight; any refresh error preserves last-known incl NXDOMAIN/NODATA (differs nginx1.27.3 which removes peers — robustness); Timeout504/other502 only no live addrs; addr update removes health removed addr; selection per slot, within slot cursor rotate, tried=(slot,actual addr) next_upstream all addrs, passive health per(slot,addr), no single-primary exemption dynamic, sticky/consistent hash identity host:port stable; keepalive key actual SocketAddr old removed not selected/new own; TLS/SNI/Host unchanged. Apps get per-request live_addrs after refresh, fastcgi_pool_group has_addr(actual). Limits lazy refresh per request not background, last-known ANY error, no zone and resolve accepted without zone (nginx OSS shared memory requirement — known deviation), no service=/SRV, apps multiple A ordered failover no weighted rotation, dynamic not wired grpc_pass/stream (gRPC config-time live_addrs). +12 tests (864→876; proxy227; apps81).


## Зависимости

Собирает типы из доступа, прокси, TLS, ACME, переменных, gRPC и протоколов приложений. Сам сеть не слушает.

## Журнал

Ошибки разбора возвращаются вызывающему. Секреты из файла в сообщение не копируются.
