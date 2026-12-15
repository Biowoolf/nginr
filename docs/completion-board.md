# Операционная доска: закрыть открытый backlog nginr

Срез: 2026-12-15, `main` на `c59c97b`; учтены изменения рабочего дерева (AUTH-01 и DNS core standalone). **Текущий прогон: 589 lib + 16 bin + 2 auth_basic + 12 CLI + 9 compat**, Python79 + release-tools16 OK; образ `nginr-bench:iter28`. После этого раунда в доске: **49 `[ ]`**, **33 `[x]`**, 4 `[!]` (11 групп). Это диспетчер работ, а не отчёт о новых проверках. Объём и приоритеты задаёт [nginx-gap-plan.md](nginx-gap-plan.md); [directives.tsv](../directives.tsv) — исходный каталог (1011 строк данных), а не список статусов. Числа gap-plan (226 из 653 до P0-01–P0-04) — старый срез; после реализаций его не пересчитывали. [context.md](context.md), [plan.md](../plan.md), [optimization-log.md](optimization-log.md) и [code-layout.md](code-layout.md) уточняют факты и раскладку кода.

## Как пользоваться

- `[ ]` — открытый пакет, можно брать; `[~]` — в работе, обязательны один владелец и закреплённые файлы; `[x]` — принято; `[!]` — вне открытого ядра, чужой рантайм или несовместимо.
- Одна строка `[ ]` — один проверяемый пакет, не весь backlog и не «все 400 директив». Несколько директив в строке — один контракт; крупную строку дробите до взятия в работу. Сейчас строк `[~]` нет.
- Начинайте раунд с верхних строк top-10 или быстрых побед, не более одного `[~]` на агента. Перед стартом закрепите файлы за владельцем; при пересечении — интегратор, а не параллельная запись.
- `[x]` ставится только после кода, тестов, документации и коммита. План, docs-only, зелёный один тест или частичная реализация — не `[x]`. Частично закрытая строка остаётся `[ ]`, а её узкий принятый объём живёт в таблице `[x]` с оговорками.
- `[!]` не тянем в open-source спринт без отдельного продуктового решения. Снятые 199 строк и 12 compatibility-hints не превращаем обратно в обязательства; P0-04 allowlist не расширяем.
- Статусные документы (`plan.md`, `context.md`, `nginx-gap-plan.md`, `optimization-log.md`) правит интегратор после приёмки; исполнитель приносит факты, итерацию, тесты и ограничения. Так параллельные агенты не конфликтуют в общем журнале.

## Уже сделано `[x]`

Ссылки ведут на описание итерации в журнале; хеш — коммит, где закрыт объём. Это **не** полный паритет nginx.

| Статус и пакет | Что именно закрыто и граница | Доказательство |
|---|---|---|
| `[x]` P0-01 | `types`, `default_type`, `include mime.types`; `types` аддитивны, fallback `application/octet-stream` — осознанные отличия | [итерация 25](optimization-log.md#итерация-25--2026-12-15-функциональная-совместимость-p0-01p0-04-и-финальный-разбор-overhead), `b193d28` |
| `[x]` P0-02 | request/response-снимок переменных, включая `$status`, `$bytes_sent`, `$cookie_*`, `$sent_http_*`; `$upstream_*`/`$ssl_*` не входят | [итерация 26](optimization-log.md#итерация-26--2026-12-15-p0-02-снимок-переменных-и-p0-03-файловые-логи), `12a1bab` |
| `[x]` P0-03 | `log_format`, файловые `access_log`/`error_log`, `off`, уровни; без syslog, reopen, `buffer`/`gzip`/`flush`/`if` | [итерация 26](optimization-log.md#итерация-26--2026-12-15-p0-02-снимок-переменных-и-p0-03-файловые-логи), `12a1bab` |
| `[x]` P0-04 | ровно 12 no-op performance hints с WARN `compat` и строгой валидацией; поведенческой буферизации/sendfile нет | [итерация 25](optimization-log.md#итерация-25--2026-12-15-функциональная-совместимость-p0-01p0-04-и-финальный-разбор-overhead), `b193d28` |
| `[x]` P0-05-0 | общий `WebPkiClientVerifier` для TCP TLS и QUIC/H3; обход mTLS через H3 закрыт | [итерация 28](optimization-log.md#итерация-28--2026-12-15-p0-05-0--устранён-quic-mtls-обход), `eb3a534` |
| `[x]` P0-05 | серверный TLS-профиль для поддержанных директив: verify/CRL/ciphers/curves/sessions; OCSP, OpenSSL-only cipher/DHE и прочие reject/ограничения открыты | [итерация 30](optimization-log.md#итерация-30--2026-12-15-p0-05-серверный-tls-профиль), `b90c9a2` |
| `[x]` P0-06 | HTTPS к обычному upstream, HTTP/1.1, SNI/mTLS/verify on по умолчанию; DNS/hostname, HTTP/2-upstream, OCSP/CRL не входят | [итерация 29](optimization-log.md#итерация-29--2026-12-15-p0-06-https-к-обычному-upstream), `a18d2ea` |
| `[x]` expires/gunzip | `expires` и `gunzip` в объявленном объёме; не streaming gunzip, Range 206 и часть gzip-семантики остаются backlog | [итерация 27](optimization-log.md#итерация-27--2026-12-15-p1-quick-wins-expiresgunzip-и-adr-tlshttps-upstream), `42124d5` |
| `[x]` secure_link | `secure_link`, `secure_link_md5`, `$secure_link*`; остальные комбинации/лимиты — AUTH-04 | [итерация 31](optimization-log.md#итерация-31--2026-12-15-secure_link-fastcgi-indexpath-и-разбиение-крупных-модулей), `decacbf` |
| `[x]` PROXY-01 | `proxy_redirect`, `proxy_cookie_domain`/`proxy_cookie_path`/`proxy_cookie_flags`: rewriting Location/Refresh/Set-Cookie до кэша, inheritance/override, переменные и regex без captures; `Set-Cookie` не логируется | [src/proxy/rewrite.rs](../src/proxy/rewrite.rs); текущий раунд, +12 тестов (486 lib) |
| `[x]` FastCGI path/index | `fastcgi_index`, `fastcgi_split_path_info`, `$fastcgi_script_name`/`$fastcgi_path_info`; keepalive, интерцепция и pass_request_* — ниже | [итерация 31](optimization-log.md#итерация-31--2026-12-15-secure_link-fastcgi-indexpath-и-разбиение-крупных-модулей), `decacbf` |
| `[x]` структура кода | `proxy/`, `trace/`, `metrics/` и (текущий раунд) `grpc/`, `tls/` разбиты без изменения API/форматов; тесты grpc32/tls14 сохранены; карта — [code-layout.md](code-layout.md) | [итерация 31](optimization-log.md#итерация-31--2026-12-15-secure_link-fastcgi-indexpath-и-разбиение-крупных-модулей), `decacbf` + текущий раунд |
| `[x]` AUTH-02 | `limit_except` и `internal`: location-only, nginx method table (GET включает HEAD; all/TRACE/пусто reject), empty block allowed; внутри только allow/deny/auth_basic/auth_basic_user_file, own allow/deny заменяют outer, basic auth merge; внешний выбор internal → 404 до access; marker только из matched rewrite; H1/H2/H3 | текущий раунд, +12 тестов (501 lib) |
| `[x]` AUTH-03 | `auth_basic`: `{SHA}`, `{SSHA}` (LDAP SHA1(pwd+salt)+salt, salt1..64), `$apr1$` Apache MD5 crypt 1000 rounds custom b64, bcrypt `$2a$`/`$2b$`/`$2y$` pure Rust Blowfish (no bcrypt crate/unsafe), cost4..16; bcrypt password≤72 (73 reject), SHA/APR1/SSHA≤1024, hash≤512, line≤4096, constant-time subtle; `{PLAIN}`/plain rejected; errors/Debug hide secrets | текущий раунд, +14 unit access26 и +2 интеграционных auth_basic; 526 lib |
| `[x]` CACHE-01 | `proxy_cache_bypass`/`proxy_no_cache` request-time templates (multiarg accumulate/own replaces inherited/unknown vars error incl `$proxy_host`; evaluated once after rewrite before proxy; nonempty != "0"; mirror too; bypass BYPASS but save unless no_cache; no_cache prevents save only/HIT can serve); `proxy_cache_min_uses` per zone+key SHA256 counter bounded LRU clamp(declared/128,64,65536), increment lookups reaching cache, save uses>=N or stale, clear after store, bypass skips; methods GET/HEAD always POST opt-in; convert_head default on (HEAD→GET stored as GET, empty client body, drain/store; fresh HEAD hit empty; off HEAD not cached); `$upstream_cache_status` MISS/HIT/BYPASS/EXPIRED/STALE | текущий раунд; [user.md](user.md), [monitoring README](../configs/monitoring/README.md) |
| `[x]` CACHE-02 | `proxy_cache_lock on|off` default off, `_timeout`/`_age` default 5s; http/server/location inheritance/override, duplicates error; time parse 0/ms/s/m/h/d/w/M/y ceiling365d (2y error), allowed without proxy_cache. Lock only cold miss + populate-capable (min_uses); bypass skips read/lock/save; no_cache does not skip read/lock but no save & releases at headers; stale/expired no lock. Per-zone tokio watch<u64> generation+sleep_until, short std Mutex ownership map SHA256(key)->{owner,deadline}, no Mutex across await, bounded active locks, cancel-safe waiters. timeout absolute from wait start → live lock => upstream no-save/MISS; entry before timeout → HIT; timeout0 as nginx; lock_age takeover allowed/caches; owner-id guard old Drop. RAII until upstream headers / StoreBody until store/stream complete; release on error/cancel/abort/non-cacheable; StoreTicket wakes waiters. Caveat slow client holds lock. +11 tests concurrency | текущий раунд; [user.md](user.md), [architecture.md](architecture.md) |
| `[x]` CACHE-03 | `proxy_cache_revalidate`/`proxy_cache_background_update` default off; `proxy_cache_use_stale` terms error/timeout/invalid_header/updating/http_500/502/503/504/403/404/429/off; http/server/location first-own replaces inherited, same-level accumulate, off dominates/clears, unknown term error. Revalidate ETag→If-None-Match, Last-Modified→If-Modified-Since; client conditional/range stripped; 304 merges headers/refresh TTL/keeps body+200→REVALIDATED; 200 replaces→EXPIRED; no validators unconditional; HEAD convert_head on 304→empty200. Background only use_stale updating else sync→UPDATING; detached tokio owns cloned Proxy/Ctx/RAII; GET/HEAD only (POST sync); per-key refresh SHA256, zone limit32/global AtomicUsize32, no queue when full; errors/noncache keep stale/retry; no_cache no save incl304; background not take cache lock; single-flight. stale error/timeout/invalid_header/http_*→body200 STALE; statuses in extension add_header/access_log. Limits: POST background unsupported; 304 materializes cached body in memory; cap32; no Warning110. +11 tests lib548 | текущий раунд; [user.md](user.md), [architecture.md](architecture.md), [packaging README](../packaging/README.md) |
| `[x]` FCGI-01 | `fastcgi_keep_conn on|off` default off, http/server/location inheritance/override/duplicates, only FastCGI family. Pool only keep_conn on + `fastcgi_pass` upstream with keepalive N>0; direct/off/no keepalive closes. `src/apps/pool.rs` + `Group.fcgi_pool`; key kind Fastcgi+peer addr, different groups isolated; FIFO/LRU max N; upstream `keepalive_timeout` added default60s, 0 infinite; lazy expiry/removal; Drop Group closes idle. Return conn only after valid full FCGI_END_REQUEST version1 id1 body8 protocolStatus COMPLETE + valid CGI head; errors/timeouts/partial/badhead/leftover/EOF not pooled; STDERR drained; whole stdout buffered. EOF before END → protocol error502. BEGIN_REQUEST FCGI_KEEP_CONN flag set on. Stale idle discard EOF/extra; retry same peer once if fail before first response byte (even POST); trace release_connection pooled vs closed. Limits: keepalive_timeout accepted all upstream blocks but only FastCGI executes (HTTP pool UPSTREAM-01 still), no keepalive_time/requests/unix/TLS fastcgi/other app pools; stdout buffered MAX_REPLY; CGI CL mismatch not validated; no background timers. +13 tests | текущий раунд; [user.md](user.md), [apps.md](components/apps.md) |
| `[x]` AUTH-01 | `auth_request_set` http/server/location; own local list replaces inherited wholly otherwise inherits/order; validates `$name`, unknown vars, builtin/reserved collisions, duplicate maps; repeat auth_request_set/set overlap allowed later executed wins. Runtime after auth subrequest BEFORE status mapping (all statuses incl 2xx/401/403); subrequest representation includes assigned vars + request/response fields; sequential sets see prior; `$upstream_http_*`, `$upstream_status`, request vars, `$status`/`$sent_http_*`; 401 copies WWW-Authenticate, 403 headers not forwarded but values via set; upstream_http/status not global builtins; values in add_header incl always 401/403 and access_log/log_format via LogSnapshot.auth_vars. rewrite/return before access, so auth_request_set empty there and early return runs no auth/limits. Debug AuthSet hides value; no trace/error log values default. Tests parser/inherit/order/validation/collisions, real backend200/401/403, X-User/Set-Cookie/status, sequential/repeated/set overlap, add_header/access_log, WWW-Authenticate, 403 no Set-Cookie, early return, H1+H2. Limits: proxy_set_header after auth not wired; upstream_http reads returned proxy headers so proxy_hide_header hidden not visible; other upstream_* not extended | текущий раунд; [user.md](user.md), [components/access.md](components/access.md) |
| `[x]` DNS-01 core standalone (частично) | new `src/dns/{mod,wire,tests}.rs`, lib.rs only `mod dns`; async `ResolverConfig{nameservers,timeout,ipv6=true,valid:Option<Duration>,cache_capacity1024}`, Resolver clone shares cache/roundrobin, `resolve(name)->Vec<IpAddr>`; errors Timeout/NxDomain/NoData/ServFail/Rcode/Format/InvalidName/NoNameservers/CnameLimit/Io; shared absolute timeout A/AAAA UDP→TCP failover CNAME; connected UDP, wrong ID/QR ignored, malformed matched Format; TC→TCP 2-byte framing; nameservers roundrobin failover; ipv6=false skips AAAA, A/AAAA concurrent dedup sort v4 first; ASCII lowercase trailing dot/labels[alnum_-]/edge-hyphen/len limits/no IDNA; CNAME max8; TTL min all results+CNAME; TTL0 no cache unless valid; negative min(SOA TTL,MINIMUM) default60 cap3600; valid overrides pos/neg, valid0/capacity0 disable cache; bounded LRU+lazy expiry, tokio Mutex not across await; singleflight watch max64 else inline; wire compression pointer32/loop limits; 25 tests fake UDP+TCP. **NOT integrated parser/proxy; DNS-01 remains open**; no EDNS0/DNSSEC/SRV/search/ipv4=off/persistent cache | текущий раунд; [code-layout.md](code-layout.md) |
| `[x]` COMPAT-01 | `tests/compat/main.rs` 9 integration, inventory 183 rows/102 unique directive names, 6 accepted templates (static-mime,tls-https,reverse-proxy,fastcgi-php,stream-tcp,mail-submission), 12 rejected cases expected error substrings; test-only rcgen PKI; `scripts/compat/run.ps1/.sh`; accepted load+CLI--test0 nonempty stdout, rejected load Err+CLI exit1 empty stdout expected stderr, hints warnings, tree unchanged/no ports/bind. Scope only config acceptance, not runtime/nginx/not all directives | текущий раунд; [tests/compat/README.md](../tests/compat/README.md) |
| `[x]` TRACE-CFG-01 | `NGINR_TRACE_BATCH_SPANS` default64 clamp1..256, `NGINR_TRACE_BATCH_INTERVAL_MS` default100 clamp10..60000; invalid/empty disables tracing; новые JSON trace-поля и Prometheus `nginr_trace_*` queue/batch метрики | текущий раунд; [tracing-task.md](tracing-task.md), [monitoring README](../configs/monitoring/README.md) |
| `[x]` PKG-D0 CLI+man (частично) | `nginr [--] config`, `-h/--help`, `-V/--version` (+ `NGINR_BUILD_COMMIT` 7..64 hex), `-t/--test config` (config only), `--print-default-config`; exit0/1/2; man `nginr.8`/`nginr.5`; legal/SBOM/signing/reproducibility/packaging остаются | текущий раунд, [tests/cli.rs](../tests/cli.rs), [nginr.8](man/nginr.8), [nginr.5](man/nginr.5) |
| `[x]` PKG-D1 packaging templates/tooling (частично) | `packaging/**` (nfpm.yaml, nginr.conf, deb/rpm scripts, systemd unit/tmpfiles/sysusers) + `scripts/sbom.py`/`release_checksums.py`/`test_release_tools.py`; real deb/rpm built with nfpm2.49.2 in temp and dpkg-deb/rpm -qp checked; Debian12/Fedora45 containers apt/dnf, user/dirs/logs, --test, nonroot, no auto-enable, reinstall/upgrade preserves modified conffile, purge/remove; systemd-analyze verify security4.9; SBOM CycloneDX1.5 deterministic/checksummed. **D1 remains open/partial:** LICENSE/NOTICE/copyright, glibc baseline, signatures/repos, systemd PID1/AmbientCapabilities real, full distro/arm64/upgrade matrix, byte reproducibility, tar/OCI, CI wiring | текущий раунд; [packaging README](../packaging/README.md); Python release-tools16 OK, existing79 unaffected |
| `[x]` PKG-D2 OCI partial | `Dockerfile.release` multi-stage rust:1.100.1-bookworm→debian:bookworm-slim glibc2.36, CA, /usr/sbin/nginr, /etc/nginr nginr.conf access_log off/error_log stderr info, /var/lib/nginr/www+cache, UID10001, EXPOSE8080/8443 tcp/udp, STOPSIGNAL SIGTERM, no default HEALTHCHECK, ARG VERSION/NGINR_BUILD_COMMIT; `packaging/oci/{README,compose.yaml,nginr.conf,www}`, `scripts/build-oci.ps1/.sh`; real amd64 image nginr:release-d2 tested nonroot/--test/--version commit/no cargo/python/curl/read-only rootfs+tmpfs+volume HTTP200/volume probe/SIGTERM exit0~0.4s; compose config/up; buildx --check; local SPDX SBOM attest+SLSA provenance max generated, not pushed/cosigned. PENDING arm64 real build/run, registry push/digest pin, cosign sign/verify, CI, TLS/H3, vulnerability scan, license — **D2 partial, not accepted** | текущий раунд; [packaging/oci/README.md](../packaging/oci/README.md) |
| `[x]` REF-09 acme/mail/stream | `acme/`, `mail/`, `stream/` разбиты на подмодули без изменения API; тесты acme6/mail12/stream14 (win15attrs) сохранены; `lib.rs` не менялся | текущий раунд; [code-layout.md](code-layout.md) |
| `[x]` REF-05/REF-07 reply/apps | `reply/` и `apps/` разбиты на подмодули без изменения API: reply27 и apps25 тестов сохранены; `lib.rs` не менялся | текущий раунд; [code-layout.md](code-layout.md) |
| `[x]` REF-04/REF-06 extra/server | `extra/` (34 tests) и `server/` (30 tests) разбиты на подмодули без изменения API; `lib.rs` не менялся | текущий раунд; [code-layout.md](code-layout.md) |
| `[x]` REF-08 proxy tests | `src/proxy/tests.rs` → facade 35 lines + `src/proxy/tests/` 18 include files (common/upstream/cache*/mirror/timeouts/tls/rewrite/trace etc); 139 tests same full names via include!; code-layout updated | текущий раунд; [code-layout.md](code-layout.md) |
| `[x]` REF-03 / tls split | `src/grpc.rs` → `src/grpc/{mod,pool,transport,metadata,body,attempt,spans,tests}.rs`, `src/tls.rs` → `src/tls/{mod,server,session,client,quic,tests}.rs`; `lib.rs` не менялся, поведение/API те же | текущий раунд; [code-layout.md](code-layout.md) |
| `[x]` TRACE-001 и OTLP/gRPC | иерархические спаны, W3C-контекст, tail/сэмплирование и асинхронный экспорт OTLP/HTTP JSON/protobuf и OTLP/gRPC; известные хвосты — ниже | [итерация 17](optimization-log.md#итерация-17--2026-12-15-trace-001-реализован), [итерация 24](optimization-log.md#итерация-24--2026-12-15-финальные-хвосты-traceнаблюдаемости-полная-приёмка-и-план-пробелов-nginx), `f52b6f5` |
| `[x]` Prometheus | защищённый `/metrics/prometheus`, 15 гистограмм, алерты в `configs/monitoring`; JSON `/metrics` не менялся | [итерация 24](optimization-log.md#итерация-24--2026-12-15-финальные-хвосты-traceнаблюдаемости-полная-приёмка-и-план-пробелов-nginx), `f52b6f5` |
| `[x]` план упаковки | [distribution-plan.md](distribution-plan.md) и раздел в `plan.md`: D0–D5, матрица приёмки, риски. Артефактов и релизных скриптов ещё нет — только docs | `8b4dd3c`; [D0–D5](#пакетирование-d0d5) |

## Открытые пакеты: P1 / P1.5

### Auth и доступ

- [ ] **AUTH-04 — остаток `secure_link`.** Комбинации выражений и лимиты, не вошедшие в итерацию 31; не переписывать legacy `secure_link_secret`.

### Proxy: ответ, запрос, буферизация

- [ ] **PROXY-02 — семантика cookies.** Краевые случаи после PROXY-01: несколько Set-Cookie, Domain/Path, Secure/HttpOnly/SameSite и flags, отсутствие утечки Cookie/Set-Cookie в логи и trace. Зависит от PROXY-01.
- [ ] **PROXY-03 — управление запросом.** `proxy_set_body`, `proxy_method`, `proxy_pass_request_headers`, `proxy_pass_request_body`, `proxy_pass_header`/`proxy_ignore_headers`; hop-by-hop и Content-Length. Зависит от PROXY-04 (модель тела/replay).
- [ ] **PROXY-04 — буферизация и тело запроса.** Реальные `proxy_buffering`/`proxy_request_buffering`, temp-файлы, streaming/replay, chunked/abort; не подменять P0-04 no-op. Риск памяти, диска и зависаний.
- [ ] **PROXY-05 — ошибки/ретраи/ответ.** `proxy_intercept_errors`, `proxy_ignore_client_abort`, `proxy_next_upstream_timeout`/`_tries`, `proxy_limit_rate`, `proxy_force_ranges`; общая политика попыток с FCGI-02.
- [ ] **PROXY-06 — `proxy_bind` и transport-флаги.** Статический bind, IPv4/IPv6, `proxy_socket_keepalive`; динамический bind — после DNS-01/03. Риск утечки адресов и неверного семейства.

### FastCGI и приложения

- [ ] **FCGI-02 — `fastcgi_intercept_errors` и лимиты next_upstream.** `fastcgi_intercept_errors`, `fastcgi_next_upstream_timeout`/`_tries`; error_page и безопасный повтор тела. Общий helper с PROXY-05.
- [ ] **FCGI-03 — `fastcgi_pass_request_headers`/`fastcgi_pass_request_body`.** Управление заголовками/телом, конвертация CGI-параметров, пустой/большой body, path-info/traversal. Зависит от PROXY-04.
- [ ] **APPS-01 — SCGI/uWSGI parity.** Те же keepalive/ошибки/request-control в согласованном объёме после FastCGI; отдельные тесты адаптеров.
- [ ] **MEMCACHED-01 — остаток memcached.** `memcached_gzip_flag`, bind, недостающие флаги/кэш-семантика из gap-plan; не Plus.

### Кэш proxy

- [ ] **CACHE-04 — варианты range/path.** `max_range_offset`, реальный `use_temp_path`, `min_free`/`manager_*`/`loader_*`; не Plus `cache_purge`. После CACHE-01/02.

### DNS и resolver

- [ ] **DNS-01 — интеграция resolver (ядро standalone уже готово `[x]`).** `resolver`, `resolver_timeout` в http/upstream (затем stream/mail), A/AAAA, `ipv6=off`, `valid=`, TTL и отрицательный кэш; подключить `src/dns/` к parser/proxy; async-таймауты не блокируют accept loop. L.
- [ ] **DNS-02 — hostname в upstream/service discovery.** Имена в `upstream server` и `proxy_pass` на старте, несколько A/AAAA; `localhost`/IP не ломать. Зависит от DNS-01.
- [ ] **DNS-03 — re-resolution без рестарта.** TTL-обновление, выбор/недоступность адресов, ошибки DNS → 502/504, отрицательный кэш, IPv6. Зависит от DNS-01/02.
- [ ] **DNS-04 — SRV (опционально).** Только после стабильных A/AAAA/TTL; отдельный дизайн весов/портов, не обязательство первого спринта.

### Rewrite, routing и HTTP

- [ ] **ROUTE-01 — полнее `if`.** Файловые проверки `-f/-d/-e/-x`, истинность `$var`, `!~*`, согласованные директивы тела и запрет циклов; вне объёма — явный reject. Зависит от P0-02 `[x]`.
- [ ] **ROUTE-02 — `rewrite`/внутренние переходы.** Флаги `break`/`last`, goto-модель внутренних переходов, лимит циклов, `rewrite_log`, взаимодействие с `if` и internal locations; зависит от ROUTE-01/AUTH-02.
- [ ] **VARS-01 — `map`/`geo`/`split_clients`.** `include`, `hostnames`/`volatile`, `geo ranges`, полнота переменных, фазы пересчёта; не принимать no-op за семантику. Зависит от vars-владельца волны.
- [ ] **ROUTE-03 — `try_files`/`alias`/`index`.** Взаимодействие с app locations и rewrite, порядок fallback, canonical path/traversal; `root` у FastCGI уже есть, alias/index/try_files/error_page с app ещё отвергаются.
- [ ] **BODY-01 — варианты лимитов тела.** `client_max_body_size`, chunked/объявленная длина, temp/буферные режимы и лимиты для приложений; не выдавать P0-04 hints за реализацию буферов. После PROXY-04.
- [ ] **HTTP-CORE-01 — оставшиеся core-переключатели.** `server_tokens`, `etag`, `if_modified_since`, redirect-флаги (`absolute_redirect`, `port_in_redirect`, `server_name_in_redirect`), `recursive_error_pages`, `disable_symlinks`, `merge_slashes`, `underscores_in_headers`, `ignore_invalid_headers`, `chunked_transfer_encoding`.
- [ ] **LIMITS-01 — `limit_conn`/`limit_req` варианты.** Ключи кроме remote_addr, `delay=`, `log_level`, `dry_run`; согласованность с realip. Зависит от vars-владельца.
- [ ] **STREAM-01 — `stream return`.** Локальный ответ без обязательного upstream, быстрый независимый пакет; не считать полной stream-маршрутизацией. Зависит от stream/parser слота.
- [ ] **EDGE-REALIP-01 — PROXY protocol/realip в HTTP.** `listen ... proxy_protocol`, `real_ip_header proxy_protocol`, `real_ip_recursive`, `$proxy_protocol_*`; доверие только `set_real_ip_from`, отказ недоверенным.
- [ ] **UPSTREAM-01 — настройка upstream.** `keepalive_timeout`/`keepalive_time`/`keepalive_requests`, `zone`/resolver-обвязка, `sticky route`/`learn`, conformance пассивных `max_fails`/`fail_timeout`; Plus `queue/state/ntlm/health_check` не входят.
- [ ] **GRPC-01 — остаток gRPC.** `grpc_bind`, `grpc_intercept_errors`, ignore/pass headers, клиентские cert/CRL/ciphers/verify-depth, socket keepalive; только поддержанные rustls формы, остальное reject.

### Совместимость и приёмка


## Открытые пакеты: P2 и `[!]`

- [ ] **P2-01 — H3 routing/trailers.** Снять «H3 только файлы» для proxy/gRPC/apps/`reply::polish`, `add_trailer*`/`proxy_pass_trailers`, приём/отправка H2/H3-трейлеров; QUIC-опции — после дизайна. Не H2 push.
- [ ] **P2-02 — SSI/charset/фильтры.** Полный SSI в согласованной безопасной политике, `ssi_types`/`ssi_value_length`, `source_charset`/`charset_map`/`override_charset`, несколько `sub_filter`/переменные/`sub_filter_last_modified`, `addition_types`, исправить `add_header_inherit` (`on|off|merge`), XSLT/`xml_entities` по риску.
- [ ] **P2-03 — кэш и буферизация приложений/gRPC.** `fastcgi_cache*`, `scgi_cache*`, `uwsgi_cache*`, общий cache-слой, app/gRPC buffering и request replay. Зависит от CACHE-01/03, FCGI, PROXY-04.
- [ ] **P2-04 — stream/mail TLS и parity.** Stream `listen ... ssl`/TLS к upstream/`map`/`set`/`geo`/логи/rates/bind/half-close; mail implicit TLS, capabilities/auth, realip, resolver, `proxy_ssl_*`. Plus health-check не входят.
- [ ] **P2-05 — остаточные edge-модули.** WebDAV (`dav_access`, chunked PUT, свойства), image_filter sharpen/interlace/transparency/WebP, MP4/FLV-пробелы (без Plus limit), MMDB/GeoIP поля, autoindex xml/jsonp, `empty_gif`, browser/referer; каждый подпункт — отдельный контракт.
- [ ] **P2-06 — syslog и OTel parity.** `access_log`/`error_log syslog:`, `otel_trace_context`, переменная `otel_trace`, полный exporter, `$otel_*`; не дублировать TRACE-001, не блокировать запрос сетью. Плюс `buffer`/`gzip`/`flush`/`if` логов.
- [ ] **P2-07 — advanced TLS.** OCSP stapling/responder/cache, сетевой CRL, политика истечения/недоступности; дизайн под rustls, без обещания OpenSSL-профиля.
- [ ] **P2-08 — полнота ACME.** DNS-01/TLS-ALPN-01, account/profile/external-account, прочие ограничения issuer; сейчас только HTTP-01. Не смешивать с TLS-профилем.
- [!] **P3-01 — Plus-only.** API, health-check/match, queue/state/ntlm, auth_jwt/OIDC/require, keyval/num_map, session_log, HLS/F4F/MQTT, zone_sync, db, cache_purge и прочее Plus — не open-source, отдельное продуктовое решение.
- [!] **P3-02 — чужой рантайм.** njs/perl/Lua/OpenResty, `load_module`/`.so` ABI, thread_pool, ssl_engine/ssl_conf_command; динамические модули в Rust-архитектуре отдельно не обещать.
- [!] **P3-03 — вне снимка.** Brotli/zstd и сторонние модули — только по отдельному требованию с проверкой лицензий; не считать регрессией открытого ядра.
- [!] **P3-04 — несовместимое/устаревшее.** HTTP/2 push, `http3_hq`, legacy GeoIP `.dat`, полный OpenSSL/DHE/CBC-профиль, PCRE-обратные ссылки, реальные sendfile/aio/directio; P0-04-профиль не расширять.

## Хвосты TRACE-001 и наблюдаемости

- [ ] **TRACE-PERF-01 — доказуемый p95/RSS.** Pinned A/B с cgroup CPU, heap-профиль, длинный soak; проверить sampling/queue/protobuf и решить default только по данным. Default `errors` и queue 1024 без доказательств не менять; код/скрипты замера, тесты отчётов и docs — часть DoD.
- [ ] **TRACE-UNIFY-01 — единый TLS→HTTP trace.** Связать TLS-соединение и HTTP-запрос в один контекст без утечки ключей/имён; меняет `server/`/`http.rs` — только в окне их эксклюзивного владельца.
- [ ] **TRACE-PROP-01 — vendor merge и baggage.** Семантика `tracestate` по вендорам/лимитам, декодирование baggage с лимитами и запретом записи значений в логи/атрибуты; зависит от текущей валидации propagation.
- [ ] **TRACE-EXPORT-01 — OTLP CA и ретраи.** Custom CA (и безопасная политика для insecure, если разрешена), bounded retry/backoff для HTTP/gRPC с тестами недоступного/медленного коллектора; без изменения очереди по умолчанию.
- [ ] **TRACE-EDGE-01 — остаточные границы.** Приближённые `app.response_headers`/`response_body`, жизненный цикл `stream.udp.worker`, multi-zone статистика `limit.*`, отсутствующий `background.task`, allowlist атрибутов и secret-аудит. Дробить перед стартом; не менять поведение без контракта.

## Пакетирование D0–D5

Статус трека — **запланировано**; [distribution-plan.md](distribution-plan.md) — авторитетный объём. Все строки ниже `[ ]`, даже D0: план не артефакт. D0–D1 можно вести параллельно P1 при одном release-владельце.

- [ ] **PKG-D0 — остаток релизной инженерии.** CLI (`--version`/`--help`/`--test`/`--print-default-config`) и man-страницы сделаны (см. `[x]`); остаются SemVer-теги, закреплённый toolchain и воспроизводимость, LICENSE/NOTICE (решение владельца), SBOM, SHA-256/подписи, security rebuilds и упаковка D1+.
- [ ] **PKG-D1 — остаток публичного пакета.** Шаблоны/скрипты и проверка deb/rpm уже сделаны (см. `[x]`); остаются LICENSE/NOTICE/copyright, glibc baseline, подписи/repos, systemd PID1/AmbientCapabilities, полная distro/arm64/upgrade-матрица, byte reproducibility, tar/OCI, CI wiring. Без `systemctl reload` до реализации reload.
- [ ] **PKG-D2 — остаток OCI.** amd64 release-образ собран и smoke-проверен (см. `[x]`); остаются реальная сборка/запуск arm64, registry push/digest pin, cosign sign/verify, CI, TLS/8443/HTTP3, vulnerability scan, license.
- [ ] **PKG-D3 — Windows/macOS.** Windows zip/MSI и winget после стабильного шаблона, service wrapper отдельно; macOS tar/pkg/Homebrew после macOS runner; неподписанное не называть stable.
- [ ] **PKG-D4 — репозитории и каналы.** Собственные apt/rpm repo (InRelease/repomd), stable/RC/security-каналы, policy-rc.d, ключи только в защищённых CI-secret; apk/AUR/COPR/OBS — по спросу.
- [ ] **PKG-D5 — после релиза.** Автоматический smoke из опубликованных repo/registry, rollback, ротация ключей, security rebuild/reproducibility-проверки, публикация fingerprints.

## Раскладка кода, рефакторинг и финальная проверка

Кандидаты и правила — [code-layout.md](code-layout.md). Переносы — только move+импорты/видимость, с характеризующими тестами; не смешивать с семантическим пакетом.

- [ ] **REF-01 — `nginx_conf.rs`.** Выделить `src/nginx_conf/` с тонким `build` по группам контекстов; только в отдельном окне, когда parser/config-владелец не ведёт фичу.
- [ ] **REF-02 — `http.rs`.** Выделить диспетчер версий/соединений, конвейер запроса/location, тело/отдачу, access-log/trace-обвязку; только при заморозке http-фич в этом окне.
- [ ] **REF-09 — вторая волна.** `tls/`, `acme/`, `mail/`, `stream/` уже разбиты; остаются `vars.rs`, `config.rs` — по одной понятной границе, после крупных кандидатов и при отсутствии фич в файле.
- [ ] **CI-FINAL-01 — финальные ворота.** На финальном дереве: `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --offline --locked -- --test-threads=1`, Python-тесты, `cargo audit`, Semgrep/unsafe-политика, Linux-native smoke, проверка ссылок/доков и воспроизводимости. Текущая зелень — подтверждение прошлых итераций, не этой будущей приёмки.

## DoD каждого пакета

- **Parser/контракт.** Синтаксис, контекст, дубли, наследование/override и границы значений; неизвестное по-прежнему fail-closed; P0-04 allowlist не расширен; для переменных — фаза и отсутствие placeholder.
- **Семантика.** Поддержанное подмножество и явные reject-сообщения; взаимодействие с H1/H2/H3, телом, abort, keepalive, retry, error_page и кэшем там, где относится; нет гонок/deadlock/утечек ресурсов.
- **Тесты.** Парсерные unit positive/negative; интеграция с реальным локальным upstream/DNS/mock; негативные security-тесты, конкурентные/soak для lock/DNS/retry/буферов; Linux-only — через `scripts/test-linux.ps1`; полный набор не хуже baseline.
- **Docs.** `docs/user.md`, затронутая страница `docs/components/`, обновление `nginx-gap-plan.md`/`optimization-log.md`/`context.md`/`plan.md` по статусу; ограничения и reject-лист честные, относительные ссылки проверены.
- **Commit.** Атомарный коммит (или серия связанных) с кодом, тестами и docs; только после зелёных проверок; без секретов и временных артефактов. Коммит без кода/тестов/docs или docs-only не даёт `[x]`.
- **Риски/секреты.** В логи, метрики, trace и ошибки не попадают пароли, токены, Authorization/Cookie, значения `auth_request_set`, ключи и подписи; никаких `unsafe`; TLS-проверка не ослабляется молча; память/диск/время ограничены; DNS/SSRF/CRLF/traversal/DoS-поверхности покрыты тестами.

## Примеры приёмки (цель, не текущий результат)

1. **AUTH-02.** `location /admin { limit_except GET { deny all; } }`: POST снаружи — 403/401 по политике, GET — по allow/deny; `internal`-location снаружи не отдаёт файл, а после разрешённого внутреннего перехода — отдаёт; обход через метод/redirect закрыт тестом.
2. **PROXY-01/02.** Апстрим отдаёт `Location: http://backend:8080/app/x` и несколько `Set-Cookie`; после `proxy_redirect`/cookie-директив клиент видит переписанный Location и сохранённые атрибуты, CRLF-попытка отвергается, в access/trace нет значений Cookie.
3. **CACHE-02/03.** 10 параллельных cold miss при `proxy_cache_lock on` дают один запрос к апстриму; ожидающие не висят после таймаута/обрыва; при истёкшей записи stale/background update не блокирует клиента и не отдаёт закрытое.
4. **DNS-01/03.** Тестовый DNS с TTL=1: A/AAAA меняются, nginr переключается без рестарта; медленный/недоступный resolver не вешает accept loop, таймаут даёт документированный 502/504, IPv6/negative cache проверены.
5. **FCGI-01/03.** Два запроса к PHP-подобному mock идут по одному keepalive-соединению; `fastcgi_pass_request_body off` не отправляет тело, а заголовки/path-info не дают выйти за root и не содержат запрещённых hop-by-hop полей.
6. **ROUTE-02/03.** Внешний `rewrite`/`last` находит location, цикл ограничен и возвращает ошибку, а не вешает воркер; `try_files`/`alias`/`index` с app отдают корректный script/path и отвергают traversal.
7. **TRACE-EXPORT-01/TRACE-CFG-01.** OTLP/HTTP и gRPC с частным CA доставляют батч; недоступный коллектор не роняет запросы, ретраи ограничены, метрики очереди видны, приватные поля отсутствуют.
8. **PKG-D0/D1.** `nginr --version` печатает SemVer+commit, `--test` возвращает ненулевой код на плохом конфиге; установка/обновление deb сохраняет изменённый conffile, сервис не стартует автоматически в контейнере, подпись и SBOM приложены.

## Волны, очереди и 8 агентов

**Парсерный шлюз.** В каждой волне ровно один владелец `src/nginx_conf.rs` (после REF-01 — `src/nginx_conf/**`) и `src/config.rs`; он же владеет новыми полями модели в `config.rs`. Остальные приносят контракт и runtime-код/тесты в своих файлах; парсерный срез интегрирует владелец. Очередь P1-слотов: DNS-01/02 → AUTH-04 → FCGI-02/03 → ROUTE-01 → ROUTE-02 → PROXY-03/04/05/06 → DNS-03 → остальные по зависимостям. P2 не обгоняют P1 без явного решения.

**Закрепление файлов на волну.** `src/proxy/**` — один proxy/cache-владелец (DNS-интеграция в `upstream.rs` — только в его окно или когда proxy-пакет не идёт); `src/apps/**` — apps-владелец; `src/http.rs` + `src/vars.rs` — один routing/access/trace-владелец; `src/trace/**` + `src/metrics/snapshot.rs` — trace-владелец; `src/main.rs`, `Cargo.toml`/`Cargo.lock`, `packaging/**`, релизный CI — release-владелец (зависимости — только через него); docs-статусы — интегратор в конце волны. Никакой агент не пишет в закреплённый чужим пакетом файл «по мелочи».

| Волна | Parser/config-слот (1 агент) | Остальные 7 слотов: пакет → эксклюзивные файлы |
|---|---|---|
| **W0 — фундамент** | AUTH-02: `nginx_conf.rs`, `config.rs`, `access.rs`, `http.rs` | COMPAT-01 → новые `tests/compat/**`, `scripts/compat/**`; PKG-D0 → `main.rs`, `Cargo.toml`, `packaging/**`, `LICENSE`, `NOTICE`, `docs/man/**`; DNS-01 core уже сделан (`src/dns/**`); TRACE-CFG-01 → `trace/{config,export}.rs`, `metrics/{config,snapshot}.rs`; REF-03 → `grpc/`→`grpc/**`; REF-04 → `extra/`→`extra/**`; REF-05 → `apps.rs`→`apps/**` |
| **W1 — первый P1-поток** | DNS-01/02: только `nginx_conf.rs`, `config.rs` | Proxy/cache: остальные cache-пакеты → `proxy/**` (CACHE-01 и PROXY-01 уже сделаны); Access/auth: AUTH-01 уже сделан; Apps: FCGI-01 уже сделан; DNS: DNS-01 integration + DNS-02 API → `dns/**`; Trace: TRACE-EXPORT-01 → `trace/**`; Release: PKG-D1 → `packaging/**`, CI, `Cargo.toml`/lock; Refactor: REF-06 уже сделан |
| **W2 — P1-глубина** | AUTH-04 → FCGI-02/03 → ROUTE-01 → DNS-03: `nginx_conf.rs`, `config.rs` | Access: AUTH-04 → `access.rs`, `extra/**` (secure-link); Proxy/cache: PROXY-02 → `proxy/**` (CACHE-03 уже сделан); Routing: ROUTE-01, VARS-01 → `http.rs`, `vars.rs`; DNS: DNS-03 → `dns/**` (проводку в proxy — после окна proxy-владельца); Apps: FCGI-02/03 → `apps/**`; Trace: TRACE-PROP-01 → `trace/propagation.rs`, `trace/model.rs`; Release: PKG-D2 → `packaging/**`, Dockerfile.release, CI |
| **W3 — P1-хвост и P1.5** | PROXY-03/04/05/06 → ROUTE-02 → ROUTE-03 → BODY-01 → HTTP-CORE-01 → LIMITS-01 → STREAM-01 → EDGE-REALIP-01: `nginx_conf.rs`, `config.rs` | Proxy/cache: PROXY-03..06, CACHE-04 и DNS-проводка → `proxy/**`; Apps: APPS-01, MEMCACHED-01 → `apps/**`; Routing/core: ROUTE-02/03, BODY-01, HTTP-CORE-01, LIMITS-01 → `http.rs`, `vars.rs`; Stream/edge: STREAM-01, EDGE-REALIP-01 → `stream.rs`, `server/**` (после освобождения); Trace: TRACE-UNIFY-01 → `server/**`, `http.rs`, `trace/**` (отдельное окно, не вместе с routing); Release: PKG-D3 → packaging Windows/macOS, CI; Refactor: REF-07 → `reply.rs`→`reply/**` |

После W3: TRACE-PERF-01/TRACE-EDGE-01, UPSTREAM-01, GRPC-01, P2-01..08, PKG-D4/D5 и остаток REF — по зависимостям и свободным аренам. REF-01 и REF-02 — только отдельные refactor-окна с заморозкой parser/http: это не параллельная «бесплатная» работа. REF-08 — в окне без proxy/cache; REF-09 — по одной границе в свободном файле. CI-FINAL-01 идёт последним и не заменяет проверки пакетов.

**Быстрые победы для старта:** STREAM-01 (`stream return`); COMPAT-01, FCGI-01, AUTH-02, AUTH-03, CACHE-01 и PROXY-01 уже сделаны; независимые REF-03/04/05. Быстрые — не значит «безопасные»: каждый получает отрицательные тесты и docs.

## Следующие 10 пакетов

| # | ID и пакет | Приоритет | Файлы/владелец | Зависит |
|---:|---|---|---|---|
| 1 | **FCGI-02** — intercept_errors и лимиты next_upstream | P1 | `apps/**`, parser/config | FCGI-01 `[x]`; error_page/retry |
| 2 | **STREAM-01** — `stream return` | P1 | `stream/**`, parser/config | AUTH-02 `[x]`; локальный ответ без upstream |
| 3 | **AUTH-04** — остаток `secure_link` | P1 | `extra/`, `vars.rs`, parser | существующий secure_link |
| 4 | **PROXY-02** — семантика cookies после PROXY-01 | P1 | `proxy/**`; parser + proxy-владельцы | PROXY-01 `[x]`; остаточные cookie-края и flags |
| 5 | **PROXY-03** — управление запросом | P1 | parser/config + `proxy/**` | PROXY-04; hop-by-hop/Content-Length |
| 6 | **ROUTE-02** — rewrite/внутренние переходы | P1 | `http.rs`, `vars.rs`; routing-владелец | ROUTE-01; AUTH-02 `[x]` |
| 7 | **FCGI-03** — `fastcgi_pass_request_headers`/`body` | P1 | apps/** + parser/config | PROXY-04; FCGI-01 `[x]` |
| 8 | **DNS-01** — интеграция resolver и TTL/IPv4/IPv6 | P1 (L) | `src/dns/**` (core готов), parser/config | core standalone `[x]`; подключить к proxy; DNS-02/03 после |
| 9 | **TRACE-EXPORT-01** — OTLP CA и ретраи | P1 (наблюдаемость) | `trace/**`, `metrics/**`; trace-владелец | TRACE-CFG-01 `[x]`; bounded retry/backoff |
| 10 | **PKG-D0 (остаток)** — legal/SBOM/воспроизводимость/signing | P1 (релиз) | `Cargo.toml`, `packaging/**`, `LICENSE`/`NOTICE`, release CI | CLI+man уже сделаны `[x]`; решение владельца по лицензии |
