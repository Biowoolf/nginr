# Обратный прокси

**План:** [этап 4](../../plan.md), [этап 10](../../plan.md)
**Тесты:** `src/proxy/`, `cargo test`

## Назначение

Передаёт запрос на `proxy_pass`: один адрес или группа `upstream`. К обычному апстриму ходит HTTP/1. Выбор сервера, повтор, кэш, зеркало и нарезка — здесь.

## Контракты

- `https://` работает для direct и `upstream`-группы (логический host/TLS-имя сохраняются); `$` в `proxy_pass` по-прежнему отвергается. `proxy_ssl_verify` по умолчанию on; поддерживаемые `proxy_ssl_*` и ограничения — в [user.md](../user.md).
- DNS-01/02/03: `proxy_pass http://host[:port][/uri]` без `$`: без `resolver` startup OS resolve всех A/AAAA (dedup, IPv4 первыми) в static `HostTarget`; с resolver — async `src/dns/` на каждый запрос, TTL/negative cache/singleflight, Timeout→504, NXDOMAIN/NODATA/SERVFAIL/format/transport→502, bounded `resolver_timeout`. RR-курсор на запрос сдвигает стартовый адрес; connect timeout/reset ротирует оставшиеся адреса по `*_next_upstream` (GET/HEAD/OPTIONS default); TLS `tls_host` остаётся hostname, пул учитывает addr; hostname не keepalive-пулится. Ограничения: `upstream server hostname` всегда startup OS (без TTL dynamic re-resolution), `proxy_pass` с `$` и hostname в gRPC/FastCGI и др. не поддержаны, CONNECT только startup addrs.
- PROXY-04: `src/proxy/buffer.rs` (protocol/mod/transport, `tests/buffering.rs`): `proxy_buffering`/`proxy_request_buffering` default on, `proxy_buffer_size`4k, `proxy_buffers`8 4k, `proxy_busy_buffers_size` default 2*max(size,buffers.size), `proxy_max_temp_file_size`1024m, `proxy_temp_file_write_size` 2*max, `proxy_temp_path` levels1 2; http/server/location inherit/override/duplicates, merged validation buffers>=2/temp_write>=size/max_temp0 or>=size. Removed from COMPAT_HINTS (now 9; gzip_buffers stays), rejected proxy-buffering fixture removed. Request on reads full body before upstream connect/cache lookup; memory buffers*size → temp; client_max_body_size incl chunked over→413/temp cleanup; replay memory/file for next_upstream error/timeout/invalid/status/non_idempotent and nonempty POST; chunked→Content-Length; HTTP1.0 forced. Off streams CL/chunked (chunked HTTP1.1), early bytes upstream, abort closes upstream, no replay after consumed body; connect failure before send may retry. Response on withholds small until complete; starts delivery at received>=busy_buffers_size/completion/memory-full-if-temp-disabled; memory bounded buffers*size; overflow cyclic temp up to max_temp; max_temp0 no disk+backpressure; cleanup abort/error/end (4MiB/max1m test). Off direct streaming early bytes + cache store disabled (hit preserved); 101 Upgrade streaming; slice streaming; gRPC/apps/CONNECT unchanged. Limits: busy scheduler approximate; headers hyper parser; request temp not limited by max_temp (client_max_body_size), client_body_temp_path/client_body_buffer_size unimplemented; max_temp<memory no spill → backpressure; request temp error500/response abort; random16B create_new/canonical base/symlink check/mode0600 Unix, TOCTOU trusted-admin caveat; cache store separate/max_temp not applied; temp logs cleaned.
- PROXY-01: `src/proxy/rewrite.rs` до кэша переписывает `Location`/`Refresh` (`proxy_redirect`) и `Domain`/`Path`/флаги в `Set-Cookie` (`proxy_cookie_domain`/`path`/`flags`); правила наследуются/переопределяются, regex без capture-replacement, значения `Set-Cookie` не логируются.
- В группе один способ выбора. Липкая кука перекрывает его, пока её сервер жив. `sticky route` и `sticky learn` не принимаются.
- Повтор на другом сервере — для GET, HEAD и OPTIONS, плюс методы из `proxy_next_upstream`, если назван `non_idempotent`.
- Обрыв соединения — 502. Таймаут — 504.
- Сокет к апстриму с `TCP_NODELAY`. Без `keepalive` он закрывается после ответа. Повторное использование — только при `keepalive` в `upstream`.
- Служебные заголовки соединения снимаются в обе стороны. На ответе 101 `Upgrade` сохраняется.
- Кэш пишет файлы с именем-хэшем в свой каталог и не растёт выше `max_size`.
- CACHE-02: `proxy_cache_lock on|off` (default off), `proxy_cache_lock_timeout`/`_age` (default 5s) — http/server/location, inheritance/override, дубли ошибка. Lock только на cold miss и запросе с правом заполнения (min_uses); bypass skip read/lock/save, no_cache не skip read/lock, но не сохраняет и отпускает на заголовках; timeout → upstream без save (MISS), запись до timeout → HIT; после age возможен takeover; RAII до заголовков/StoreBody, ошибки/отмена/обрыв освобождают; slow streaming client держит lock дольше nginx-buffered. Детали — [user.md](../user.md#proxy_cache_lock).
- Зеркало не задерживает ответ клиенту. Свой `mirror` у цели копии не выполняется.
- `slice` режет только GET и пишет куски по мере прихода. Внутренний запрос диапазона снова не режется.

## Зависимости

hyper HTTP/1, `vars` для ключа кэша, группы из конфига.

## Журнал

Тело, ключ кэша и `Set-Cookie` не пишутся.
