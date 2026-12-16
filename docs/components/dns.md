# DNS и динамические upstream

**План:** [plan.md](../../plan.md).
**Тесты:** `src/dns/`, `src/proxy/tests/dns.rs`, `src/apps/tests.rs`.

## Назначение

DNS-ядро и интеграция с именами upstream: `proxy_pass http://host` без `$` и, с DNS-03-R, `server host:port ... resolve` в `upstream`. Обычный static-host без `resolve` по-прежнему разрешается ОС при старте.

## Контракты

- DNS-01/02/03 (supported scope): `resolver address... [valid=time] [ipv6=on|off] [ipv4=on|off]` и `resolver_timeout` в http/server/location; TTL/negative cache/singleflight; IPv4/IPv6; ошибки Timeout/NxDomain/NoData/ServFail/Rcode/Format/InvalidName/NoNameservers/CnameLimit/Io. Stream upstream `resolver`/`resolver_timeout` reject.
- **DNS-03-R:** parser `resolver` в http `upstream` переиспользует `parse_resolver`; дубликаты/invalid/both-family-off/`status_zone` reject как в http. Upstream-local resolver — собственный `Resolver`; без local наследует http-level resolver (nginx 1.27.3). Upstream `resolver_timeout` override timeout (новый Resolver clone config, если inherited; shared `Arc`, если local same). `server host:port ... resolve`: hostname slot не резолвится ОС при старте; numeric IP + `resolve` остаётся static; без `resolve` hostname всё ещё startup OS даже при resolver; `resolve` без available resolver — config error. `weight`/`max_fails`/`fail_timeout`/`backup`/`down`/`route` сохранены.
- Runtime `Peer` slot — `DynamicPeer {host,port,resolver,Mutex<last-known sorted addrs+cursor>}`. Before request HTTP `drive_inner` и apps `forward` при `has_dynamic` обновляют async DNS core (boxed future, timeout); TTL/negative/singleflight. При любой ошибке refresh last-known сохраняется — осознанное отличие от nginx 1.27.3, удаляющего peers на NXDOMAIN (robustness documented). Upstream error: 504 Timeout / 502 иначе только если нет live addresses; первый resolve failure не имеет static fallback.
- Обновление адресов удаляет health entries для removed addr. Selection weight/hash/least — per slot; внутри dynamic slot адреса rotate cursor; `tried=(slot,actual addr)`, поэтому `next_upstream` покрывает все адреса; passive health per `(slot,addr)` nginx-like; single-primary exemption не применяется к dynamic slots; sticky/consistent hash identity dynamic = `host:port` stable. Keepalive pool key actual `SocketAddr`: old idle к removed addr не выбирается, новый addr имеет свой key. TLS/SNI/Host без изменений.
- Apps FastCGI/SCGI/uWSGI/memcached через upstream group получают per-request `live_addrs` после refresh; `fastcgi_pool_group` `has_addr(actual)`; app params неизменны.
- **Limits:** lazy refresh per request, не background; last-known on ANY error incl NXDOMAIN/NODATA; `zone` не реализован, `resolve` принят без zone (nginx OSS требует shared memory — известное отклонение); нет `service=`/SRV; apps multiple A в одном dynamic slot — ordered failover без weighted rotation; dynamic upstream не подключён к `grpc_pass`/stream (gRPC остаётся config-time `live_addrs`).
- +12 tests DNS-03-R (864→876; proxy218→227; apps80→81): 2 parser; 9 proxy (TTL address change no restart, 2A rotation, per-address failover `.1` refused/`.2` live, TTL-expired timeout/NXDOMAIN last-known, first fail 504/502, singleflight 8→1 query, `ipv4=off` IPv6/502, keepalive old addr not reused/new pooled, static no-resolve startup OS no DNS query); 1 apps FastCGI mock two loopback fake UDP DNS TTL1 → new addr.

## Зависимости

`src/dns/**` (Resolver/ResolverConfig), `src/proxy/upstream.rs` (`DynamicPeer`), `src/proxy/mod.rs`, `src/apps/mod.rs`/`transport.rs`, parser/config. Ограничения и остальные открытые пункты — [proxy.md](proxy.md), [apps.md](apps.md), [nginx-gap-plan.md](../nginx-gap-plan.md).
