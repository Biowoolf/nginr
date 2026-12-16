# Приём соединений

**План:** [этап 1](../../plan.md), [этап 9](../../plan.md)
**Тесты:** `src/server/`, `cargo test`

## Назначение

Слушает все адреса конфига. Новый сокет берётся только пока число соединений ниже `worker_connections`. Дольше `worker_shutdown_timeout` открытый сокет после сигнала не живёт. Каталог разбит на `mod`/`serve`/`listener`/`tcp`/`quic`/`background`/`dispatch`/`shutdown`/`tests`; API сохранён.

## Контракты

- Вход: `Config` и сигнал остановки (`Ctrl+C`, на Unix ещё `SIGTERM`).
- На принятом TCP включён `TCP_NODELAY` до рукопожатия TLS и до разбора HTTP.
- Выход: для каждого HTTP-сокета вызов HTTP. Сокет блока `stream` уходит в поток, сокет блока `mail` — в почту. Оба не разбираются как запрос HTTP. `local_addr` — первый адрес HTTP, иначе адрес потока, иначе адрес почты. `local_addrs` — тот же набор.
- TLS: рукопожатие укладывается в таймаут чтения. Срыв рукопожатия закрывает этот сокет и процесс не роняет.
- HTTP/2 включён на двери отдельно. На TLS выбор по ALPN. На открытом `listen http2` первые 24 байта — предикат `PRI * HTTP/2.0`, и эти байты снова читаются.
- HTTP/3: UDP открывается только при `listen … quic`, `ssl` и явном `http3 on`. Без сертификата или без TLSv1.3 процесс не стартует. Рукопожатие, которое не уложилось в `quic_handshake_timeout`, закрывает эту UDP-сессию. TCP на том же адресе остаётся и отдаёт один `Alt-Svc`.

EDGE-REALIP-01: new src/server/proxy_protocol.rs — v1 TCP4/TCP6/UNKNOWN, v2 binary signature/version2/LOCAL|PROXY/AF_INET|INET6|UNIX|UNSPEC ports/address/TLV structural; v1<=107 bytes, total v2<=16KiB; read deadline config.read_timeout/client_header_timeout; missing/malformed/truncated/oversize/timeout closes without HTTP response/no fallback; leftover bytes via Prefixed H1/H2c. Strict unknown family/transport/TLV reject; TLV contents not interpreted/no $proxy_protocol_tlv_*; AF_UNSPEC only transport UNSPEC. HTTP listen ... proxy_protocol plain HTTP+H2c; ssl|quic|http3+proxy_protocol reject; Unix listen unavailable; same address repeated listen differing proxy_protocol config error; each Endpoint independent; Config.proxy_protocol first listener. +15 parser/resolver/v1/v2/fragment/pipeline/H2c/access_log/proxy/fastcgi/trusted/untrusted/timeout/missing tests.

P2-06a access_log options (P2-06 remains open for syslog/OTel/error_log params): `access_log path [format] [buffer=size] [gzip[=level]] [flush=time] [if=condition]` params any order after format. buffer bytes/k/m zero/negative/overflow/malformed reject. flush nginx durations incl ms/compound1h30m; flush without buffer reject. gzip default level1 explicit1..9 validated; gzip without buffer implicit64KiB. Duplicate params accepted last wins; unknown params/formats reject. if compiled existing log-known vars $status,$uri,$request_time,map/geo/auth-snapshot; unknown config error. syslog reject. Per-path shared LogFile buffering: same path/format multiple directives, same path buffered identical settings accepted conflicting buffer/flush/gzip rejected like nginx; buffer flush overflow/flush timer/explicit shutdown/Drop last handle; timers Tokio in async/plain thread outside runtime; shared writer mutex whole lines concurrent; gzip flushes complete gzip members concatenated valid; per-sink if LogSnapshot/AccessValues empty/exact "0" suppress independently else logs (00/yes log). Config::flush_access_logs wired graceful Server::serve shutdown after requests drain. File writes/compression synchronous per-path mutex (buffering avoids per-line IO no worker offload). Buffering per file path nginx shared open file, later buffered directive changes earlier sinks same path. No syslog/OTel/error_log params. +5 lib tests 923→928. Last built image iter49.

## Зависимости

`config`, `http`, `tls`. Разбор кадров остаётся в hyper.

## Журнал

Приём и срыв TLS пишутся на уровне debug. Тела запросов не пишутся.
