# Поток

**План:** [этап 15](../../plan.md)
**Тесты:** `src/stream/`. Сокет `unix:` гоняет [scripts/test-linux.ps1](../../scripts/test-linux.ps1) в Docker, не прогон Windows-хоста.

## Назначение

Корень `stream` отдельно от `http`. Сервер пересылает байты TCP или одну UDP-ассоциацию на `proxy_pass`. Запрос HTTP здесь не разбирается.

## Контракты

- Вход: `stream { server { listen адрес; proxy_pass адрес | имя; } }`. Имя ищется только в `upstream` этого блока `stream`.
- STREAM-01: `return value;` только в `stream { server { ... } }`, один аргумент; дубль `return` или `return`+`proxy_pass` в любом порядке — ошибка; upstream не нужен, вне stream server — reject. Шаблон `src/stream/reply.rs`: только six vars `$remote_addr`/`$remote_port`/`$server_addr`/`$server_port`/`$server_name`/`$ssl_preread_server_name` (incl `${}`), primary `server_name`, unknown HTTP vars/`$1`/broken `$` config error, bytewise UTF-8 per connection. TCP pipeline PROXY→ssl_preread→SNI select→allow/deny/limit_conn→local reply без upstream socket; write then shutdown FIN; empty sends0 closes; drains incoming ≤200ms; write timeout5s. `ssl_preread on` waits ClientHello selects SNI, plaintext no TLS termination. UDP return: per-datagram `send_to(peer)`, vars per peer, access/limit, empty sends no datagram. Модель `Virt.pass Option<Pass>`, `Virt.reply Option<ReturnText>`. Limits: only six vars; remote_addr/port transport peer not realip; unix server_addr/port empty/synthetic `127.0.0.1:0`; UDP no session state. +9 tests.
- TCP склеивается в обе стороны. Сессия не складывается в буфер. На принятом TCP и на TCP к апстриму включён `TCP_NODELAY`.
- `listen … udp`: один адрес клиента и один апстрим. Датаграмма больше 64 КиБ отбрасывается, а не сохраняется. `proxy_responses` и `proxy_requests` — «ещё не принимается».
- `proxy_connect_timeout` по умолчанию 60 с, `proxy_timeout` — 600 с. Заданное значение от 1 до 600 с. `proxy_protocol_timeout` по умолчанию 30 с, тот же потолок.
- Следующий сервер берётся, только если соединение ещё не установлено и `proxy_next_upstream` не `off`. После первого байта в любую сторону повтора нет. Апстрим, который принял соединение и закрыл его, заканчивает сессию. Таймаут соединения тоже. Кода HTTP нет.
- `ssl_preread on` читает SNI из ClientHello и возвращает эти байты в поток без расшифровки и без ключа. Совпавший `server_name` выбирает сервер. Нет SNI или нет совпадения — `default_server`. `ssl_preread off` байты не смотрит.
- `listen … proxy_protocol` принимает PROXY только версии 1 и только от адреса из `set_real_ip_from`. Чужой сосед, битый заголовок или версия 2 закрывают соединение. Заявленный адрес тогда не используется.
- `allow` и `deny` решаются через `access::rules_allow`. `limit_conn` берёт слот карты зон, а не буфер указанного размера. Отказ закрывает клиента до `proxy_pass`.
- `listen unix:путь` и `proxy_pass unix:путь` компилируются в этом дереве. Сам сокет — `cfg(unix)`. Проверка сокета — `scripts/test-linux.ps1`.
- `$` в `proxy_pass` не подставляется; P2-04a stream TLS implemented `listen ... ssl` TCP and `proxy_ssl on|off` + ssl_*/proxy_ssl_* contracts below; остальные stream map/set/geo/logs/bind/rates/half-close и mail TLS остаются P2-04 open.

P2-04a stream TLS slice (P2-04 remains open for stream map/set/geo/logs/bind/rates/half-close + mail TLS etc): stream server `listen ... ssl` TCP; cert list per addr SNI by server_name fallback default_server; after handshake SNI participates in server selection like ssl_preread; reuses HTTP SslDraft/apply_ssl/tls::build. stream/server inherit/override per directive ssl_*: ssl_certificate, ssl_certificate_key, ssl_protocols, ssl_verify_client on|off|optional, ssl_client_certificate, ssl_trusted_certificate, ssl_crl, ssl_ciphers, ssl_prefer_server_ciphers, ssl_ecdh_curve, ssl_session_cache, ssl_session_timeout, ssl_session_tickets, ssl_alpn, ssl_handshake_timeout default60s ms allowed. same-address shared TLS policy via same_value cert/key may differ by server. Handshake before routing/return/backend; error/timeout/plaintext closes no backend; return sends string after handshake then closes. ssl_password_file reject like HTTP; verify_client on|optional without trusted CA error; trusted/crl without verify error; paths static only. Reject listen ssl with udp/unix/proxy_protocol/ssl_preread; optional_no_ca/dhparam/verify_depth/OCSP/ssl_conf_command unsupported; cert reload not added. proxy_ssl on|off default off with certificate/key/crl/name/protocols/server_name/session_reuse/trusted_certificate/verify/ciphers/alpn. Reuses tls::build_client_profile/ClientTlsRequest; TlsClientOwner::Stream and alpn TlsRequest/ClientTlsRequest; HTTP/gRPC alpn None unchanged; shared session fingerprint includes ALPN. TLS handshake after TCP connect before app bytes; proxy_ssl_name default host from proxy_pass or upstream group name; SNI only server_name on. Upstream group each peer TLS; proxy_next_upstream handshake error tries next peer payload not sent. proxy_ssl_verify default ON follows secure HTTP proxy project convention (nginx default off), explicit off warning. Reject proxy_ssl_verify_depth/password_file/conf_command/certificate_cache/key_log; proxy_ssl on + proxy_pass unix or UDP listen reject. Stream proxy_pass still no arbitrary DNS names (literal IP/localhost/upstream group only) existing. +12 stream tests: TLS roundtrip, plaintext no backend, TLS return, SNI cert/server/fallback, mTLS on/optional/invalid CA/CRL, handshake timeout, proxy_ssl verify+SNI, wrong name/CA/verify off, mTLS+ALPN, alpn negotiated/none, parser defaults/inherit/dup/errors, peers retry failed handshake. old unready directive test proxy_ssl→proxy_download_rate. Last built image iter49.

## Зависимости

`access::rules_allow`, `access::client_ip`, `access::acquire_conn`. Склейка — `tokio::io::copy_bidirectional`.

## Журнал

Байты сессии, датаграммы и ClientHello в журнал не пишутся.
