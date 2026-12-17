# gRPC

**План:** [этап 11](../../plan.md)
**Тесты:** `src/grpc/`, `cargo test`

## Назначение

`grpc_pass` ведёт location на апстрим по HTTP/2. Кадры разбирает hyper. Обычный `proxy_pass` сюда не переключается.

## Контракты

- Адрес — `grpc://` или `grpcs://`, IP с портом или имя уже объявленного `upstream`. Переменная в адресе не принимается.
- У location один путь: файлы, `proxy_pass` или `grpc_pass`; GRPC-01 `grpc_pass` location can have files/error_page (intercept_errors).
- Если клиент не прислал Content-Type, ставится `application/grpc`. Тело идёт потоком. Слишком большой `Content-Length` отвергается до соединения.
- `Host` клиента на апстрим не копируется: в запросе адрес апстрима, тот же, что в `:authority`. Иначе строгий HTTP/2 отвечает ошибкой протокола, а клиент видит 502.
- На клиенте HTTP/2 трейлер `grpc-status` уходит дальше. На HTTP/1.1 достаточно тела.
- Апстрим принял соединение и сразу оборвал его — 502. Таймаут соединения или чтения — 504.
- Следующий сервер берётся, пока нет ответа и тело ещё не ушло. После начала ответа повтора нет.
- `grpcs://` проверяет сертификат по умолчанию; GRPC-01 `grpc_ssl_verify off` разрешён с NoCertificateVerification + warning (trusted/crl with off reject). TLS ниже 1.2 не принимается.

GRPC-01: `grpc_bind` static literal/off via ProxyBind/connect_upstream; `grpc_socket_keepalive on|off` SO_KEEPALIVE; http/server/location inherit/override/duplicate. `grpc_intercept_errors` default off: effective error_page root/alias/server as proxy; HTTP status>=300 with error_page replaces grpc response incl headers/body/trailers dropped; 401 keeps WWW-Authenticate; off/no error_page unchanged; grpc_pass locations can have files/error_page. `grpc_hide_header`/`grpc_pass_header`: defaults Date,Server,X-Accel-Expires/Redirect/Limit-Rate/Buffering/Charset (no X-Pad); merge defaults+explicit hide, pass stronger removes; grpc trailers as-is/hide affects response headers only. `grpc_ignore_headers` full9-name upstream mask, repeats OR/first local replaces inherited; stored but runtime effect none because X-Accel-Redirect/Charset not processed by any upstream in nginr (limitation). `grpc_set_header` full vars/templates after access via Grpc::resolve_request; legacy HeaderVal kept.
TLS shared `tls::client::build_client_config` proxy+gRPC: `grpc_ssl_certificate`/`_key` mTLS; `grpc_ssl_crl` WebPkiServerVerifier with_crls fail-closed expiry PEM/DER; `grpc_ssl_ciphers` exact TLS1.2 rustls allowlist only, unknown/OpenSSL selectors reject, DHE shim WARN; `grpc_ssl_verify on|off` default on, off NoCertificateVerification+warning, trusted/crl with off reject; `grpc_ssl_session_reuse on|off`; `grpc_ssl_name` variables per request; `grpc_ssl_server_name` enable_sni; default TLS name host from grpc_pass as nginx; `grpc_ssl_verify_depth`/password_file explicit reject (rustls depth unsupported/encrypted keys unread); vars in cert/key/trusted/crl paths reject like proxy. +12 tests parser defaults/inherit/override/duplicates/invalid, bind source127.0.0.2/SO_KEEPALIVE, intercept on/off/no-match/error_page, default hide/hide/pass, set_header vars, mTLS client cert, verify off, SNI off, dynamic ssl_name, CRL revoked, cipher enforcement, session_reuse, default ssl_name from grpc_pass.

P2-04a stream TLS slice (P2-04 remains open for stream map/set/geo/logs/bind/rates/half-close + mail TLS etc): stream server `listen ... ssl` TCP; cert list per addr SNI by server_name fallback default_server; after handshake SNI participates in server selection like ssl_preread; reuses HTTP SslDraft/apply_ssl/tls::build. stream/server inherit/override per directive ssl_*: ssl_certificate, ssl_certificate_key, ssl_protocols, ssl_verify_client on|off|optional, ssl_client_certificate, ssl_trusted_certificate, ssl_crl, ssl_ciphers, ssl_prefer_server_ciphers, ssl_ecdh_curve, ssl_session_cache, ssl_session_timeout, ssl_session_tickets, ssl_alpn, ssl_handshake_timeout default60s ms allowed. same-address shared TLS policy via same_value cert/key may differ by server. Handshake before routing/return/backend; error/timeout/plaintext closes no backend; return sends string after handshake then closes. ssl_password_file reject like HTTP; verify_client on|optional without trusted CA error; trusted/crl without verify error; paths static only. Reject listen ssl with udp/unix/proxy_protocol/ssl_preread; optional_no_ca/dhparam/verify_depth/OCSP/ssl_conf_command unsupported; cert reload not added. proxy_ssl on|off default off with certificate/key/crl/name/protocols/server_name/session_reuse/trusted_certificate/verify/ciphers/alpn. Reuses tls::build_client_profile/ClientTlsRequest; TlsClientOwner::Stream and alpn TlsRequest/ClientTlsRequest; HTTP/gRPC alpn None unchanged; shared session fingerprint includes ALPN. TLS handshake after TCP connect before app bytes; proxy_ssl_name default host from proxy_pass or upstream group name; SNI only server_name on. Upstream group each peer TLS; proxy_next_upstream handshake error tries next peer payload not sent. proxy_ssl_verify default ON follows secure HTTP proxy project convention (nginx default off), explicit off warning. Reject proxy_ssl_verify_depth/password_file/conf_command/certificate_cache/key_log; proxy_ssl on + proxy_pass unix or UDP listen reject. Stream proxy_pass still no arbitrary DNS names (literal IP/localhost/upstream group only) existing. +12 stream tests: TLS roundtrip, plaintext no backend, TLS return, SNI cert/server/fallback, mTLS on/optional/invalid CA/CRL, handshake timeout, proxy_ssl verify+SNI, wrong name/CA/verify off, mTLS+ALPN, alpn negotiated/none, parser defaults/inherit/dup/errors, peers retry failed handshake. old unready directive test proxy_ssl→proxy_download_rate. Last built image iter54.

P2-06 OTel parity (2026-12-17; P2-06 remains open for прочие parts): outgoing gRPC metadata (`resolved.headers`) получают W3C `traceparent`/`tracestate` injection по `otel_trace_context`; mirrors не инжектируются. OTLP/gRPC exporter (`src/otel/grpc.rs` + `export.rs`) использует путь `/opentelemetry.proto.collector.trace.v1.TraceService/Export`, gRPC framing/metadata, TLS с ALPN h2 и custom CA через reuse `trace/transport::post_grpc_export`; собственный bounded worker, batch/interval, timeout 2s, shutdown ≤2s, no retry, stats `otel::stats()`; OTel metrics также в JSON `/metrics` (`otel`) и Prometheus `nginr_otel_*_total` (always present zero when disabled; same snapshot; cumulative atomics survive shutdown, reset only successful init with exporter). Sensitive sources rejected в `otel_span_name`/`otel_span_attr`; standard attrs обновляются на `AccessBody::finish`.

## Зависимости

hyper HTTP/2, rustls, заголовки из `proxy`.

## Журнал

Тело и `Authorization` не пишутся.
