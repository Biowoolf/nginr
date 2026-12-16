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

## Зависимости

hyper HTTP/2, rustls, заголовки из `proxy`.

## Журнал

Тело и `Authorization` не пишутся.
