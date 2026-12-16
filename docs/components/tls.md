# TLS

**План:** [этап 5](../../plan.md)
**Тесты:** `src/tls/`, `cargo test`

## Назначение

Собирает серверный rustls: сертификат из файла или пустые слоты, которые позже заполняет ACME. Минимальная версия — TLS 1.2.

## Контракты

- `ssl_protocols` принимает только TLSv1.2 и TLSv1.3. Ниже 1.2 конфиг отвергает.
- ALPN без HTTP/2 — только `http/1.1`. С HTTP/2 на этой двери — `h2` и `http/1.1`.
- Имя из SNI выбирает сертификат. Нет имени — запасной сертификат двери.
- `ssl_verify_client on|off|optional`: `on` требует сертификат, `optional` пускает без сертификата, но отклоняет предъявленный невалидный/чужой/истёкший/отозванный; `optional_no_ca` reject. Verifier общий для TCP TLS и QUIC/HTTP3.
- Поддержаны `ssl_trusted_certificate` (объединяет корни с `ssl_client_certificate`), `ssl_crl` (PEM/DER ≤1 МиБ, `with_crls` + expiry), `ssl_ciphers` (6 точных TLS1.2 имён), `ssl_prefer_server_ciphers`, `ssl_ecdh_curve`, `ssl_session_cache/timeout/tickets` в объёме [user.md](../user.md); `ssl_dhparam`, `ssl_verify_depth`, `ssl_session_ticket_key`, OCSP и OpenSSL-выражения отвергаются.
- Провайдер — `ring`. На этой машине `aws-lc` не собирается, предупреждение о постквантовых группах погашено точечно.

GRPC-01 TLS client: shared `tls::client::build_client_config` for proxy+gRPC. gRPC adds `grpc_ssl_certificate`/`_key` mTLS, `grpc_ssl_crl` WebPkiServerVerifier with_crls fail-closed expiry PEM/DER, `grpc_ssl_ciphers` exact TLS1.2 rustls allowlist only (unknown/OpenSSL selectors reject, DHE shim WARN), `grpc_ssl_verify on|off` default on/off NoCertificateVerification+warning (trusted/crl with off reject), `grpc_ssl_session_reuse on|off`, `grpc_ssl_name` variables per request, `grpc_ssl_server_name` enable_sni; default TLS name host from grpc_pass; `grpc_ssl_verify_depth`/password_file explicit reject (rustls depth/encrypted keys unsupported); vars in cert/key/trusted/crl paths reject. +12 tests include mTLS/verify off/SNI/dynamic name/CRL/cipher/session.

## Зависимости

rustls, rustls-pemfile. Сеть слушает `server`.

## Журнал

Ключ и сертификат в журнал не пишутся. Срыв рукопожатия пишет `server`.
