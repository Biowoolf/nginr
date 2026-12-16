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

P2-04a stream TLS slice (P2-04 remains open for stream map/set/geo/logs/bind/rates/half-close + mail TLS etc): stream server `listen ... ssl` TCP; cert list per addr SNI by server_name fallback default_server; after handshake SNI participates in server selection like ssl_preread; reuses HTTP SslDraft/apply_ssl/tls::build. stream/server inherit/override per directive ssl_*: ssl_certificate, ssl_certificate_key, ssl_protocols, ssl_verify_client on|off|optional, ssl_client_certificate, ssl_trusted_certificate, ssl_crl, ssl_ciphers, ssl_prefer_server_ciphers, ssl_ecdh_curve, ssl_session_cache, ssl_session_timeout, ssl_session_tickets, ssl_alpn, ssl_handshake_timeout default60s ms allowed. same-address shared TLS policy via same_value cert/key may differ by server. Handshake before routing/return/backend; error/timeout/plaintext closes no backend; return sends string after handshake then closes. ssl_password_file reject like HTTP; verify_client on|optional without trusted CA error; trusted/crl without verify error; paths static only. Reject listen ssl with udp/unix/proxy_protocol/ssl_preread; optional_no_ca/dhparam/verify_depth/OCSP/ssl_conf_command unsupported; cert reload not added. proxy_ssl on|off default off with certificate/key/crl/name/protocols/server_name/session_reuse/trusted_certificate/verify/ciphers/alpn. Reuses tls::build_client_profile/ClientTlsRequest; TlsClientOwner::Stream and alpn TlsRequest/ClientTlsRequest; HTTP/gRPC alpn None unchanged; shared session fingerprint includes ALPN. TLS handshake after TCP connect before app bytes; proxy_ssl_name default host from proxy_pass or upstream group name; SNI only server_name on. Upstream group each peer TLS; proxy_next_upstream handshake error tries next peer payload not sent. proxy_ssl_verify default ON follows secure HTTP proxy project convention (nginx default off), explicit off warning. Reject proxy_ssl_verify_depth/password_file/conf_command/certificate_cache/key_log; proxy_ssl on + proxy_pass unix or UDP listen reject. Stream proxy_pass still no arbitrary DNS names (literal IP/localhost/upstream group only) existing. +12 stream tests: TLS roundtrip, plaintext no backend, TLS return, SNI cert/server/fallback, mTLS on/optional/invalid CA/CRL, handshake timeout, proxy_ssl verify+SNI, wrong name/CA/verify off, mTLS+ALPN, alpn negotiated/none, parser defaults/inherit/dup/errors, peers retry failed handshake. old unready directive test proxy_ssl→proxy_download_rate. Last built image iter49.

## Зависимости

rustls, rustls-pemfile. Сеть слушает `server`.

## Журнал

Ключ и сертификат в журнал не пишутся. Срыв рукопожатия пишет `server`.
