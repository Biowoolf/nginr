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

## Зависимости

rustls, rustls-pemfile. Сеть слушает `server`.

## Журнал

Ключ и сертификат в журнал не пишутся. Срыв рукопожатия пишет `server`.
