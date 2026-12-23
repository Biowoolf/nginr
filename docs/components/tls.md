# TLS

Руководство: [user.md](../user.md). Директивы: [directives/tls.md](../directives/tls.md). Пример HTTPS: раздел «Пример: HTTPS» в [user.md](../user.md).

## Назначение

Собирает серверный и клиентский TLS на rustls. Сертификат берётся из файла или из слотов, которые заполняет ACME. Минимальная версия — TLS 1.2.

## Поведение

`ssl_protocols` принимает только TLSv1.2 и TLSv1.3. Ниже 1.2 конфигурация отвергается.

ALPN без HTTP/2 — только `http/1.1`. С HTTP/2 на этой двери — `h2` и `http/1.1`. Если на двери есть ACME TLS-ALPN-01, TCP дополнительно объявляет `acme-tls/1`.

Имя из SNI выбирает сертификат. Нет имени — запасной сертификат двери. Пока открыта проверка TLS-ALPN-01, ClientHello с этим SNI и ALPN `acme-tls/1` получает сертификат проверки.

`ssl_verify_client on` требует сертификат. `optional` пускает без сертификата и отклоняет предъявленный невалидный. `ssl_client_certificate`, `ssl_trusted_certificate` и `ssl_crl` задают корни и список отзыва.

Принимаются `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_ecdh_curve`, `ssl_session_cache`, `ssl_session_timeout` и `ssl_session_tickets`. `ssl_dhparam`, `ssl_verify_depth` и `ssl_password_file` не принимаются. При reload кэш сессий и ticketer сохраняются, если байты сертификата двери и политика `ssl_session_*` не менялись. Смена сертификата сбрасывает старые TLS-сессии этой двери.

`ssl_stapling on` без файла запрашивает OCSP по AIA или по `ssl_stapling_responder`. `ssl_stapling_file` важнее сети. `ssl_stapling_verify on` ставит staple только после проверки ответа, включая подпись издателя и цепочку. Провал оставляет staple пустым и не мешает HTTPS.

`ssl_ocsp on|leaf` после проверки клиентской цепочки запрашивает OCSP клиента. Ответ принимается только после проверки подписи издателя и цепочки. Сетевой запрос не блокирует асинхронное рукопожатие. Провал закрывает рукопожатие. `ssl_ocsp_cache shared` хранит уже проверенный ответ в зоне процесса.

Те же директивы stapling и OCSP принимаются в `stream`. В `mail` `ssl_stapling` и `ssl_ocsp` не принимаются.

Клиентский TLS к апстриму используют `proxy_ssl_*`, `grpc_ssl_*` и почтовый `proxy_ssl`. По умолчанию сертификат апстрима проверяется.

Провайдер криптографии — `ring`.

## Журнал

Срыв рукопожатия может попасть в журнал на уровне debug.
