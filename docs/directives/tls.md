# TLS

Справочник: [directives/README.md](README.md). Поведение: [components/tls.md](../components/tls.md).

Серверный TLS включается флагом `ssl` у `listen`. Нужны сертификат и ключ. Минимальная версия — TLS 1.2. Провайдер — `ring`.

Директивы ниже принимаются в `http` и `server`. В `stream` принимается тот же серверный набор, кроме `ssl_conf_command`. В `mail` нет stapling и OCSP.

## Сертификат и проверка клиента

| Директива | Параметры | Смысл |
|---|---|---|
| `ssl_certificate` | путь | сертификат |
| `ssl_certificate_key` | путь | ключ |
| `ssl_protocols` | `TLSv1.2` и/или `TLSv1.3` | версии; ниже 1.2 отвергается |
| `ssl_ciphers` | одно значение через `:` | точные TLS1.2-имена |
| `ssl_prefer_server_ciphers` | `on` \| `off` | предпочитать набор сервера |
| `ssl_ecdh_curve` | группы или `auto` | `X25519`, `prime256v1`/`P-256`, `secp384r1`/`P-384` |
| `ssl_verify_client` | `on` \| `off` \| `optional` | клиентский сертификат |
| `ssl_client_certificate` | путь | корни клиентских сертификатов |
| `ssl_trusted_certificate` | путь | доверенные корни |
| `ssl_crl` | путь | список отзыва |

`ssl_ciphers` не принимает выражения OpenSSL. Допустимы:

- `ECDHE-ECDSA-AES128-GCM-SHA256`
- `ECDHE-ECDSA-AES256-GCM-SHA384`
- `ECDHE-ECDSA-CHACHA20-POLY1305`
- `ECDHE-RSA-AES128-GCM-SHA256`
- `ECDHE-RSA-AES256-GCM-SHA384`
- `ECDHE-RSA-CHACHA20-POLY1305`

Имена DHE пропускаются с предупреждением. `ssl_verify_client optional_no_ca` есть в nginx, у нас пока нет.

## Сессии

| Директива | Параметры | Смысл |
|---|---|---|
| `ssl_session_cache` | `off` \| `none` \| `builtin` \| `builtin:N` \| `shared:имя:размер` | кэш сессий; `builtin` без N — 20480 |
| `ssl_session_timeout` | время | срок сессии, от 1 с до 30 дней; по умолчанию 300 с |
| `ssl_session_tickets` | `on` \| `off` | билеты сессии |

При reload кэш и ticketer сохраняются, если сертификат двери и `ssl_session_*` не менялись.

## Stapling и OCSP

| Директива | Параметры | Смысл |
|---|---|---|
| `ssl_stapling` | `on` \| `off` | сетевой staple, если файла нет |
| `ssl_stapling_file` | путь | готовый OCSP, не длиннее 64 КиБ; файл важнее сети |
| `ssl_stapling_verify` | `on` \| `off` | ставить staple только после проверки; по умолчанию `off` |
| `ssl_stapling_responder` | URL `http://` | подмена AIA |
| `ssl_ocsp` | `on` \| `off` \| `leaf` | проверка клиентского сертификата; нужны `ssl_verify_client on\|optional` |
| `ssl_ocsp_responder` | URL `http://` | подмена AIA клиента |
| `ssl_ocsp_cache` | `off` \| `shared:имя:размер` | кэш проверенного клиентского OCSP |

Провал stapling оставляет staple пустым и не мешает HTTPS. Провал клиентского OCSP закрывает рукопожатие.

## Есть в nginx, у нас пока нет

| Директива | Почему |
|---|---|
| `ssl_dhparam` | DHE нет в `ring` |
| `ssl_verify_depth` | webpki не ограничивает глубину числом |
| `ssl_session_ticket_key` | внешний ключ билета недоступен |
| `ssl_password_file` | зашифрованный ключ не читается |
| `ssl_conf_command` | команды OpenSSL не применяются |
| `ssl_certificate_compression` | в `mail` нет |
