# Поток

Справочник: [directives/README.md](README.md). Поведение: [components/stream.md](../components/stream.md).

Блок `stream` стоит рядом с `http`. Внутри — `upstream`, `server`, `map`, `geo`, `set`, `split_clients`, `log_format`.

## `listen`

Синтаксис: `listen адрес [udp] [ssl] [proxy_protocol] [default_server]`.

- `udp` открывает датаграммы. Вместе с `ssl` или `proxy_protocol` не принимается.
- `ssl` завершает TLS на TCP.
- `proxy_protocol` принимает PROXY на TCP без `ssl`. Вместе с `ssl` не принимается.
- `unix:/путь` принимается. На Windows обращение во время работы даёт ошибку соединения.

## Сервер потока

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `listen` | `server` | адрес и флаги | слушающий сокет |
| `server_name` | `server` | имена | имя для SNI и `ssl_preread` |
| `proxy_pass` | `stream`, `server` | адрес или имя `upstream` | куда переслать |
| `return` | `server` | текст | локальный ответ; вместе с `proxy_pass` не принимается |
| `ssl_preread` | `stream`, `server` | `on` \| `off` | выбрать сервер по SNI без расшифровки |
| `proxy_connect_timeout` | `stream`, `server` | время | срок соединения; по умолчанию 60 с |
| `proxy_timeout` | `stream`, `server` | время | простой сессии; по умолчанию 600 с |
| `proxy_protocol_timeout` | `stream`, `server` | время | срок чтения PROXY; по умолчанию 30 с |
| `proxy_next_upstream` | `stream`, `server` | `on` \| `off` | повтор до первого байта; по умолчанию `on` |
| `proxy_bind` | `stream`, `server` | адрес, шаблон или `off`, необязательный `transparent` | локальный адрес |
| `proxy_socket_keepalive` | `stream`, `server` | `on` \| `off` | `SO_KEEPALIVE` |
| `proxy_upload_rate` | `stream`, `server` | байт/с | скорость от клиента |
| `proxy_download_rate` | `stream`, `server` | байт/с | скорость к клиенту |
| `proxy_half_close` | `stream`, `server` | `on` \| `off` | полузакрытие TCP |
| `proxy_requests` | `stream`, `server` | число | лимит датаграмм клиента; `0` или отсутствие закрывает после 256 |
| `proxy_responses` | `stream`, `server` | число | лимит ответов UDP; если не задан, читается один ответ |
| `ssl_handshake_timeout` | `stream`, `server` | время | срок TLS-рукопожатия; по умолчанию 60 с |
| `ssl_alpn` | `stream`, `server` | протоколы | ALPN сервера |
| `geoip_country` | `stream` | путь MMDB | страна |
| `geoip_city` | `stream` | путь MMDB | город |
| `geoip_org` | `stream` | путь MMDB | организация |
| `allow`, `deny`, `limit_conn` | `stream`, `server` | как в HTTP | доступ до передачи байт |
| `set_real_ip_from` | `stream`, `server` | адрес | доверенный сосед PROXY |
| `access_log` | `stream`, `server` | путь, формат, `syslog:` или `off` | журнал доступа; формат обязателен, если журнал не `off` |
| `limit_conn_zone` | `stream` | шаблон и `zone=имя:размер` | зона соединений |

Группа `upstream` в `stream` принимает `server`, `zone`, `keepalive`, `hash`, `ip_hash`, `least_conn`, `least_time`, `random` и `sticky`. Во время работы поток перебирает живые адреса в порядке конфигурации: сначала обычные, затем `backup`. `resolver`, `resolve`, `service=` и `unix:` в stream `upstream` не принимаются.

Один worker держит не больше 256 UDP-привязок. Ожидание ответа апстрима не останавливает приём датаграмм других клиентов. `proxy_timeout 0` на UDP закрывает простой через 60 с. После первого байта повтора нет. `error_log` в `stream` не принимается.

Серверный TLS и stapling/OCSP — те же директивы, что в [tls.md](tls.md).

## TLS к апстриму потока

| Директива | Параметры | Смысл |
|---|---|---|
| `proxy_ssl` | `on` \| `off` | TLS к апстриму |
| `proxy_ssl_certificate` | путь | клиентский сертификат |
| `proxy_ssl_certificate_key` | путь | ключ |
| `proxy_ssl_crl` | путь | список отзыва |
| `proxy_ssl_name` | имя | имя проверки |
| `proxy_ssl_protocols` | версии | TLS 1.2 и 1.3 |
| `proxy_ssl_server_name` | `on` \| `off` | SNI |
| `proxy_ssl_session_reuse` | `on` \| `off` | повтор сессии |
| `proxy_ssl_trusted_certificate` | путь | корни |
| `proxy_ssl_verify` | `on` \| `off` | проверка; по умолчанию `on` |
| `proxy_ssl_ciphers` | список TLS1.2 | набор шифров |
| `proxy_ssl_alpn` | протоколы | ALPN к апстриму |

Есть в nginx, у нас пока нет в `stream`: `resolver`, `resolver_timeout`, `geoip_proxy`, `geoip_proxy_recursive`, `proxy_bind_dynamic`, `proxy_session_drop`, `proxy_ssl_verify_depth`, `proxy_ssl_password_file`, `proxy_ssl_conf_command`, `proxy_ssl_certificate_cache`, `proxy_ssl_key_log`. `proxy_ssl` с `proxy_pass unix:` не принимается.
