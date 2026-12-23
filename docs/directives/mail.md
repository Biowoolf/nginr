# Почта

Справочник: [directives/README.md](README.md). Поведение: [components/mail.md](../components/mail.md).

Блок `mail` стоит рядом с `http` и `stream`. Нет `protocol` или `auth_http` — процесс не стартует.

## Сервер

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `listen` | `server` | адрес или `unix:/путь`, необязательные `ssl` и `proxy_protocol` | TCP-сокет или unix; `ssl` только для TCP |
| `protocol` | `server` | `imap` \| `pop3` \| `smtp` | протокол |
| `server_name` | `mail`, `server` | имя | имя в приветствии |
| `auth_http` | `mail`, `server` | `http://` URL | проверка логина |
| `auth_http_header` | `mail`, `server` | имя и значение | свой заголовок проверки |
| `auth_http_pass_client_cert` | `mail`, `server` | `on` \| `off` | передать сертификат в `Auth-SSL-Cert` |
| `auth_http_timeout` | `mail`, `server` | время | срок проверки; по умолчанию 60 с |
| `timeout` | `mail`, `server` | время | срок команды; по умолчанию 60 с |
| `proxy_timeout` | `mail`, `server` | время | простой склейки; по умолчанию 600 с |
| `smtp_greeting_delay` | `mail`, `server` | время | задержка первого SMTP-приветствия |
| `max_errors` | `mail`, `server` | число больше 0 | потолок ошибок сессии; по умолчанию 5 |
| `starttls` | `mail`, `server` | `on` \| `off` \| `only` | STARTTLS / STLS; по умолчанию `off` |
| `smtp_auth` | `mail`, `server` | `plain`, `login`, `cram-md5`, `external`, `none` | методы SMTP; по умолчанию `plain` и `login` |
| `pop3_auth` | `mail`, `server` | `plain`, `apop`, `cram-md5`, `external` | методы POP3; по умолчанию `plain` |
| `imap_auth` | `mail`, `server` | `plain`, `login`, `cram-md5`, `external` | методы IMAP; по умолчанию `plain` |
| `smtp_capabilities` | `mail`, `server` | список | свои возможности EHLO |
| `pop3_capabilities` | `mail`, `server` | список | свои возможности CAPA |
| `imap_capabilities` | `mail`, `server` | список | свои возможности CAPABILITY |
| `proxy_protocol` | `mail`, `server` | `on` \| `off` | исходящая строка PROXY v1 к ящику |
| `xclient` | `mail`, `server` | `on` \| `off` | команда XCLIENT; по умолчанию `on` |
| `proxy_smtp_auth` | `mail`, `server` | `on` \| `off` | AUTH PLAIN к ящику |
| `proxy_pass_error_message` | `mail`, `server` | `on` \| `off` | передать текст ошибки ящика |
| `resolver` | `mail`, `server` | адреса или `off` | DNS для `auth_http` |
| `resolver_timeout` | `mail`, `server` | время | срок DNS |
| `set_real_ip_from` | `mail`, `server` | адрес | доверенный сосед PROXY |

`auth_http` принимает только `http://`. `https://` и переменная в URL не принимаются. `access_log` и `error_log` в `mail` не принимаются.

## TLS

Серверный набор — как в [tls.md](tls.md), без stapling и OCSP. `ssl_certificate_compression` есть в nginx, у нас пока нет.

К ящику:

| Директива | Параметры | Смысл |
|---|---|---|
| `proxy_ssl` | `on` \| `off` | TLS к почтовому серверу |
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

Не принимаются: `proxy_ssl_verify_depth`, `proxy_ssl_password_file`, `proxy_ssl_conf_command`, `proxy_ssl_certificate_cache`, `proxy_ssl_key_log`, `proxy_ssl_alpn`.
