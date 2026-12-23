# gRPC

Справочник: [directives/README.md](README.md). Поведение: [components/grpc.md](../components/grpc.md).

`grpc_pass` ведёт `location` на апстрим по HTTP/2. Адрес — `grpc://` или `grpcs://`, IP с портом или имя уже объявленного `upstream`. Переменная в адресе не принимается. Имя без `resolver` во время запроса не разрешается заново.

| Директива | Параметры | Смысл |
|---|---|---|
| `grpc_pass` | `grpc://` или `grpcs://` | адрес апстрима |
| `grpc_set_header` | имя и значение | заголовок запроса |
| `grpc_hide_header` | имя | скрыть заголовок ответа |
| `grpc_pass_header` | имя | пропустить обычно скрытый заголовок |
| `grpc_ignore_headers` | поля | не учитывать заголовки апстрима |
| `grpc_connect_timeout` | время | срок соединения |
| `grpc_read_timeout` | время | срок чтения |
| `grpc_send_timeout` | время | срок отправки |
| `grpc_next_upstream` | `off` либо набор `error`, `timeout`, `non_idempotent` | повтор на другом узле |
| `grpc_intercept_errors` | `on` \| `off` | страница `error_page` при статусе от 300 |
| `grpc_bind` | адрес или `off` | локальный адрес; `transparent` не принимается |
| `grpc_socket_keepalive` | `on` \| `off` | `SO_KEEPALIVE` |
| `grpc_ssl_server_name` | `on` \| `off` | SNI |
| `grpc_ssl_name` | имя | имя проверки сертификата |
| `grpc_ssl_verify` | `on` \| `off` | проверка; по умолчанию `on` |
| `grpc_ssl_trusted_certificate` | путь | корни |
| `grpc_ssl_protocols` | `TLSv1.2` и/или `TLSv1.3` | версии |
| `grpc_ssl_certificate` | путь | клиентский сертификат |
| `grpc_ssl_certificate_key` | путь | ключ |
| `grpc_ssl_ciphers` | список TLS1.2-имён через `:` | набор шифров TLS 1.2 |
| `grpc_ssl_crl` | путь | список отзыва |
| `grpc_ssl_session_reuse` | `on` \| `off` | повтор TLS-сессии |

Есть в nginx, у нас пока нет: `grpc_ssl_verify_depth`, `grpc_ssl_password_file`, `grpc_allow_upstream`, `grpc_bind_dynamic`, `grpc_request_dynamic`, `grpc_ssl_key_log`.

`grpc_ssl_ciphers` принимает одно двоеточийное значение из точных TLS1.2-имён. Выражения OpenSSL (`HIGH`, `DEFAULT`, `!`) не принимаются. Имена DHE пропускаются с предупреждением.
