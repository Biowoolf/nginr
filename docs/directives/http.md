# HTTP

Справочник: [directives/README.md](README.md). Ядро запроса: [components/http.md](../components/http.md).

## Лимиты клиента

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `client_max_body_size` | `http`, `server`, `location` | размер | наибольшее тело; длиннее — 413; по умолчанию 1 МиБ; потолок 1 ГиБ; `0` снимает лимит тела запроса |
| `client_header_buffer_size` | `http`, `server` | размер | буфер заголовка, от 1 КиБ до 1 МиБ; по умолчанию 8 КиБ |
| `large_client_header_buffers` | `http`, `server` | число и размер | буферы большого заголовка; число больше 0 |
| `client_header_timeout` | `http`, `server` | время | срок чтения заголовка, от 1 с до 10 мин; по умолчанию 60 с |
| `client_body_timeout` | `http`, `server`, `location` | время | срок чтения тела; по умолчанию 60 с |
| `send_timeout` | `http`, `server`, `location` | время | срок отправки ответа; по умолчанию 60 с |
| `client_body_buffer_size` | `http`, `server`, `location` | размер | память тела до временного файла; на 64-бит по умолчанию 16 КиБ |
| `client_body_temp_path` | `http`, `server`, `location` | путь и до трёх уровней `1..3` | каталог временных файлов тела |

## Ядро запроса

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `merge_slashes` | `http`, `server` | `on` \| `off` | схлопнуть подряд идущие `/` в URI |
| `underscores_in_headers` | `http`, `server` | `on` \| `off` | принимать `_` в имени заголовка |
| `ignore_invalid_headers` | `http`, `server` | `on` \| `off` | пропускать заголовки с недопустимым именем |
| `keepalive_timeout` | `http`, `server`, `location` | время | простой keep-alive; по умолчанию 75 с; `0` закрывает соединение после ответа |
| `keepalive_requests` | `http`, `server`, `location` | число больше 0 | сколько запросов на одном соединении; по умолчанию 1000 |

## HTTP/2

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `http2` | `http`, `server` | `on` \| `off` | HTTP/2; по умолчанию выключен |
| `http2_max_concurrent_streams` | `http`, `server` | `1..65535` | потолок одновременных потоков |
| `http2_max_header_size` | `http`, `server` | размер | потолок списка заголовков, от 1 КиБ до 1 МиБ |
| `http2_max_field_size` | `http`, `server` | размер | потолок одного поля, до 1 МиБ |
| `http2_max_requests` | `http`, `server` | число больше 0 | запросов на соединении |
| `http2_chunk_size` | `http`, `server` | размер | размер кадра DATA, до 1 МиБ |
| `http2_idle_timeout` | `http`, `server` | время | простой соединения |
| `http2_recv_timeout` | `http`, `server` | время | срок чтения кадра |
| `http2_push` | `http`, `server` | только `off` | server push есть в nginx, у нас пока нет |
| `http2_push_preload` | `http`, `server` | только `off` | preload push есть в nginx, у нас пока нет |
| `http2_max_concurrent_pushes` | `http`, `server` | только `0` | push есть в nginx, у нас пока нет |

## HTTP/3

HTTP/3 включается вместе: `listen ... quic`, `ssl` и `http3 on`. Без `http3 on` UDP не открывается. Нужен сертификат и TLS 1.3.

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `http3` | `http`, `server` | `on` \| `off` | HTTP/3 на QUIC-listen |
| `http3_max_concurrent_streams` | `http`, `server` | `1..65535` | потолок потоков; по умолчанию 128 |
| `quic_handshake_timeout` | `http`, `server` | время | срок рукопожатия; по умолчанию 10 с |
| `http3_hq` | — | — | есть в nginx, у нас пока нет |
| `quic_retry` | — | — | есть в nginx, у нас пока нет |
| `quic_host_key` | — | — | есть в nginx, у нас пока нет |
| `quic_active_connection_id_limit` | — | — | есть в nginx, у нас пока нет |

По HTTP/3 отдаются файл, `proxy_pass`, `grpc_pass` и pass приложений. `CONNECT` на `location` с `proxy_pass` открывает туннель.
