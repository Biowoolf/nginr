# Прокси и апстримы

Справочник: [directives/README.md](README.md). Поведение: [components/proxy.md](../components/proxy.md), [components/dns.md](../components/dns.md).

## `proxy_pass`

Синтаксис: `proxy_pass http://...` или `proxy_pass https://...`.

Адрес — IP с портом, имя или имя `upstream`. Переменная в адресе не принимается. Пробел и управляющий символ в URI отвергаются. Без `resolver` имя разрешается при загрузке. С `resolver` имя разрешается во время запроса.

## Группа `upstream`

Внутри блока:

| Директива | Параметры | Смысл |
|---|---|---|
| `server` | адрес и параметры ниже | узел группы |
| `zone` | имя и необязательный размер | имя зоны; размер нужен хотя бы раз на имя; общей памяти воркеров нет |
| `keepalive` | число | пул соединений |
| `keepalive_timeout` | время | простой соединения пула; по умолчанию 60 с |
| `keepalive_time` | время | срок жизни соединения пула; по умолчанию 1 ч |
| `keepalive_requests` | число больше 0 | запросов через одно соединение пула; по умолчанию 1000 |
| `hash` | ключ и необязательный `consistent` | выбор по ключу |
| `ip_hash` | нет | один клиентский адрес на один узел |
| `least_conn` | нет | узел с меньшим числом соединений |
| `least_time` | `header` \| `last_byte`, необязательный `inflight` | узел с меньшим временем |
| `random` | нет, `two`, `two least_conn`, `two least_time=header` или `two least_time=last_byte` | случайный выбор |
| `sticky` | `cookie` или `route` | липкий выбор |
| `resolver` | адреса и параметры | DNS группы |
| `resolver_timeout` | время | срок DNS; по умолчанию 30 с |

Параметры `server`:

| Параметр | Смысл |
|---|---|
| `weight=1..10000` | вес; по умолчанию 1 |
| `max_fails=число` | ошибок до отключения; по умолчанию 1 |
| `fail_timeout=время` | окно ошибок; по умолчанию 10 с; допускается 0 и доли секунды |
| `backup` | запасной узел |
| `down` | узел выключен |
| `resolve` | разрешать имя во время работы; нужен `resolver` |
| `service=имя` | SRV вместе с `resolve` |
| `route=значение` | маршрут для `sticky route` |

В группе один способ выбора. `sticky cookie имя [expires=время] [domain=...] [path=...] [httponly] [secure] [samesite=strict\|lax\|none]` ставит `Set-Cookie`. `expires` от 1 с до 366 дней. `sticky route` выбирает сервер с тем же `route=`. `sticky learn` есть в nginx, у нас пока нет.

## Запрос к апстриму

| Директива | Параметры | Смысл |
|---|---|---|
| `proxy_http_version` | `1.0` \| `1.1` | версия HTTP к апстриму |
| `proxy_method` | метод | метод запроса к апстриму |
| `proxy_set_header` | имя и значение | заголовок запроса; значение — шаблон |
| `proxy_set_body` | шаблон | тело запроса к апстриму |
| `proxy_pass_request_headers` | `on` \| `off` | передавать заголовки клиента |
| `proxy_pass_request_body` | `on` \| `off` | передавать тело клиента |
| `proxy_pass_trailers` | `on` \| `off` | передавать трейлеры; по умолчанию трейлеры апстрима отбрасываются |
| `proxy_bind` | адрес, шаблон или `off`, необязательный `transparent` | локальный адрес исходящего соединения |
| `proxy_socket_keepalive` | `on` \| `off` | `SO_KEEPALIVE` |
| `proxy_connect_timeout` | время | срок соединения; по умолчанию 60 с |
| `proxy_read_timeout` | время | срок чтения ответа; по умолчанию 60 с |
| `proxy_send_timeout` | время | срок отправки запроса; по умолчанию 60 с |
| `proxy_next_upstream` | `off` либо набор `error`, `timeout`, `invalid_header`, `non_idempotent`, `http_300`…`http_599` | когда брать следующий узел; по умолчанию `error timeout` |
| `proxy_next_upstream_timeout` | время | общий срок повторов; `0` — без ограничения |
| `proxy_next_upstream_tries` | число | число попыток; `0` — без ограничения |
| `proxy_ignore_client_abort` | `on` \| `off` | дочитывать ответ после обрыва клиента |

`proxy_bind` принимает литеральный IPv4/IPv6 с необязательным портом, `off` или шаблон с известными переменными. После раскрытия шаблон снова должен стать литеральным IP. `transparent` ставится до bind; без права соединение не подменяется обычным bind.

## Ответ апстрима

| Директива | Параметры | Смысл |
|---|---|---|
| `proxy_hide_header` | имя | скрыть заголовок ответа |
| `proxy_pass_header` | имя | пропустить обычно скрытый заголовок |
| `proxy_ignore_headers` | поля | не учитывать `X-Accel-Redirect`, `X-Accel-Expires`, `X-Accel-Limit-Rate`, `X-Accel-Buffering`, `X-Accel-Charset`, `Expires`, `Cache-Control`, `Set-Cookie`, `Vary` |
| `proxy_redirect` | правила или `off` | переписать `Location` |
| `proxy_cookie_domain` | правила или `off` | переписать домен cookie |
| `proxy_cookie_path` | правила или `off` | переписать путь cookie |
| `proxy_cookie_flags` | правила или `off` | флаги cookie |
| `proxy_intercept_errors` | `on` \| `off` | подменить ответ страницей `error_page` |
| `proxy_limit_rate` | байт/с | ограничение скорости; `0` выключает |
| `proxy_force_ranges` | `on` \| `off` | разрешить диапазоны даже без поддержки апстрима |

## Буферизация

| Директива | Параметры | Смысл |
|---|---|---|
| `proxy_buffering` | `on` \| `off` | буферизовать ответ; по умолчанию `on` |
| `proxy_request_buffering` | `on` \| `off` | буферизовать тело клиента; по умолчанию `on` |
| `proxy_buffer_size` | размер | буфер заголовка ответа; по умолчанию 4 КиБ |
| `proxy_buffers` | число и размер | буферы тела; по умолчанию 8×4 КиБ; не меньше двух буферов |
| `proxy_busy_buffers_size` | размер | порог начала отдачи клиенту; по умолчанию 8 КиБ |
| `proxy_max_temp_file_size` | размер | потолок временного файла; по умолчанию 1 ГиБ; `0` запрещает файл |
| `proxy_temp_file_write_size` | размер | размер записи во временный файл; по умолчанию 8 КиБ |
| `proxy_temp_path` | путь и уровни | каталог временных файлов |

При `proxy_buffering off` кэш не пишется.

## Кэш

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `proxy_cache_path` | `http` | путь и параметры зоны | каталог и зона кэша |
| `proxy_cache` | `http`, `server`, `location` | имя зоны или `off` | выбрать зону |
| `proxy_cache_key` | то же | шаблон | ключ записи |
| `proxy_cache_valid` | то же | коды и время | срок годности |
| `proxy_cache_methods` | то же | методы | какие методы кэшировать |
| `proxy_cache_lock` | то же | `on` \| `off` | один запрос заполняет холодный промах |
| `proxy_cache_lock_timeout` | то же | время | сколько ждать lock |
| `proxy_cache_lock_age` | то же | время | возраст lock |
| `proxy_cache_use_stale` | то же | `off` либо `error`, `timeout`, `invalid_header`, `updating`, `http_500`, `http_502`, `http_503`, `http_504`, `http_403`, `http_404`, `http_429` | отдать просроченное |
| `proxy_cache_background_update` | то же | `on` \| `off` | обновить просроченное в фоне |
| `proxy_cache_revalidate` | то же | `on` \| `off` | условный запрос по `ETag` / `Last-Modified` |
| `proxy_cache_bypass` | то же | шаблоны | не читать кэш |
| `proxy_no_cache` | то же | шаблоны | не сохранять ответ |
| `proxy_cache_min_uses` | то же | число | сколько раз увидеть ответ до записи |
| `proxy_cache_convert_head` | то же | `on` \| `off` | преобразовать HEAD |
| `proxy_cache_max_range_offset` | то же | число | предел смещения диапазона |

`proxy_cache_purge`, `proxy_store` и `proxy_store_access` есть в nginx, у нас пока нет.

Параметры `proxy_cache_path`: `levels=` (до трёх уровней `1` или `2`), `keys_zone=имя:размер`, `inactive=` (по умолчанию 600 с), `max_size=`, `min_free=`, `use_temp_path=on|off`, `loader_files=`, `loader_sleep=`, `loader_threshold=`, `manager_files=`, `manager_sleep=`, `manager_threshold=`. Та же зона обслуживает кэш FastCGI, SCGI и uWSGI.

## Зеркало и нарезка

| Директива | Параметры | Смысл |
|---|---|---|
| `mirror` | URI | фоновый повтор запроса; ответ клиенту не задерживает |
| `mirror_request_body` | `on` \| `off` | передавать тело в зеркало |
| `slice` | размер | резать только GET |

## TLS к апстриму

| Директива | Параметры | Смысл |
|---|---|---|
| `proxy_ssl_server_name` | `on` \| `off` | слать SNI |
| `proxy_ssl_name` | DNS-имя или IP | имя проверки |
| `proxy_ssl_verify` | `on` \| `off` | проверка сертификата; по умолчанию `on` |
| `proxy_ssl_trusted_certificate` | путь | корни; без директивы берутся системные |
| `proxy_ssl_protocols` | `TLSv1.2` и/или `TLSv1.3` | версии |
| `proxy_ssl_certificate` | путь | клиентский сертификат к апстриму |
| `proxy_ssl_certificate_key` | путь | ключ клиентского сертификата |
| `proxy_ssl_session_reuse` | `on` \| `off` | повтор TLS-сессии |

`proxy_ssl_verify off` пишет предупреждение. `proxy_ssl_verify_depth`, `proxy_ssl_ciphers`, `proxy_ssl_crl`, `proxy_ssl_password_file`, `proxy_ssl_conf_command`, `proxy_ssl_certificate_cache` и `proxy_ssl_key_log` в HTTP есть в nginx, у нас пока нет.

## DNS

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `resolver` | `http`, `server`, `location`, HTTP `upstream`, `mail` | адреса, `valid=`, `ipv6=on\|off` или `off` | DNS во время работы |
| `resolver_timeout` | те же | время | срок запроса; по умолчанию 30 с |

`resolver ... status_zone=` есть в nginx, у нас пока нет. В `stream` `resolver` есть в nginx, у нас пока нет.
