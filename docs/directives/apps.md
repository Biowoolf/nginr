# Приложения

Справочник: [directives/README.md](README.md). Поведение: [components/apps.md](../components/apps.md).

У `location` один pass. Адрес — IP с портом, имя `upstream` или, для FastCGI, SCGI и uWSGI, `unix:/путь`. Переменная в адресе не принимается. `memcached_pass` сокет `unix:` не принимает.

## Pass

| Директива | Параметры | Смысл |
|---|---|---|
| `fastcgi_pass` | адрес | PHP-FPM или другой FastCGI |
| `scgi_pass` | адрес | SCGI |
| `uwsgi_pass` | адрес | uWSGI |
| `memcached_pass` | адрес | memcached, только GET |

## Общие директивы семейства

Ниже `*` — `fastcgi`, `scgi`, `uwsgi` или `memcached`, если не сказано иное. Таймауты по умолчанию 60 с.

| Директива | Параметры | Смысл |
|---|---|---|
| `*_connect_timeout` | время | срок соединения |
| `*_read_timeout` | время | срок чтения |
| `*_send_timeout` | время | срок отправки |
| `*_next_upstream` | `off` либо условия семейства | повтор; по умолчанию `error timeout` |
| `*_next_upstream_timeout` | время | общий срок повторов |
| `*_next_upstream_tries` | число | число попыток |

Для FastCGI, SCGI и uWSGI дополнительно:

| Директива | Параметры | Смысл |
|---|---|---|
| `*_param` | имя, значение и необязательный `if_not_empty` | параметр протокола |
| `*_hide_header` | имя | скрыть заголовок ответа |
| `*_intercept_errors` | `on` \| `off` | страница `error_page` |
| `*_pass_request_headers` | `on` \| `off` | передать заголовки клиента |
| `*_pass_request_body` | `on` \| `off` | передать тело клиента |
| `*_buffering` | `on` \| `off` | буферизовать ответ |
| `*_request_buffering` | `on` \| `off` | буферизовать тело клиента; по умолчанию `on` |
| `*_buffer_size` | размер | буфер заголовка; без директивы 64 КиБ |
| `*_buffers` | число и размер | буферы тела; без директивы 8×1 МиБ, ответ до 8 МиБ |
| `*_busy_buffers_size` | размер | порог начала отдачи |
| `*_max_temp_file_size` | размер | потолок временного файла; по умолчанию 1 ГиБ; `0` даёт 502 |
| `*_temp_file_write_size` | размер | запись во временный файл |
| `*_temp_path` | путь и уровни `1..3` | каталог временных файлов |
| `*_ignore_headers` | поля | те же девять полей, что у `proxy_ignore_headers` |
| `*_socket_rcvbuf` | размер | буфер приёма сокета; `0` снимает унаследованное значение |
| `*_socket_sndbuf` | размер | буфер отправки сокета |
| `*_send_lowat` | размер | хранится и на сокет не действует |

`*_buffers` требует не меньше двух буферов. `*_busy_buffers_size` не меньше большего из `*_buffer_size` и одного буфера и меньше суммы всех буферов минус один.

Для FastCGI, SCGI и uWSGI `*_next_upstream` принимает `error`, `timeout`, `invalid_header` и `non_idempotent`. Для memcached — `error`, `timeout`, `invalid_response` и `not_found`.

## Кэш FastCGI, SCGI и uWSGI

Кэш memcached не принимается: в открытом nginx директивы `memcached_cache` нет.

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `*_cache_path` | `http` | как `proxy_cache_path` | зона на общем `CacheZone` |
| `*_cache` | `http`, `server`, `location` | зона или `off` | выбрать зону |
| `*_cache_key` | то же | шаблон | ключ |
| `*_cache_valid` | то же | коды и время | срок; без этой директивы запись не сохраняется |
| `*_cache_methods` | то же | методы | какие методы кэшировать |
| `*_cache_lock` | то же | `on` \| `off` | один запрос заполняет промах |
| `*_cache_lock_timeout` | то же | время | ожидание lock |
| `*_cache_lock_age` | то же | время | возраст lock |
| `*_cache_use_stale` | то же | условия | отдать просроченное |
| `*_cache_bypass` | то же | шаблоны | не читать кэш |
| `*_no_cache` | то же | шаблоны | не сохранять |
| `*_cache_min_uses` | то же | число | порог записи; по умолчанию 1 |
| `*_cache_revalidate` | то же | `on` \| `off` | условный запрос; по умолчанию `off` |
| `*_cache_background_update` | то же | `on` \| `off` | фоновое обновление; по умолчанию `off` |

Кэш читается и пишется только при включённой буферизации семейства. После полного заголовка `X-Accel-Buffering: no` тело идёт потоком и в кэш не пишется.

## Только FastCGI

| Директива | Параметры | Смысл |
|---|---|---|
| `fastcgi_index` | имя файла | индексный скрипт |
| `fastcgi_split_path_info` | выражение с ровно двумя группами | делит URI на скрипт и `PATH_INFO` |
| `fastcgi_keep_conn` | `on` \| `off` | вернуть соединение в пул вместе с `keepalive` |

## Только uWSGI

| Директива | Параметры | Смысл |
|---|---|---|
| `uwsgi_modifier1` | `0..255` | поле modifier1 пакета |
| `uwsgi_modifier2` | `0..255` | поле modifier2 пакета |

## Только memcached

| Директива | Параметры | Смысл |
|---|---|---|
| `memcached_key` | шаблон | ключ; иначе путь без query |
| `memcached_gzip_flag` | число | флаг gzip в ответе |
| `memcached_bind` | адрес или `off` | локальный адрес; `transparent` не принимается |
| `memcached_socket_keepalive` | `on` \| `off` | `SO_KEEPALIVE` |
| `memcached_buffering` | `on` \| `off` | буферизовать `VALUE`; по умолчанию `on`; `off` отдаёт тело потоком после верного заголовка |

`*_cache_purge` есть в nginx, у нас пока нет.
