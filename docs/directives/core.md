# Процесс, блоки и файлы

Справочник: [directives/README.md](README.md). Руководство: [user.md](../user.md).

## Верхний уровень

| Директива | Параметры | Смысл |
|---|---|---|
| `worker_shutdown_timeout` | время | сколько ждать закрытия соединений при остановке; по умолчанию 60 с; допустимо от 1 с до 10 мин |
| `worker_processes` | число или `auto` | сколько циклов accept поднимать; `auto` — число доступных ядер; по умолчанию 1; допустимо от 1 до 1024 |
| `pid` | путь | файл с PID процесса; пишется после успешного bind и удаляется при остановке; `--test` файл не пишет |
| `error_log` | `path` \| `stderr` \| `syslog:...` \| `off`, необязательный уровень | журнал ошибок; уровни от `debug` до `emerg`; без уровня — `error` |
| `events` | блок | потолок соединений |
| `http` | блок | HTTP-серверы |
| `stream` | блок | поток TCP/UDP |
| `mail` | блок | почта |
| `include` | путь | подключить файл; путь считается от каталога файла, который его подключил |

Цикл `include`, файл больше 1 МиБ и вложенность глубже 16 уровней останавливают запуск.

В блоке `events`:

| Директива | Параметры | Смысл |
|---|---|---|
| `worker_connections` | число | потолок одновременных соединений одного цикла accept, от 1 до 1 048 576; по умолчанию 512 |

Процесс один. Одновременных соединений процесс принимает не больше `worker_processes * worker_connections`. Число циклов accept задаётся при старте: reload меняет потолок соединений, новые listen-сокеты для другого `worker_processes` появляются после перезапуска. Директивы `daemon`, `user` и `master_process` есть в nginx, у нас пока нет.

## Блоки HTTP

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `server` | `http`, `stream`, `mail` | блок | виртуальный сервер |
| `location` | `server` | `=`, `^~`, `~`, `~*` или префикс | маршрут запроса |
| `upstream` | `http`, `stream` | имя и блок | группа серверов |
| `server_name` | `server` | имена | имя виртуального хоста |
| `listen` | `server` | адрес и флаги | слушающий сокет |

### `listen`

Синтаксис: `listen адрес [default_server] [ssl] [http2] [quic] [proxy_protocol] [backlog=число] [ipv6only=on|off] [reuseport] [rcvbuf=размер] [sndbuf=размер] [so_keepalive=on|off|idle:intvl:cnt]`.

- Адрес обязателен. Два `listen` на один адрес, из которых один с `ssl`, а другой без, не стартуют.
- `default_server` делает этот сервер запасным на адресе.
- `ssl` включает TLS. Нужны `ssl_certificate` и `ssl_certificate_key`.
- `http2` включает HTTP/2 на этом сокете. То же можно включить директивой `http2 on`.
- `quic` открывает UDP для HTTP/3. Вместе нужны `ssl` и `http3 on`.
- `proxy_protocol` принимает PROXY только на обычном HTTP без `ssl` и `quic`.
- `backlog=` задаёт очередь accept от 1 до 65535.
- `ipv6only=` принимает `on` или `off` только на адресе IPv6.
- `reuseport` включает `SO_REUSEPORT` на Unix до bind. На Windows параметр принимается и сокет не меняет.
- `rcvbuf=` и `sndbuf=` задают буферы слушающего сокета.
- `so_keepalive=` включает TCP keepalive на принятом соединении: `on`, `off` или `idle:interval:count`.

В `stream` у `listen` есть ещё `udp`. В `mail` принимается `listen unix:/путь`; `ssl` с unix не принимается. На Windows обращение к unix-сокету во время работы даёт ошибку.

### `location`

| Форма | Смысл |
|---|---|
| `location /path` | префикс |
| `location = /path` | точное совпадение |
| `location ^~ /path` | префикс без последующей проверки регулярных выражений |
| `location ~ regex` | регулярное выражение |
| `location ~* regex` | регулярное выражение без учёта регистра |

У `location` один обработчик: файлы, `proxy_pass`, `grpc_pass`, `fastcgi_pass`, `scgi_pass`, `uwsgi_pass` или `memcached_pass`.

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `internal` | `location` | нет | закрывает внешний запрос кодом 404; внутренний переход этот `location` видит |

## Файлы и ответ по URI

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `root` | `http`, `server`, `location` | каталог | корень файлов; `..` отвергается. При `disable_symlinks off` symlink следуется, как в nginx |
| `alias` | `location` | каталог | замена префикса `location` |
| `index` | `http`, `server`, `location` | имена файлов | индекс, если URI заканчивается на `/`; по умолчанию `index.html` |
| `try_files` | `server`, `location` | пути и последний код или URI | поиск файла и запасной ответ |
| `error_page` | `http`, `server`, `location` | коды и URI | страница ошибки |
| `return` | `server`, `location` | код и необязательный текст или URL | локальный ответ или редирект 301/302/307/308 |
| `types` | `http`, `server`, `location` | блок `тип расширение...` | MIME |
| `default_type` | `http`, `server`, `location` | MIME | тип, если расширение неизвестно |

В `root` и `alias` переменные не подставляются. `include mime.types;` допускается в `http`.

## Журналы

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `log_format` | `http`, `stream` | имя, необязательный `escape=default\|json\|none` и строка | свой формат; встроенный HTTP-формат — `combined` |
| `access_log` | `http`, `server`, `location`, `stream` | путь, `syslog:` или `off` | журнал доступа |

Параметры `access_log` после пути:

| Параметр | Смысл |
|---|---|
| имя формата | второй аргумент всегда имя формата |
| `buffer=размер` | буфер записи |
| `flush=время` | сброс буфера; без `buffer` конфигурация отвергается |
| `gzip` или `gzip=1..9` | сжатие буфера; без `buffer` берётся 64 КиБ |
| `if=шаблон` | писать строку, только если шаблон не пуст и не `0` |

`access_log off` не сочетается с другими `access_log` на том же уровне. Переменные в пути файла не принимаются. Второй аргумент всегда имя формата. У HTTP без второго аргумента берётся `combined`. У потока встроенного `combined` нет: формат нужно указать явно, если журнал не `off`. В `mail` `access_log` и `error_log` не принимаются.

Родительские каталоги журналов процесс сам не создаёт. Тело запроса в журнал не пишется.

## Совместимость с конфигами nginx

Эти директивы принимаются ради stock-конфигов и поведение не меняют. Процесс пишет предупреждение.

| Директива | Контекст | Параметры |
|---|---|---|
| `tcp_nopush` | `http`, `server`, `location` | `on` \| `off` |
| `tcp_nodelay` | `http`, `server`, `location` | `on` \| `off` |
| `gzip_buffers` | `http`, `server`, `location` | число и размер |
| `types_hash_max_size` | `http`, `server`, `location` | число |
| `types_hash_bucket_size` | `http`, `server`, `location` | число |
| `server_names_hash_max_size` | `http` | число |
| `server_names_hash_bucket_size` | `http` | число |

## Отдача файла

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `sendfile` | `http`, `server`, `location` | `on` \| `off` | ядерная отдача файла; по умолчанию `off` |
| `sendfile_max_chunk` | те же | размер | потолок одного куска sendfile; по умолчанию 2 МиБ; `off` и `0` не принимаются |

`sendfile on` отдаёт обычный файл по HTTP/1 без TLS через sendfile или TransmitFile кусками не больше `sendfile_max_chunk`. HTTPS, HTTP/2 и HTTP/3 читают файл как раньше. gzip, SSI, charset, `slice` и `limit_rate` тоже оставляют чтение файла. `aio` и `directio` есть в nginx, у нас пока нет.
