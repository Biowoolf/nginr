# Ответ

Справочник: [directives/README.md](README.md). Поведение: [components/reply.md](../components/reply.md).

## Сжатие

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `gzip` | `http`, `server`, `location` | `on` \| `off` | сжимать ответ; по умолчанию выключено |
| `gzip_comp_level` | те же | `1..9` | уровень сжатия; по умолчанию 1 |
| `gzip_min_length` | те же | размер | не сжимать короткий ответ; по умолчанию 20 |
| `gzip_types` | те же | MIME | типы кроме `text/html` |
| `gzip_vary` | те же | `on` \| `off` | заголовок `Vary` |
| `gzip_http_version` | те же | `1.0` \| `1.1` | минимальная версия клиента; по умолчанию `1.1` |
| `gzip_proxied` | те же | `off` \| `any` | сжимать проксированный ответ |
| `gzip_disable` | те же | шаблоны User-Agent | не сжимать этим клиентам |
| `gzip_static` | те же | `on` \| `off` \| `always` | отдать готовый `.gz` |
| `gunzip` | те же | `on` \| `off` | распаковать ответ для клиента без gzip |

Ответы 204, 304 и 206 не сжимаются.

## Заголовки, диапазоны, скорость

| Директива | Параметры | Смысл |
|---|---|---|
| `expires` | `[modified] время`, `epoch`, `max`, `off` или `@время` | `Expires` и `Cache-Control`; `@время` не больше 24 ч |
| `max_ranges` | число | больше диапазонов — весь файл |
| `limit_rate` | байт/с | ограничение скорости ответа |
| `limit_rate_after` | размер | начать ограничение после этого объёма |
| `add_header` | имя, значение и необязательный `always` | свой заголовок |
| `add_header_inherit` | `on` \| `off` \| `merge` | наследование; по умолчанию `on` |
| `add_trailer` | имя и значение | поле после тела |
| `add_trailer_inherit` | `on` \| `off` \| `merge` | наследование трейлеров |
| `slice` | размер | нарезка GET |
| `server_tokens` | `on` \| `off` \| `build` | строка сервера |
| `etag` | `on` \| `off` | ETag статики |
| `if_modified_since` | `off` \| `exact` \| `before` | условный запрос |
| `absolute_redirect` | `on` \| `off` | абсолютный `Location` |
| `port_in_redirect` | `on` \| `off` | порт в редиректе |
| `server_name_in_redirect` | `on` \| `off` | имя сервера в редиректе |
| `recursive_error_pages` | `on` \| `off` | повторный поиск `error_page` |
| `disable_symlinks` | `off` \| `on` \| `if_not_owner`, необязательный `from=путь` | запрет симлинков |
| `chunked_transfer_encoding` | `on` \| `off` | chunked для HTTP/1.1 |

`add_header` без `always` ставится на успехе и редиректе. HEAD, 204 и 304 трейлер не получают. `disable_symlinks from=` с переменными не принимается.

## Правка тела

| Директива | Параметры | Смысл |
|---|---|---|
| `sub_filter` | строка и замена | замена в буферизованном теле; не больше 255 пар |
| `sub_filter_once` | `on` \| `off` | одна замена пары; по умолчанию каждая пара один раз |
| `sub_filter_types` | MIME | типы; по умолчанию `text/html` |
| `sub_filter_last_modified` | `on` \| `off` | сохранять Last-Modified |
| `addition_types` | MIME | типы для вставки |
| `add_before_body` | локальный URI с `/`, можно с переменными | вставка перед телом |
| `add_after_body` | локальный URI с `/`, можно с переменными | вставка после тела |
| `charset` | кодировка или `off` | кодировка ответа |
| `source_charset` | кодировка | исходная кодировка; `off` не принимается |
| `override_charset` | `on` \| `off` | перекодировать даже при указанной кодировке |
| `charset_types` | MIME | типы перекодировки |
| `charset_map` | блок в `http` | своя таблица `from to` |
| `ssi` | `on` \| `off` | включить SSI |
| `ssi_types` | MIME | типы SSI |
| `ssi_value_length` | размер | потолок значения SSI |
| `ssi_silent_errors` | `on` \| `off` | не писать текст ошибки SSI в тело; по умолчанию `off` |
| `ssi_last_modified` | `on` \| `off` | сохранять Last-Modified после SSI; по умолчанию `off` |
| `ssi_min_file_chunk` | размер | порог куска файла SSI; по умолчанию 1 КиБ |

Другие `ssi_*` есть в nginx, у нас пока нет. SSI исполняет `echo`, `set`, `if`/`elif`/`else`/`endif`, `config`, `block`/`endblock` и `include file`/`virtual`. Переменные в URI `add_before_body` и `add_after_body` раскрываются из снимка запроса; неизвестное имя — ошибка запуска.
