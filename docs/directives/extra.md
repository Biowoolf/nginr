# Дополнения

Справочник: [directives/README.md](README.md). Поведение: [components/extra.md](../components/extra.md).

## Каталог и служебные ответы

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `autoindex` | `http`, `server`, `location` | `on` \| `off` | список каталога; по умолчанию выключен |
| `autoindex_exact_size` | те же | `on` \| `off` | точный размер в HTML |
| `autoindex_localtime` | те же | `on` \| `off` | местное время в HTML |
| `autoindex_format` | те же | `html` \| `json` \| `jsonp` \| `xml` | формат списка |
| `random_index` | `location` | `on` \| `off` | случайный файл каталога |
| `stub_status` | `location` | нет | страница счётчиков, включая Reading, Writing и Waiting |
| `empty_gif` | `location` | нет | GIF 1×1 |

## Браузер и Referer

| Директива | Параметры | Смысл |
|---|---|---|
| `modern_browser` | шаблон | современный браузер |
| `ancient_browser` | шаблон | устаревший браузер |
| `modern_browser_value` | строка | значение переменной |
| `ancient_browser_value` | строка | значение переменной |
| `valid_referers` | `none`, `blocked`, `server_names`, имена | допустимый Referer |

`valid_referers` в `http` не принимается. Для статики и WebDAV неверный Referer даёт 403.

## Подписанная ссылка и userid

| Директива | Параметры | Смысл |
|---|---|---|
| `secure_link` | шаблон | современная проверка ссылки |
| `secure_link_md5` | шаблон | MD5-вариант |
| `secure_link_secret` | секрет | legacy MD5 пути |
| `userid` | `on` \| `v1` \| `off` \| `log` | кука идентификации |
| `userid_name` | имя | имя куки |
| `userid_path` | путь | путь куки |
| `userid_domain` | домен | домен куки |
| `userid_expires` | время | срок куки |
| `userid_service` | число | поле service |
| `userid_flags` | `off` \| `httponly` \| `secure` | флаги куки; без директивы кука всегда HttpOnly и Secure только на HTTPS |
| `userid_mark` | буква, цифра, `=` или `off` | метка в значении куки; без метки кука перевыпускается |
| `userid_p3p` | строка или `none` | заголовок `P3P` при выдаче куки; CR/LF не принимаются |

`userid on` выдаёт куку версии 2. `userid v1` выдаёт куку версии 1: service, время, start value и sequencer в standard Base64. `$uid_got` — значение куки из запроса. `$uid_set` — значение, которое сервер только что выдал.

## WebDAV, медиа, картинки, XSLT

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `dav_methods` | `http`, `server`, `location` | `PUT`, `DELETE`, `MKCOL`, `COPY`, `MOVE`, `PROPFIND` | методы WebDAV |
| `dav_access` | те же | права `user:rw group:r all:r` | права создаваемых объектов |
| `create_full_put_path` | те же | `on` \| `off` | создавать промежуточные каталоги |
| `min_delete_depth` | те же | число | минимальная глубина DELETE |
| `flv` | `location` | нет | перемотка FLV через `start=` |
| `mp4` | `location` | нет | перемотка MP4 через `start=` |
| `mp4_start_key_frame` | `http`, `server`, `location` | `on` \| `off` | начинать с ключевого кадра |
| `mp4_limit_rate` | `http`, `server`, `location` | байт/с | скорость ответа `mp4` с `start=`; `0` без лимита |
| `mp4_limit_rate_after` | те же | размер | сколько байт отдать без лимита; по умолчанию 1 МиБ |
| `mp4_buffer_size` | те же | размер | начальное окно разбора `moov`; по умолчанию 512 КиБ |
| `mp4_max_buffer_size` | те же | размер | потолок буфера `moov`; по умолчанию 10 МиБ |
| `image_filter` | `location` | `off` \| `test` \| `size` \| `rotate 90\|180\|270` \| `resize ширина высота` \| `crop ширина высота` | фильтр картинки; сторона от 1 до 4096 |
| `image_filter_jpeg_quality` | `http`, `server`, `location` | `1..100` | качество JPEG |
| `image_filter_webp_quality` | те же | `1..100` | качество WebP |
| `image_filter_sharpen` | те же | число | резкость |
| `image_filter_interlace` | те же | `on` \| `off` | progressive JPEG, Adam7 PNG, interlaced GIF |
| `image_filter_transparency` | те же | `on` \| `off` | сохранять прозрачность |
| `xslt_stylesheet` | `location` | путь и параметры | таблица стилей; несколько директив идут цепочкой |
| `xslt_param` | `http`, `server`, `location` | имя и значение | параметр XSLT |
| `xslt_string_param` | те же | имя и строка | строковый параметр |
| `xslt_types` | те же | MIME | типы XSLT |
| `xslt_last_modified` | те же | `on` \| `off` | Last-Modified преобразованного ответа |
| `xml_external_entities` | те же | `on` \| `off` | внешние сущности |
| `xml_entities` | те же | путь | локальный DTD |

PROPFIND Depth infinity — 403. Картинки сохраняют исходный формат. `mp4_limit_rate` действует на ответ модуля `mp4` с параметром `start=`.

## GeoIP

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `geoip_country` | `http` | путь MMDB | страна |
| `geoip_city` | `http` | путь MMDB | город |
| `geoip_org` | `http` | путь MMDB | организация |
| `geoip_proxy` | `http` | адрес или сеть | доверенный источник `X-Forwarded-For` |
| `geoip_proxy_recursive` | `http` | `on` \| `off` | пройти цепочку |

Старый формат `.dat` не читается. В `stream` принимаются `geoip_country`, `geoip_city` и `geoip_org`. HTTP отдаёт `$geoip_country_code`, `$geoip_country_code3`, `$geoip_country_name`, `$geoip_city` и поля города: код и имя страны, континент, регион, индекс, широта, долгота, DMA и area.

## OpenTelemetry

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `otel_exporter` | `http` | блок | экспортёр; нужен `endpoint` |
| `otel_service_name` | `http` | имя | имя сервиса |
| `otel_trace` | `http`, `server`, `location` | `on` \| `off` | трассировка |
| `otel_trace_context` | те же | `ignore` \| `extract` \| `inject` \| `propagate` | контекст трассы |
| `otel_span_name` | те же | шаблон | имя спана |
| `otel_span_attr` | те же | имя и значение | атрибут спана |
| `otel_resource_attr` | `http` | имя и значение | атрибут ресурса |

В блоке `otel_exporter`:

| Директива | Параметры | Смысл |
|---|---|---|
| `endpoint` | `host:port` или `http://`/`https://` без пути | адрес коллектора |
| `trusted_certificate` | путь | корни TLS к коллектору |
| `header` | имя и значение | заголовок; не больше 16 штук и 8192 байт значений |
| `interval` | время | период отправки, от 10 мс до 3600 с; по умолчанию 5 с |
| `batch_size` | `1..2048` | размер пачки; по умолчанию 512 |
| `batch_count` | `1..16` | число пачек; по умолчанию 4 |

Любое явное `otel_trace` требует `otel_exporter` в `http`. Атрибут `http.target` содержит только путь запроса, без query и fragment. Встроенная трассировка процесса включается переменными окружения, не этими директивами: см. [user.md](../user.md).
