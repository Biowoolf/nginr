# Дополнения

Руководство: [user.md](../user.md). Директивы: [directives/extra.md](../directives/extra.md). Функции дополнений: [architecture.md](../architecture.md).

## Назначение

Список каталога, случайный файл, страница статуса, Referer, подписанная ссылка, кука идентификации, WebDAV, перемотка FLV и MP4, фильтр картинок, XSLT и локальная база MaxMind. Ветка файла держит путь внутри `root` или `alias`.

## Поведение

`autoindex` по умолчанию выключен. Включённый каталог отдаёт список. `autoindex_format` принимает `html`, `json`, `jsonp` и `xml`. `autoindex_exact_size` и `autoindex_localtime` действуют только на HTML.

`random_index` берёт из каталога один обычный файл. Пустой каталог — 403.

`stub_status` отдаёт текстовую страницу счётчиков. Active connections — живое число соединений. Reading, Writing и Waiting остаются 0.

`valid_referers` задаёт допустимые источники. `$invalid_referer` равен `1`, если источник не подошёл. Для статики и WebDAV неверный Referer даёт 403. Прокси сам по Referer не блокирует.

`empty_gif` только в `location`. Ответ — GIF 1×1, 43 байта. GET и HEAD, остальные методы — 405.

`secure_link_secret` проверяет MD5 пути в URI. Несовпадение — 403. Современные `secure_link` и `secure_link_md5` тоже принимаются.

`userid on` ставит куку идентификации. Повтор с этой кукой её не заменяет. `userid log` куку не ставит.

`dav_methods` включает PUT, DELETE, MKCOL, COPY, MOVE и PROPFIND. GET и HEAD остаются обычным файлом. `dav_access` задаёт права создаваемых файлов и каталогов. PROPFIND Depth 0 и 1 отдаёт живые свойства. Depth infinity — 403.

`flv` с `start=` отдаёт префикс FLV и хвост файла с этого байта. `mp4` с `start=` ищет `moov` в первом 1 МиБ и отдаёт хвост с запрошенного времени.

`image_filter` принимает `off`, `test`, `size`, `rotate`, `resize` и `crop`. `test` и `size` читают заголовок JPEG, PNG, GIF или WebP. Поворот, размер и обрезка сохраняют исходный формат. Качество JPEG задаёт `image_filter_jpeg_quality`, WebP — `image_filter_webp_quality`.

`xslt_stylesheet` применяет стили по порядку. Внешняя сущность, сеть и стиль вне каталога дают 500. `xml_entities` подключает локальный DTD. `xslt_last_modified off` очищает Last-Modified и ETag преобразованного ответа.

`geoip_country`, `geoip_city` и `geoip_org` читают локальный MMDB. Поиск идёт по адресу клиента после `real_ip`. `geoip_proxy` задаёт доверенные адреса для `X-Forwarded-For`. База из сети не скачивается.

Директивы OpenTelemetry описаны в [справочнике](../directives/extra.md) и в [руководстве](../user.md).

## Журнал

Тело запроса в журнал не пишется.
