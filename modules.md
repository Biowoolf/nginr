# Модули и основная функциональность

Снято: 2026-12-12
Источник: первые абзацы страниц модулей на nginx.org. Директивы в этот файл не входят, они в `inventory.md`.

Издание стоит в скобках. «Не в сборке по умолчанию» — так написано на странице модуля. Часть остальных модулей тоже собирается отдельным флагом; это не повторяется у каждой строки.

## Основная функциональность

nginx делает тринадцать вещей. Модуль ниже — это кусок одной из них. Одинаковые модули `http` и `stream` — одна функция на двух корнях конфига.

1. Процесс, журнал ошибок, подключение файлов конфига.
2. HTTP-сервер: виртуальный хост, `location`, файл, каталог, лимиты, редирект, заголовки, сжатие.
3. Прокси к другому серверу: HTTP, FastCGI, SCGI, uwsgi, gRPC, memcached, CONNECT.
4. Группа серверов и выбор, кому отдать запрос.
5. TLS, HTTP/2, HTTP/3, выпуск сертификата.
6. Кто имеет доступ: сеть, пароль, внешняя проверка, лимиты.
7. Переменные и изменение URI.
8. Правка тела ответа.
9. Видео и картинки.
10. Журнал запросов и статус.
11. Прокси TCP, UDP и UNIX-сокета.
12. Прокси IMAP, POP3 и SMTP.
13. Лицензия NGINX Plus.

Perl, njs и Google Performance Tools в этот список не входят: в срезе `dropped.md` они сняты как чужой рантайм и инструмент разработчика nginx.

## 1. Процесс

- `ngx_core_module` — открытый. Мастер и воркеры, журнал ошибок, `include`, блок `events`.
- `ngx_google_perftools_module` — открытый, для разработчиков nginx. Профилирование воркера. Снят в срезе.

## 2. HTTP-сервер

- `ngx_http_core_module` — открытый. Слушает адрес, выбирает сервер и `location`, отдаёт файл (`root`, `alias`, `try_files`), ограничивает тело, заголовки, скорость и время, отвечает ошибкой и редиректом.
- `ngx_http_index_module` — открытый. Для URL со слэшем на конце ищет индексный файл.
- `ngx_http_autoindex_module` — открытый. Если индекса нет, показывает список каталога.
- `ngx_http_random_index_module` — открытый. Берёт случайный файл каталога как индекс.
- `ngx_http_headers_module` — открытый. Добавляет `Expires`, `Cache-Control` и произвольные заголовки ответа.
- `ngx_http_charset_module` — открытый. Ставит charset и перекодирует тело.
- `ngx_http_log_module` — открытый. Пишет журнал запросов.
- `ngx_http_gzip_module` — открытый. Сжимает ответ.
- `ngx_http_gzip_static_module` — открытый. Отдаёт уже сжатый файл `.gz`.
- `ngx_http_gunzip_module` — открытый. Распаковывает ответ клиенту без gzip.
- `ngx_http_browser_module` — открытый. Переменные по заголовку `User-Agent`.
- `ngx_http_empty_gif_module` — открытый. Отдаёт прозрачный GIF в один пиксель.
- `ngx_http_dav_module` — открытый. Методы WebDAV: PUT, DELETE, MKCOL, COPY, MOVE.

## 3. Прокси

Один приём, повторённый по протоколам: отдать запрос другому серверу, снять и добавить заголовки, выдержать таймаут, повторить на другом сервере, при необходимости закрыть TLS до него и положить ответ в кэш.

- `ngx_http_proxy_module` — открытый. Прокси HTTP.
- `ngx_http_fastcgi_module` — открытый. Прокси FastCGI.
- `ngx_http_scgi_module` — открытый. Прокси SCGI.
- `ngx_http_uwsgi_module` — открытый. Прокси uwsgi.
- `ngx_http_grpc_module` — открытый. Прокси gRPC. Нужен HTTP/2.
- `ngx_http_memcached_module` — открытый. Забирает готовый ответ из memcached по ключу.
- `ngx_http_tunnel_module` — открытый, с 1.31.0. Метод CONNECT, сквозное соединение.
- `ngx_http_mirror_module` — открытый. Фоновая копия запроса, ответ копии игнорируется.
- `ngx_http_slice_module` — открытый. Режет большой ответ на диапазоны, чтобы кэшировать его частями.

## 4. Группа серверов

- `ngx_http_upstream_module` — открытый. Группа, на которую ссылаются `proxy_pass`, `fastcgi_pass`, `uwsgi_pass`, `scgi_pass`, `memcached_pass`, `grpc_pass`. Выбор сервера: по кругу, по хэшу, по числу соединений, случайно. Часть методов раньше была только в Plus и уже в открытом коде. Очередь ожидания — директива только Plus.
- `ngx_http_upstream_hc_module` — Plus. Периодическая проверка живых серверов группы в разделяемой памяти.
- `ngx_stream_upstream_module` — открытый, не в сборке по умолчанию. Та же группа для потока TCP/UDP.
- `ngx_stream_upstream_hc_module` — Plus. Проверка живых серверов потока.
- `ngx_stream_zone_sync_module` — Plus. Синхронизация разделяемой памяти между узлами: липкие сессии, счётчики лимитов, пары ключ-значение.

## 5. TLS и версия HTTP

- `ngx_http_ssl_module` — открытый. HTTPS.
- `ngx_http_v2_module` — открытый. HTTP/2.
- `ngx_http_v3_module` — открытый. HTTP/3, на странице модуля назван экспериментальным.
- `ngx_http_acme_module` — исходники открыты. Выпуск сертификата по ACMEv2. Готовый пакет есть и в Plus.
- `ngx_stream_ssl_module` — открытый. TLS на потоковом прокси.
- `ngx_stream_ssl_preread_module` — открытый, не в сборке по умолчанию. Читает SNI и ALPN из ClientHello, не расшифровывая соединение.
- `ngx_mail_ssl_module` — открытый. TLS и STARTTLS у почтового прокси.

## 6. Доступ

- `ngx_http_access_module` — открытый. Разрешить или запретить по адресу клиента.
- `ngx_http_auth_basic_module` — открытый. Имя и пароль по HTTP Basic.
- `ngx_http_auth_request_module` — открытый. Подзапрос: 2xx пускает, 401 и 403 нет.
- `ngx_http_auth_jwt_module` — Plus. Проверка JWT, подпись и шифрование.
- `ngx_http_oidc_module` — Plus. Вход OpenID Connect, код авторизации.
- `ngx_http_auth_require_module` — Plus. Доступ по значению переменной, в том числе из других модулей доступа.
- `ngx_http_referer_module` — открытый. Отсекает запросы с чужим `Referer`.
- `ngx_http_realip_module` — открытый. Подменяет адрес клиента на адрес из заголовка.
- `ngx_http_secure_link_module` — открытый. Проверяет подпись ссылки и срок её жизни.
- `ngx_http_limit_conn_module` — открытый. Лимит числа соединений на ключ, обычно на IP.
- `ngx_http_limit_req_module` — открытый. Лимит частоты запросов, дырявое ведро.
- `ngx_http_userid_module` — открытый. Cookie, по которой узнают клиента.
- `ngx_stream_access_module` — открытый. Доступ по адресу для потока.
- `ngx_stream_limit_conn_module` — открытый. Лимит соединений потока.
- `ngx_stream_realip_module` — открытый. Адрес клиента из PROXY protocol.
- `ngx_mail_realip_module` — открытый. То же для почты.

## 7. Переменные и URI

- `ngx_http_rewrite_module` — открытый. Меняет URI регулярным выражением, возвращает редирект, выбирает конфиг по условию, задаёт переменную.
- `ngx_http_map_module` — открытый. Новая переменная по значению другой.
- `ngx_http_num_map_module` — Plus. То же по числу или диапазону.
- `ngx_http_geo_module` — открытый. Переменная по IP клиента, таблица в конфиге.
- `ngx_http_geoip_module` — открытый. Переменная по IP из базы MaxMind, с 1.31.7 ещё MMDB.
- `ngx_http_split_clients_module` — открытый. Переменная для A/B.
- `ngx_http_json_module` — открытый. Достаёт поля из JSON в переменной.
- `ngx_http_internal_redirect_module` — Plus. Внутренний редирект после проверки лимитов и доступа.
- `ngx_http_keyval_module` — Plus. Переменная из пары ключ-значение, которой управляет API.
- `ngx_http_js_module` — открытый. Обработчики на JavaScript, движок njs. Снят в срезе.
- `ngx_http_perl_module` — открытый. Обработчики на Perl и вызовы из SSI. Снят в срезе.
- `ngx_stream_map_module`, `ngx_stream_num_map_module`, `ngx_stream_geo_module`, `ngx_stream_geoip_module`, `ngx_stream_split_clients_module`, `ngx_stream_set_module`, `ngx_stream_keyval_module`, `ngx_stream_js_module` — те же роли на корне `stream`. `num_map` и `keyval` — Plus. njs снят в срезе.

## 8. Тело ответа

- `ngx_http_addition_module` — открытый, не в сборке по умолчанию. Текст до и после ответа.
- `ngx_http_sub_module` — открытый. Замена одной строки на другую.
- `ngx_http_ssi_module` — открытый. Команды SSI в ответе. Набор команд на странице модуля назван неполным.
- `ngx_http_xslt_module` — открытый. Преобразование XML таблицами стилей.

## 9. Видео и картинки

- `ngx_http_mp4_module` — открытый. Перемотка MP4 с сервера.
- `ngx_http_flv_module` — открытый. То же для FLV.
- `ngx_http_image_filter_module` — открытый. Изменение JPEG, GIF, PNG и WebP.
- `ngx_http_hls_module` — Plus. Нарезка MP4 и MOV в HTTP Live Streaming.
- `ngx_http_f4f_module` — Plus. Adobe HTTP Dynamic Streaming.

## 10. Журнал и статус

- `ngx_http_stub_status_module` — открытый. Короткий статус: соединения и запросы.
- `ngx_http_status_module` — исторический Plus, заменён API.
- `ngx_http_api_module` — Plus. REST: статус, состав группы серверов и пары ключ-значение без перезагрузки.
- `ngx_http_upstream_conf_module` — исторический Plus, заменён тем же API.
- `ngx_http_session_log_module` — Plus. Журнал сессии из нескольких запросов, а не каждого запроса.
- `ngx_stream_log_module` — открытый. Журнал сессии потока.
- `ngx_otel_module` — исходники открыты. Трассировка OpenTelemetry, контекст W3C, выгрузка OTLP/gRPC. Готовый пакет есть и в Plus.
- `ngx_http_db_module` — Plus. Ответ HTTP — значение из базы по ключу.

## 11. Поток TCP и UDP

Корень `stream` не входит в сборку по умолчанию.

- `ngx_stream_core_module` — сервер потока: адрес, имя, чтение начала соединения до выбора сервера.
- `ngx_stream_proxy_module` — прокси TCP, UDP и UNIX-сокета.
- `ngx_stream_pass_module` — отдать уже принятое соединение другому слушающему сокету: `http`, `stream` или `mail`.
- `ngx_stream_return_module` — отправить клиенту заданное значение и закрыть соединение.
- `ngx_stream_ssl_preread_module` — выбор сервера по SNI без расшифровки. Описан в разделе TLS.
- `ngx_stream_mqtt_preread_module` — Plus. Читает CONNECT у MQTT 3.1.1 и 5.0: имя пользователя, идентификатор клиента.
- `ngx_stream_mqtt_filter_module` — Plus. Разбор MQTT 3.1.1 и 5.0.

Остальные модули потока стоят в разделах доступа, переменных, группы серверов и журнала.

## 12. Почта

Корень `mail` не входит в сборку по умолчанию. nginx не хранит почту: он принимает IMAP, POP3 или SMTP, проверяет логин и соединяет клиента с сервером.

- `ngx_mail_core_module` — блок `mail`, адрес и протокол.
- `ngx_mail_imap_module` — IMAP: методы входа и capabilities.
- `ngx_mail_pop3_module` — POP3.
- `ngx_mail_smtp_module` — SMTP.
- `ngx_mail_auth_http_module` — логин проверяет внешний HTTP-сервис.
- `ngx_mail_proxy_module` — соединение с почтовым сервером после проверки, XCLIENT и PROXY protocol.
- `ngx_mail_ssl_module` и `ngx_mail_realip_module` — в разделах TLS и доступа.

## 13. Лицензия

- `ngx_mgmt_module` — Plus, обязателен для экземпляра Plus с R33. Проверка лицензии и отчёт об использовании. Запросы клиентов не обрабатывает.
