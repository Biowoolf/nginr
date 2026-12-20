# План внедрения оставшихся компонентов

Дата: 2026-12-17.

Открытый набор этапов 1–18 уже работает. Этот план — очередь после срезов, которые доводят уже начатую функциональность до конечного контракта. Plus, njs/Perl/Lua, Brotli/zstd, настоящий sendfile, HTTP/2 push и полный набор шифров OpenSSL в очередь не входят.

## Закрыто в этом проходе

- Первый срез кэша FastCGI: `fastcgi_cache_path`, `fastcgi_cache`, `fastcgi_cache_key`, `fastcgi_cache_valid`, `fastcgi_cache_methods` на общем `CacheZone`. Кэш только при буферизации, свежий HIT без второго accept, без `fastcgi_cache_valid` запись не сохраняется. Общая зона с `proxy_cache_path` работает в любом порядке директив. Ревью принято после исправления порядка общей зоны.
- `fastcgi_cache_lock`, timeout и age на общем lock зоны. Холодный промах заполняет один запрос, ожидающий получает HIT или после timeout идёт на апстрим без записи. Ревью принято. Stale, bypass, `min_uses`, revalidate и кэш SCGI/uWSGI остаются вне среза.
- `fastcgi_cache_use_stale` с теми же термами, что у proxy. Просроченная запись держится до ответа апстрима и не берёт lock. Совпавший `error`, `timeout`, `invalid_header` или `http_*` отдаёт сохранённое тело. `updating` без фонового обновления сразу stale не отдаёт. Ревью принято. Bypass, `min_uses`, revalidate и кэш SCGI/uWSGI остаются вне среза.
- `fastcgi_cache_bypass`, `fastcgi_no_cache` и `fastcgi_cache_min_uses` с теми же правилами, что у proxy. Bypass не читает кэш и сохраняет ответ без порога. `no_cache` не сохраняет. По умолчанию `min_uses` равен 1. Ревью принято. Revalidate и кэш SCGI/uWSGI остаются вне среза.
- `fastcgi_cache_revalidate on|off`, по умолчанию off. Просроченная запись с `ETag` или `Last-Modified` уходит на апстрим условным запросом. 304 отдаёт сохранённое тело и обновляет срок. Ревью принято. Кэш SCGI/uWSGI остаётся вне среза.
- Первый срез кэша SCGI/uWSGI: `scgi_cache_path`/`uwsgi_cache_path`, `*_cache zone|off`, `*_cache_key`, `*_cache_valid` и `*_cache_methods` на общем `CacheZone`. Кэш только при буферизации, свежий HIT без второго accept, без `*_cache_valid` запись не сохраняется. Общая зона с proxy и FastCGI работает в любом порядке директив. Ревью принято. Lock, stale, bypass, `min_uses` и revalidate для SCGI/uWSGI остаются вне среза.
- `scgi_cache_lock`/`uwsgi_cache_lock`, timeout и age на общем lock зоны. Холодный промах заполняет один запрос, ожидающий получает HIT или после timeout идёт на апстрим без записи. Ревью принято. Stale, bypass, `min_uses` и revalidate для SCGI/uWSGI остаются вне среза.
- `scgi_cache_use_stale`/`uwsgi_cache_use_stale` с теми же термами, что у FastCGI. Просроченная запись держится до ответа апстрима и не берёт lock. Совпавший `error`, `timeout`, `invalid_header` или `http_*` отдаёт сохранённое тело. `updating` без фонового обновления сразу stale не отдаёт. Ревью принято. Bypass, `min_uses` и revalidate для SCGI/uWSGI остаются вне среза.
- `scgi_cache_bypass`/`uwsgi_cache_bypass`, `*_no_cache` и `*_cache_min_uses` с теми же правилами, что у FastCGI. Bypass не читает кэш и сохраняет ответ без порога. `no_cache` не сохраняет. По умолчанию `min_uses` равен 1. Ревью принято. Revalidate для SCGI/uWSGI остаётся вне среза.
- `scgi_cache_revalidate`/`uwsgi_cache_revalidate on|off`, по умолчанию off. Просроченная запись с `ETag` или `Last-Modified` уходит на апстрим условным запросом. 304 отдаёт сохранённое тело и обновляет срок. Буферизованный 304 без `Content-Length` принимается как пустое тело. Ревью принято. Фоновое обновление кэша приложений остаётся вне среза.
- `*_cache_background_update on|off` для FastCGI, SCGI и uWSGI, по умолчанию off. Вместе с `*_cache_use_stale updating` просроченный GET сразу отдаёт сохранённое тело, запись обновляет одна фоновая задача. Фоновый запрос сохраняет параметры исходного запроса. Ревью принято после снимка состояния запроса. Purge, кэш memcached, request replay и остальные buffering-директивы остаются вне среза.
- `*_request_buffering on|off` для FastCGI, SCGI и uWSGI, по умолчанию on. `on` читает тело клиента до апстрима. `off` стримит тело. FastCGI chunked не выдумывает `CONTENT_LENGTH`. После начала тела повтор запрещён, в том числе на свежем соединении пула FastCGI. SCGI и uWSGI при неизвестной длине chunked сначала буферизуют тело. Ревью принято после запрета повтора пула. Purge, кэш memcached и остальные buffering-директивы остаются вне среза.
- `*_ignore_headers` для FastCGI, SCGI и uWSGI принимает те же девять полей, что `proxy_ignore_headers`. Кэш смотрит исходные заголовки апстрима: `Set-Cookie`, `Vary: *`, запрещающий `Cache-Control`, `X-Accel-Expires: 0` и `X-Accel-Buffering: no` не сохраняют ответ, пока поле не указано в ignore. Срок из заголовка может заменить `*_cache_valid`. Ревью принято. Переключение уже буферизованного ответа на поток при `X-Accel-Buffering: no` остаётся вне среза. Purge, кэш memcached и остальные buffering-директивы остаются вне среза.
- `*_buffer_size`, `*_buffers` и `*_busy_buffers_size` для FastCGI, SCGI и uWSGI. Без директив сохраняются прежние пределы 64 КиБ и 8 МиБ. Полный заголовок длиннее `*_buffer_size` отвергается, в том числе если он пришёл одним чтением. `*_buffers` задаёт память буферизованного тела. `*_busy_buffers_size` проверяется при слиянии. Ревью принято после проверки полного заголовка SCGI и uWSGI. Временные файлы, сокет, `send_lowat`, purge и кэш memcached остаются вне среза.
- `*_temp_path`, `*_max_temp_file_size` и `*_temp_file_write_size` для FastCGI, SCGI и uWSGI. При буферизации тело длиннее памяти уходит во временный файл и отдаётся с кодом 200, если размер не больше `*_max_temp_file_size`. `0` даёт 502. FastCGI сравнивает с памятью только тело. После ответа временный файл удаляется. Ревью принято после отделения CGI-заголовка FastCGI от тела. Сокет, `send_lowat`, purge и кэш memcached остаются вне среза.
- `*_socket_rcvbuf`, `*_socket_sndbuf` и `*_send_lowat` для FastCGI, SCGI и uWSGI. По умолчанию `0`. `0` отменяет унаследованное ненулевое значение. Ненулевые буферы ставятся на новом TCP-соединении. Ключ пула FastCGI включает эти значения. `*_send_lowat` хранится и на сокет не действует. Ревью принято. Purge, кэш memcached, момент отдачи по `*_busy_buffers_size` и переключение на поток при `X-Accel-Buffering: no` остаются вне среза.
- Момент отдачи по `*_busy_buffers_size` для FastCGI, SCGI и uWSGI. При `*_buffering on` клиент начинает получать тело после busy байт, после конца ответа или когда память заполнена и временные файлы запрещены. Кэш сохраняет только полное успешное тело. Отдача просроченной записи по `*_cache_use_stale` завершает фоновое чтение busy-ответа. Ревью принято. Purge, кэш memcached и переключение на поток при `X-Accel-Buffering: no` остаются вне среза.
- `X-Accel-Buffering` для FastCGI, SCGI и uWSGI. После полного заголовка `no` отдаёт тело потоком, `yes` буферизует ответ. Ignore, неизвестное значение и отсутствие поля оставляют режим из конфига. Потоковый ответ с `no` в кэш не пишется. Ревью принято. Purge и кэш memcached остаются вне среза: в открытом nginx директивы `memcached_cache` нет.
- DNS-04: HTTP `server hostname service=... resolve` запрашивает SRV, соединяется с портом записи и выбирает адреса по priority и weight nginx. Повторная ошибка DNS сохраняет последние адреса. Обычный `resolve` без `service=` не менялся. `resolve` без `zone` по-прежнему принимается. Ревью принято.
- P2-08 TLS-ALPN-01: `challenge tls-alpn-01` и `tls-alpn` отвечают на TCP `listen ssl` сертификатом проверки с ALPN `acme-tls/1`. Порт 80 для этой проверки не нужен. HTTP-01 не менялся. DNS-01 по-прежнему не принимается. Ревью принято.
- HTTP и stream `proxy_bind` принимают шаблон с известными переменными. Раскрытие идёт на новой попытке соединения, затем значение разбирается как литеральный IP. Ключ пула включает раскрытый адрес. `auth_request` раскрывает шаблон с `set` и `map`. `transparent` и `proxy_bind_dynamic` не входят в этот срез. Ревью принято, тесты bind и auth_request прошли.
- Stream `split_clients` на уровне `stream`: те же правила, что HTTP и соседние `map`/`geo`. Тесты `stream_split_clients_accepts_stream_names_and_rejects_conflicts` и `stream_split_clients_selects_stable_arms_from_remote_addr`.
- SSI `if`/`elif`: `&&` и `||`, одинаковый приоритет, слева направо, короткое замыкание. Тест `if_and_or_are_left_associative_and_short_circuit`. `~` и арифметика остаются вне контракта.
- Stream `proxy_requests` / `proxy_responses`: UDP-сокет на адрес и порт клиента, лимит датаграмм клиента и лимит ответов. Пропущенный `proxy_responses` читает ровно один ответ. TCP директивы принимает и игнорирует. Ревью принято, 12 тестов прошли.
- Почтовый `XCLIENT NAME` через PTR и прямое подтверждение адреса. Без резолвера остаётся `[UNAVAILABLE]`. Ревью принято, тесты PTR и диалога прошли.
- Несколько `xslt_stylesheet`: список на уровень, цепочка преобразований, ошибка середины даёт 500. Ревью принято, тесты цепочки прошли.
- `auth_http` `Client-Host` сразу после `Client-IP`: непустое `header_safe` имя сервера, иначе `nginr`. Пробел в имени допустим. Ранний отказ без пароля остаётся.
- `sticky route`: `$request_uri`, `$uri`, `$remote_addr`, `$arg_имя`, `$cookie_имя`. Совпадение только с `route=` сервера, без `Set-Cookie`. `sticky learn` остаётся отклонённым. Ревью принято, тесты выбора и разбора прошли.
- `scgi_buffering` и `uwsgi_buffering`: тот же смысл, что у `fastcgi_buffering`, но без пула. `on` требует `Content-Length` и режет тело длиннее 8 МиБ. `off` стримит, в том числе без длины. `memcached_buffering` остаётся ошибкой. Ревью принято, тесты прошли.
- Stream `access_log syslog:` уже принимается общим разбором и пишется в датаграмму. Тест `stream_access_log_reuses_syslog_destination`. Новый срез не нужен.
- `ssl_stapling_file`: файл OCSP читается один раз при разборе, не длиннее 64 КиБ, байты уходят в сертификат. Сеть и `ssl_stapling` не включаются. Ревью принято, тесты разбора и сборки прошли.
- `ssl_stapling on|off` в `http` и `server`. При `on` и без файла загрузка запрашивает OCSP по AIA `http://` и кладёт ответ в сертификат. Файл важнее сети. Отказ responder не мешает HTTPS. Ревью принято. Stream/mail `ssl_stapling` остаются вне среза.
- `ssl_stapling_verify on|off` в `http` и `server`. По умолчанию `off`. При `on` файл и сетевой staple ставятся только после проверки Basic OCSP, serial листа, CertID, статуса good и подписи издателя или делегированного OCSP-responder. Провал проверки оставляет staple пустым и не мешает HTTPS. Ревью принято. Stream/mail `ssl_stapling` остаются вне среза.
- Проверка `thisUpdate`/`nextUpdate` у staple при `ssl_stapling_verify on`. Правила те же, что у клиентского OCSP: запас 300 секунд для `thisUpdate`, просроченный `nextUpdate` отвергается, отсутствующий `nextUpdate` допустим. Провал оставляет staple пустым. Ревью принято. Stream/mail `ssl_stapling` остаются вне среза.
- Stream `ssl_stapling`, `ssl_stapling_file`, `ssl_stapling_verify` и `ssl_stapling_responder`. Правила файла, сети и проверки те же, что у HTTP. Ревью принято. Stream `ssl_ocsp*` остаются вне среза. Mail SSL nginx не содержит stapling.
- Stream `ssl_ocsp on|off|leaf`. Правила те же, что у HTTP: `on` и `leaf` требуют `ssl_verify_client on|optional`, после принятой клиентской цепочки сервер запрашивает OCSP по AIA `http://`, провал закрывает рукопожатие. Ревью принято. Stream `ssl_ocsp_responder` и `ssl_ocsp_cache` остаются вне среза. Mail SSL nginx не содержит OCSP.
- Stream `ssl_ocsp_responder url`. URL `http://` подменяет AIA для клиентского OCSP. Клиент без AIA может пройти проверку через override. Ревью принято. Stream `ssl_ocsp_cache` остаётся вне среза. Mail SSL nginx не содержит OCSP.
- Stream `ssl_ocsp_cache off|shared:name:size`. По умолчанию `off`. `shared` хранит уже проверенный клиентский OCSP в зоне процесса. Повторное рукопожатие с тем же сертификатом не запрашивает responder, пока запись жива. Ревью принято. Mail SSL nginx не содержит OCSP.
- Staple сертификата ACME. После выпуска или обновления действуют те же правила `ssl_stapling`, файла, проверки и responder, что у сертификата из файла. Файл важнее сети. Провал оставляет staple пустым. Ревью принято. Фоновое обновление staple остаётся вне среза.
- Фоновое обновление сетевого staple. При `ssl_stapling on` и без файла повторный запрос идёт по `nextUpdate` или через 300 секунд. Успех подменяет OCSP в живых слотах HTTP, stream и ACME. Файл из сети не обновляется. Ревью принято.
- `ssl_ocsp on|off|leaf` в `http` и `server`. По умолчанию `off`. `on` и `leaf` требуют `ssl_verify_client on|optional`. После принятой клиентской цепочки сервер запрашивает OCSP по AIA `http://`. `leaf` проверяет клиентский сертификат, `on` проверяет цепочку кроме корня. Провал проверки закрывает рукопожатие. Ревью принято. `ssl_ocsp_cache` и stream/mail `ssl_ocsp` остаются вне среза.
- `ssl_ocsp_responder url` в `http` и `server`. URL `http://` подменяет AIA для клиентского OCSP. Клиент без AIA может пройти проверку через override. Ревью принято. `ssl_ocsp_cache` и stream/mail `ssl_ocsp_responder` остаются вне среза.
- `ssl_stapling_responder url` в `http` и `server`. URL `http://` подменяет AIA для сетевого staple. Сертификат без AIA может получить staple. Файл важнее override. Ревью принято. `ssl_ocsp_cache` и stream/mail `ssl_stapling_responder` остаются вне среза.
- `ssl_ocsp_cache off|shared:name:size` в `http` и `server`. По умолчанию `off`. `shared` хранит уже проверенный клиентский OCSP в зоне процесса. Повторное рукопожатие с тем же сертификатом не запрашивает responder, пока запись жива. Ревью принято. Stream/mail `ssl_ocsp_cache` остаются вне среза.
- Прокси по HTTP/3: тело дочитывается до апстрима (413/408/400 без соединения), путь после rewrite как у HTTP/1, `proxy_ignore_client_abort on` дочитывает ответ после обрыва QUIC. gRPC, приложения, `CONNECT` и новые QUIC-опции не входят. Ревью приняло контракт после исправления обрыва. Тесты тела, 413, gRPC 501 и дочитывания после отмены прошли.
- TRACE-UNIFY-01: HTTP/1, HTTP/2 и HTTP/3 на установленном TLS берут `trace_id` рукопожатия. Входящий `traceparent` остаётся своим трейсом. Имена сертификатов в атрибуты не пишутся. Ревью принято, тест `http_request_span_uses_tls_parent_unless_traceparent` прошёл.

Срез `image_filter` закрыт: исходный формат сохраняется, `interlace on`, `transparency on` и `image_filter_webp_quality` принимаются. HTTP GeoIP закрыт: `geoip_org`, `$geoip_org`, `geoip_proxy` и `geoip_proxy_recursive`. `proxy_bind transparent` закрыт для HTTP и stream: без права соединение не подменяется обычным bind.

## Как вести работу

Один владелец `src/nginx_conf.rs`. Всё, что правит парсер, идёт по очереди. Параллельно можно брать только срезы в других каталогах. Субагент — low reasoning, с полным контрактом: файлы, текущие функции, семантика, тесты и явные исключения. Сборку и общий прогон делает интегратор.

## Волна 1. Довести начатое

Один парсерный срез за раз. Рядом с ним можно вести только строку «параллельно».

| Срез | Зачем | Файлы | Параллельно с парсером |
|---|---|---|---|
| Interlace и transparency `image_filter` | Закрыт: формат совпадает с исходным, `on` пишет progressive JPEG, Adam7 PNG и interlaced GIF, WebP кодируется с `image_filter_webp_quality` | `src/nginx_conf.rs`, `src/extra/image_filter.rs` | нет, общий парсер |
| AUTH-04 | Закрыт: константное `secure_link`, хеш длиннее 24 и срок `0`. Legacy `secure_link_secret` не менялся | `src/nginx_conf.rs`, `src/extra/tests.rs`, `src/vars/tests.rs` | нет |

После волны 1 P2-05 по картинкам закрыт. Поля GeoIP закрыты: HTTP `geoip_org`, `$geoip_org`, `geoip_proxy`, `geoip_proxy_recursive`. `proxy_bind transparent` закрыт. Тихий JSON и protobuf A/B TRACE-PERF-01 5×30 с выполнен; 30-минутный JSON soak на `proxy_pooled` и `grpc` выполнен. Default `errors`, JSON и очередь 1024 не менялись. Heap и soak protobuf/queue256 остаются открытыми. P2-02 остаётся без нескольких стилей XSLT, если этот срез не взят. Stream GeoIP MMDB закрыт в объёме HTTP: `geoip_country`, `geoip_city`, `$geoip_country_code`, `$geoip_city`. Stream `geoip_org` и proxy-директивы остаются отклонёнными.

## Волна 2. Очередь парсера

Закрыта: `sticky route`, буферизация SCGI/uWSGI, уже готовый stream syslog и `ssl_stapling_file`. Первый сетевой срез `ssl_stapling on` закрыт: HTTP и server при загрузке запрашивают OCSP по AIA `http://`. `ssl_stapling_verify` закрыт: при `on` staple ставится только после проверки ответа. `ssl_ocsp` закрыт: клиентский сертификат проверяется по AIA `http://`. `ssl_ocsp_responder` закрыт: override URL подменяет AIA. `ssl_stapling_responder` закрыт: override URL подменяет AIA staple. `ssl_ocsp_cache` закрыт: зона процесса хранит проверенный клиентский OCSP. Сроки staple при `ssl_stapling_verify on` закрыты. Stream `ssl_stapling*` закрыт. Stream `ssl_ocsp` закрыт. Stream `ssl_ocsp_responder` закрыт. Stream `ssl_ocsp_cache` закрыт. Staple сертификата ACME закрыт. Фоновое обновление сетевого staple закрыто. Mail SSL nginx не содержит stapling и OCSP.

## Волна 3. Новые крупные компоненты

Их не мешать с волной 2, если каталог совпадает.

- **P2-03 кэш приложений.** Закрыты FastCGI path/zone/key/valid/methods, lock, use_stale, bypass, `no_cache`, `min_uses`, revalidate, `*_cache_background_update`, `*_request_buffering`, `*_ignore_headers`, `*_buffer_size`/`*_buffers`/`*_busy_buffers_size`, `*_temp_path`/`*_max_temp_file_size`/`*_temp_file_write_size`, `*_socket_rcvbuf`/`*_socket_sndbuf`/`*_send_lowat`, момент отдачи по `*_busy_buffers_size`, `X-Accel-Buffering`, первый срез кэша SCGI/uWSGI, lock, use_stale, bypass, `no_cache`, `min_uses` и revalidate. Кэш memcached не входит: в открытом nginx директивы `memcached_cache` нет, имя по-прежнему отвергается. Не вместе с правкой `upstream.rs`. TRACE-UNIFY-01 закрыт.
- **DNS-04 SRV.** Закрыт: `server hostname service=... resolve` в HTTP `upstream`. Stream, `zone` и Plus не входят.
- **P2-08 TLS-ALPN-01.** Закрыт: challenge на TCP-рукопожатии. DNS-01 не входит.
- **P2-04 остаток.** Переменные в `proxy_bind` открытого nginx закрыты. `transparent` закрыт: опция ставится до bind, без права обычный bind не подставляется. `proxy_bind_dynamic` — директива Plus и в очередь не входит. Stream GeoIP MMDB закрыт в объёме двух переменных HTTP. PTR для `XCLIENT NAME` и `Client-Host` в `auth_http` закрыты. SMTP без пароля соединяется с backend и отказывает перед `AUTH PLAIN`; POP3 и IMAP отказывают до connect.

Наблюдаемость без парсера, в любое окно кроме общего каталога:

- TRACE-PERF-01: тихий JSON и protobuf A/B 5×30 с на `grpc`, `http` и `proxy_pooled` выполнен. 30-минутный JSON soak на `proxy_pooled` и `grpc` выполнен. Default `errors`, JSON и очередь 1024 не менялись. Heap-профиль и soak protobuf/queue256 остаются открытыми.
- TRACE-EDGE-01: жизненный цикл `stream.udp.worker` закрыт тестом завершения спана.

## Упаковка

Не блокирует функциональные волны. Публикацию держат лицензия, ключи и registry — это решение владельца, не срез кода.

Локально сделано: pin digest базовых образов release (PKG-D0), glibc baseline 2.34 и обновление deb `0.1.0-1` → `0.1.0-2` с сохранением conffile (PKG-D1), smoke TLS/8443 HTTP/2 и HTTP/3 уже собранного образа (PKG-D2), распаковка Windows zip и запуск `--version`/`--test`/HTTP без MSI (PKG-D3), локальные apt/rpm репозитории на временном ключе и локальном HTTP (PKG-D4). Публичный тег, LICENSE, ключи владельца и хостинг остаются решением владельца. D0–D4 не приняты.

## Не делать

NGINX Plus (API, JWT, health-check, queue, cache_purge), njs/Perl/Lua и `load_module`, Brotli/zstd, настоящие sendfile/aio/directio, HTTP/2 server push, полный профиль шифров OpenSSL, реальная подпись и публикация без решения владельца. Рефакторинг `nginx_conf.rs` и `http.rs` — только в окно, когда эти файлы никто не меняет по функции.
