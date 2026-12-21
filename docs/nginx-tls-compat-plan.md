# nginx TLS compatibility: ADR и план P0-05/P0-06

**Статус (обновлён 2026-12-15):** P0-05 (поддержанные директивы серверного TLS; P0-05-0 — итерация 28, остальное — итерация 30) и P0-06 (HTTPS к upstream, итерация 29) **реализованы**. Разделы 1–8 — исходный design review и матрица решений; фактическое состояние — в разделах 10–11.
**Область:** серверный TLS-профиль P0-05 и HTTPS к обычному HTTP/1.1 upstream P0-06 из [nginx-gap-plan.md](nginx-gap-plan.md). OCSP, TLS для stream/mail и HTTP/2/3 к обычному upstream сюда не входят.

Документ фиксирует не «как назвать директивы», а какой контракт nginr берётся исполнить. Три исхода для директивы:

- **ENFORCED** — значение проверяется и действительно управляет rustls или политикой nginr.
- **SHIM** — принимается только узкая форма; ограничение явно пишется в WARN при старте и в документации. Молчаливого no-op нет.
- **REJECT** — ошибка конфигурации с именем директивы. Неизвестные значения и OpenSSL-выражения не «угадываются».

## 1. Исходный срез кода до реализации (design review)

Раздел фиксирует состояние до P0-05-0/P0-06 и сохранён как обоснование дизайна; актуальные изменения — в разделе 10.

### 1.1. Серверный TLS

- Один `ServerConfig` на слушающий адрес собирается в [`tls::finish`](../src/tls/). Он получает сертификаты через SNI-resolver, `ssl_protocols` только `TLSv1.2`/`TLSv1.3`, один клиентский CA и флаг HTTP/2 для ALPN. TLS 1.2/1.3 идут через `ring`; ALPN — `h2`+`http/1.1` или только `http/1.1`.
- [`parse_server`](../src/nginx_conf/mod.rs) принимает из TLS только `ssl_certificate`, `ssl_certificate_key`, `ssl_protocols`, `ssl_client_certificate`, `ssl_verify_client on|off`. `optional` и `optional_no_ca` отвергаются. [`check_ssl`](../src/nginx_conf/mod.rs) требует `ssl_client_certificate` ровно для `on`; при клиентской проверке используется строгий `WebPkiClientVerifier`.
- [`finish_group`](../src/nginx_conf/mod.rs) требует одинаковых `ssl_protocols` и `ssl_client_certificate` у всех `server` одного адреса. Несколько сертификатов задаются несколькими `server` с `server_name`, а не повторами `ssl_certificate` в одном `server`.
- HTTP-уровня наследования `ssl_*` сейчас нет: директивы разбираются только в `server`. Многие nginx-примеры кладут их в `server`, но `http { ssl_protocols ...; }` в nginx — другой контекст. Это нужно или реализовать в P0-05, или явно оставить ошибкой; в матрице ниже контекст `server`.
- **Закрыто в P0-05-0 (2026-12-15):** ранее [`quic_rustls`](../src/tls/) строил отдельный `ServerConfig` с `with_no_client_auth()`, поэтому при `listen ... ssl ... quic`, `http3 on` и `ssl_verify_client on` HTTP/3-клиент мог не предъявлять сертификат. Теперь `TlsSetup.client_verifier` — общий `WebPkiClientVerifier` для TCP TLS и QUIC/HTTP/3 (без CA оба используют `with_no_client_auth`, как раньше).
- Парольных ключей, OCSP и CRL сейчас нет. `ssl_trusted_certificate` существует только в контексте `acme_issuer`, а не как серверная директива.

### 1.2. HTTPS к обычному upstream

- [`parse_proxy_pass`](../src/nginx_conf/proxy.rs) прямо отвергает `https://`, переменные, userinfo и пути с `..`. `http://` хост превращается в `SocketAddr` или имя `upstream`; [`socket_with_port`](../src/nginx_conf/proxy.rs) знает только IP-литералы и `localhost` (он даёт `127.0.0.1`, не `::1`). DNS-резолвера нет.
- `ParsedPass` хранит только `SocketAddr`/имя группы и URI. Исходное имя хоста после преобразования в адрес теряется. `u`/upstream-узел — только `SocketAddr`.
- Пул в [`proxy/`](../src/proxy/) — `VecDeque<Idle>` в `upstream`-группе; ключ поиска сейчас только `addr`. Пул включается при `proxy.http_11 && group.keepalive > 0`; прямой `Target::Addr` не пулится. Поэтому добавление TLS только к `addr` недопустимо: один `upstream` может использоваться разными location с разными `proxy_ssl_name`, доверием и клиентским сертификатом.
- [`send_once`](../src/proxy/) делает `TcpStream::connect` под `proxy_connect_timeout`, затем hyper HTTP/1.1. `Outgoing` передаёт только адрес. `Host` по умолчанию и `HeaderVal::ProxyHost` вычисляются из выбранного `SocketAddr` (`proxy_host(addr)`), а не из логического `$proxy_host`. Для именованной группы это уже расходится с nginx: у nginx `$proxy_host` — имя из `proxy_pass`/upstream, а не адрес выбранного peer.
- Обрыв соединения до заголовков даёт 502, истёкший connect/ожидание заголовков — 504. Повтор возможен по правилам `proxy_next_upstream` и только пока тело можно повторить. Эти правила должны сохраниться для TLS-handshake.
- [`grpc/`](../src/grpc/) уже показывает нужные примитивы: явный `ring` provider, версии TLS, `RootCertStore`, `TlsConnector::connect(ServerName, TcpStream)` и отдельный таймаут; сборка клиента с сертификатом есть в тестах [`tls/`](../src/tls/). Но политику gRPC нельзя копировать целиком: `grpcs` всегда требует доверенный CA, не умеет `verify off`, а `grpc_ssl_name`/SNI там имеют собственную упрощённую логику. Для P0-06 нужны отдельные `ClientConfig` и правила имени.

Зависимости подходящие и уже закреплены: `rustls 0.23.49` с `ring`+`tls12`, `tokio-rustls 0.26.6`, `webpki-roots 0.26`, `rcgen 0.14.12` для тестовых сертификатов. Добавлять OpenSSL-совместимый движок не требуется.

## 2. Принятые принципы

1. **Не изображать OpenSSL.** Принимается только точный, разобранный allowlist. Cipher-string-селекторы `HIGH`, `DEFAULT`, `ALL`, `!aNULL`, `@SECLEVEL`, `+`/`-` не исполняются и не игнорируются: это REJECT. Неизвестный токен — ошибка. Шифры TLS 1.3 через `ssl_ciphers` не настраиваются.
2. **Сужать можно явно, расширять или ослаблять — нет.** Пропуск известного, но недоступного DHE-имени допустим только как SHIM с WARN и только если остаётся непустое подмножество запрошенных поддерживаемых шифров. Никакого fallback на дефолтный набор.
3. **Проверка HTTPS-upstream по умолчанию включена.** Это осознанное отличие от nginx (`proxy_ssl_verify off` по умолчанию). Иначе установка nginr молча понижает безопасность существующего конфига. Отключение — только явным `proxy_ssl_verify off`, с WARN; оно отключает проверку цепочки, имени, срока и отзыва, но рукопожатие всё равно обязано проверить подпись TLS-handshake ключом сертификата.
4. **Три разных имени.** Адрес соединения, TLS-имя (`proxy_ssl_name`, SNI и проверка сертификата) и HTTP `Host` независимы. `Host` не выбирает SNI; TLS-имя не переписывает `Host`.
5. **Пул — часть TLS-контекста.** Переиспользовать HTTP/1.1-соединение можно только при совпадении адреса и неизменяемого TLS-профиля, включая эффективное TLS-имя. Профили с `verify on/off`, разными CA/клиентскими сертификатами/протоколами/SNI не смешиваются.
6. **Один источник TLS-политики.** Серверные TCP и QUIC должны получать один и тот же verifier и ограничения, а не два независимых builder-а.

## 3. P0-05: матрица серверных директив

В таблице «по умолчанию» — значение nginx; для nginr отдельно указано, когда отсутствие директивы действительно сохраняет поведение rustls, а не nginx.

### 3.1. Шифры, порядок и группы

| Директива | nginx по умолчанию | Решение для nginr |
|---|---|---|
| `ssl_ciphers` | `HIGH:!aNULL:!MD5`; OpenSSL-выражение | **ENFORCED в узком allowlist.** Принимается только двоеточийный список точных OpenSSL-имён из шести TLS 1.2-наборов `ring`. Порядок списка задаёт порядок `provider.cipher_suites` (важен при `prefer on`). Три известных DHE-имени из шаблона Mozilla можно **SHIM+WARN**: они не включаются, WARN перечисляет пропуски; неизвестные/селекторы — REJECT; пустой поддерживаемый остаток — REJECT. `TLS 1.3`-наборы всегда три фиксированных `ring`-набора и `ssl_ciphers` не меняет. Без директивы — текущие наборы rustls. |
| `ssl_prefer_server_ciphers` | `off` | **ENFORCED.** `on` → `ServerConfig.ignore_client_order = true`; `off` → `false`. rustls применяет флаг и к TLS 1.3, тогда как nginx описывает приоритет для SSLv3/TLS; это более сильное, но безопасное ограничение. |
| `ssl_ecdh_curve` | `auto` | **ENFORCED как множество допустимых групп.** `auto` → текущие `ring::DEFAULT_KX_GROUPS`. Явный список принимает только `X25519`, `prime256v1`, `secp384r1` (алиасы нормализуются только по точной таблице). `provider.kx_groups` ограничивается перечисленным множеством; порядок из nginx не обещается — выбор внутри множества делает rustls. `secp521r1`, X448, brainpool и неизвестные имена — REJECT, если не осталось ни одной группы. |
| `ssl_dhparam` | нет; без файла DHE выключен | **REJECT при наличии директивы.** В `ring` provider нет FFDHE-групп и DHE-наборов TLS 1.2; безопасно исполнить файл нельзя. Принимать его как no-op запрещено. |

Точные TLS 1.2-наборы `ring`, которые можно перечислить в `ssl_ciphers`:

| OpenSSL-имя | rustls/ring |
|---|---|
| `ECDHE-ECDSA-AES128-GCM-SHA256` | `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256` |
| `ECDHE-ECDSA-AES256-GCM-SHA384` | `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` |
| `ECDHE-ECDSA-CHACHA20-POLY1305` | `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` |
| `ECDHE-RSA-AES128-GCM-SHA256` | `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` |
| `ECDHE-RSA-AES256-GCM-SHA384` | `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` |
| `ECDHE-RSA-CHACHA20-POLY1305` | `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` |

TLS 1.3 всегда предлагает `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`; это относится и к `ssl_session_tickets`, и к QUIC. Если `ssl_ciphers` перечисляет только часть TLS 1.2-наборов, TLS 1.3 всё равно может выбрать любой из трёх. Это не баг парсера и должно быть написано в `user.md`.

Для шаблона Mozilla intermediate список из шести ECDHE-наборов и трёх `DHE-RSA-*` принимается: шесть исполняются, три DHE дают WARN. Если в `ssl_ciphers` остались только DHE-имена или стоит `HIGH:!aNULL:!MD5`, запуск останавливается. Без `ssl_ciphers` используется текущий набор rustls (6 TLS 1.2 + 3 TLS 1.3), а не OpenSSL-дефолт.

### 3.2. Клиентские сертификаты и доверие

| Директива | nginx по умолчанию | Решение для nginr |
|---|---|---|
| `ssl_client_certificate` | нет | **Уже есть; расширяется.** Остаётся источником доверия и CA hints, отправляемых клиенту. Несколько файлов/повторов по-прежнему не поддерживаются. |
| `ssl_trusted_certificate` | нет | **ENFORCED для проверки клиентского сертификата.** При `ssl_verify_client on/optional` добавляет PEM-корни в verifier, но **не** в CA hints. Если заданы оба файла, цепочка принимается к объединению корней, hints — только из `ssl_client_certificate`; если только trusted — hints пустые. Без включённой клиентской проверки директива не имеет у нас действия (OCSP нет) и даёт **REJECT**, а не тихий no-op. Контекст ACME с таким же именем не меняется. |
| `ssl_verify_client on` | `off` | **Уже есть.** Сертификат обязателен, проверяется цепочка до настроенных корней. Ошибка — TLS alert до HTTP; HTTP 495/496 и `$ssl_client_verify` в P0-05 не обещаются. |
| `ssl_verify_client optional` | — | **ENFORCED.** `WebPkiClientVerifier::builder_with_provider(...).allow_unauthenticated().build()`: без сертификата подключение разрешено; **если сертификат предъявлен, он проверяется как обычно**, невалидный/просроченный/отозванный обрывает handshake. Это не «игнорировать плохой сертификат». Приложение пока не получает личность клиента: `$ssl_client_*` отсутствуют; это явно ограничить в документации. |
| `ssl_verify_client optional_no_ca` | — | **REJECT в P0-05.** Штатный webpki-verifier так работать не может. Нужен отдельный опасный verifier, который принимает недоверенную цепочку, но всё равно проверяет подпись рукопожатия ключом сертификата, и способ передать сертификат приложению для внешней проверки. Сейчас такого канала и переменных нет; принять `optional_no_ca` как `optional` или как «любой сертификат» нельзя. Отдельный ADR/срок — после появления `$ssl_client_cert`/результата проверки. |
| `ssl_verify_depth` | `1` | **REJECT при наличии директивы**, включая явное `1`. `rustls::server::WebPkiClientVerifier` не даёт числового ограничения глубины; действуют pathLen-ограничения самих сертификатов. Принимать число как no-op или подменять его подсчётом промежуточных звеньев без отдельного проверенного verifier нельзя. Если директива не задана, это не значит «глубина 1 по nginx»: остаётся штатная проверка цепочки rustls/webpki; отличие должно быть в документации. |
| `ssl_crl` | нет | **ENFORCED при `ssl_verify_client on/optional`.** PEM-список CRL разбирается в `CertificateRevocationListDer`; используется `WebPkiClientVerifier::builder_with_provider(...).with_crls(...)`. Контракт: проверяется вся цепочка кроме trust anchor; неизвестный статус — отказ; включается `enforce_revocation_expiration`, чтобы просроченный CRL отвергался. Это строже того, что может делать OpenSSL при неполном CRL-наборе; отличие фиксируется. Без включённой проверки клиента или с пустым/невалидным CRL — REJECT. Обновление CRL только перезапуском. Это не OCSP и не сетевая проверка отзыва. |

Важно для `optional`: rustls завершает handshake с ошибкой при невалидном предъявленном сертификате, поэтому nginx-подобного HTTP-ответа 495 «после установления TLS» здесь нет. Проверять это надо на TLS-уровне: подключение без сертификата успешно, с доверенным — успешно, с чужим/истёкшим/отозванным — TLS-ошибка и ни одного HTTP-запроса в приложение. Если продукту нужен HTTP 495/496, это отдельное изменение с перехватом рукопожатия и обработкой `error_page`, не входит в P0-05.

### 3.3. Сессии и tickets

Библиотечные дефолты здесь важны: в rustls 0.23.49 TLS-сервер по умолчанию имеет `ServerSessionMemoryCache(256)` и **не** включает stateless tickets (`NeverProducesTickets`), но выставляет `send_tls13_tickets = 2`; `ring::Ticketer` по умолчанию живёт 12 часов и использует случайный ключ. В nginx дефолт другой: `ssl_session_cache none`, `ssl_session_tickets on`, `ssl_session_timeout 5m`. Ниже — сознательная политика: **явно написанная директива исполняется, отсутствие директив сохраняет текущее поведение rustls/nginr и это документируется как отличие**.

| Директива | nginx по умолчанию | Решение для nginr |
|---|---|---|
| `ssl_session_cache` | `none` | **ENFORCED для перечисленных форм; `shared` — ENFORCED+WARN по точности бюджета.** `off` — не хранить сессии и не выдавать resumption-материал (включая tickets); явное сочетание с `ssl_session_tickets on` — REJECT. `none` — отключить stateful-хранилище, tickets остаются по флагу. `builtin[:N]` — TTL-хранилище с ёмкостью N сессий (по умолчанию 20480). `shared:name:size` — TTL-хранилище с бюджетом по фактическим байтам ключа и записи rustls; имя разделяется между конфигурациями только в одном процессе и только при совпадении fingerprint TLS-политики. Смешивать `builtin` и `shared` в одной директиве — REJECT: rustls умеет одно хранилище. Размер `shared` — бюджет записей rustls, а не размер памяти OpenSSL-объектов; WARN фиксирует это отличие, но функция не является no-op. |
| `ssl_session_timeout` | `5m` | **ENFORCED для stateful-кэша, SHIM+WARN для tickets.** Для своего TTL-хранилища задаёт срок записи. При явной `ssl_session_cache shared/builtin` без timeout применяется nginx-дефолт 5m. Явный timeout без `ssl_session_cache` переводит стандартный кэш rustls (256 записей) на TTL-хранилище той же ёмкости. Ограничение 600 секунд из общих таймаутов **нельзя** переиспользовать: шаблон Mozilla пишет `1d`; нужен отдельный диапазон (предложение: 1s…30d, без усечения). Если `ssl_session_tickets on`, время жизни stateless-ticket остаётся библиотечным (12h у `ring::Ticketer`; у stateful TLS 1.3 rustls рекламирует 24h, а фактическое истечение записи задаёт наш TTL). WARN должен прямо сказать, что директива ограничивает кэш, но не stateless-ticket. |
| `ssl_session_tickets` | `on` | **ENFORCED.** `on` — включить `rustls::crypto::ring::Ticketer::new()` со случайным ключом и его штатной ротацией; `off` — отключить stateless tickets и выставить `send_tls13_tickets = 0`, чтобы не выдавать tickets, которые могли бы возобновлять TLS 1.3 в обход запрета. TLS 1.2 session ID через stateful-кэш при этом ещё возможен; полный запрет возобновления — `ssl_session_cache off`. Без директивы — текущее rustls-поведение (stateless tickets выключены), это отличие от nginx. |
| `ssl_session_ticket_key` | нет; nginx генерирует/ротирует ключ | **REJECT.** Формат nginx — 48/80 байт AES-ключей OpenSSL; `ring::Ticketer` не принимает внешний ключ и шифрует своим ChaCha20-Poly1305. Общий ключ между экземплярами/перезапусками через этот файл недостижим без отдельного AEAD-ticketer и его аудита; принимать файл как no-op нельзя. |

`shared`-кэш нельзя делить между конфигурациями с разным `ssl_verify_client`/CRL/сертификатами или разными протоколами: в rustls документация прямо предупреждает, что общий store с разными verifier/резолверами сертификатов создаёт ложную аутентификацию при resumption. Внутренний ключ зоны поэтому включает fingerprint полной TLS-политики; одинаковое имя из конфига без одинаковой политики не даёт общего хранилища (и должно дать понятный WARN/ошибку, а не молчаливое смешение).

OCSP, `ssl_stapling*`, `ssl_ocsp*`, `ssl_ocsp_responder`, `ssl_ocsp_cache` остаются **P2** и не принимаются как no-op. `ssl_crl` — только локальная CRL-проверка клиентской цепочки, не онлайн-OCSP.

**Что именно считается «разбором Mozilla-шаблона».** Сгенерированный Mozilla intermediate обычно также содержит `ssl_stapling on`, `ssl_stapling_verify on` и `resolver`; OCSP относится к P2, а resolver — к P1-05, поэтому полный файл в P0-05 не запустится. Обещать «Mozilla intermediate парсится» можно только для TLS-фрагмента: `ssl_protocols`, cipher-list (с WARN по трём DHE), `ssl_prefer_server_ciphers off`, `ssl_session_cache shared:...`, `ssl_session_timeout 1d`, `ssl_session_tickets off` и `ssl_ecdh_curve` после срезов P0-05-A/B/C. `ssl_stapling on` нельзя принимать как no-op: это создало бы ложное впечатление включённого OCSP. Если критерий P0-05 требует запускать весь сгенерированный файл, придётся либо включить OCSP/resolver в объём, либо явно согласовать отдельный compatibility-shim с WARN; данный ADR рекомендует первый вариант только как отдельный этап, а не тихое принятие.

## 4. P0-06: HTTPS к HTTP/1.1 upstream

### 4.1. Матрица директив

| Директива / форма | nginx по умолчанию | Решение для nginr |
|---|---|---|
| `proxy_pass https://...` | — | **ENFORCED в объёме текущего адресного синтаксиса:** IPv4, `[IPv6]`, `localhost`, имя `upstream`; порт по умолчанию для прямого URL — 443. DNS-имя, отличное от `localhost`, `unix:`, переменные и userinfo по-прежнему REJECT. Для `upstream` без порта сохраняется текущий дефолт peer — 80; схема `https://u` **не** меняет порт, заданный в `upstream server`, его надо писать явно. |
| `proxy_ssl_server_name` | `off` | **ENFORCED.** `off` → `ClientConfig.enable_sni = false`, `on` → `true`. По умолчанию SNI не отправляется. Для IP-литерала rustls не отправляет DNS SNI даже при `on`; проверка IP-сертификата по IP SAN при этом выполняется, если verify включён. |
| `proxy_ssl_name` | `$proxy_host`, то есть логическое имя из `proxy_pass`, для upstream-группы — её имя | **ENFORCED.** Явное значение — только литеральный DNS-имя или IP, без порта, схемы, пути и `$`; иначе ошибка старта. Имя передаётся в `ServerName` и для проверки, и для SNI (SNI — по флагу). Значение по умолчанию берётся из сохранённого логического target, а не из выбранного `SocketAddr`: иначе `localhost` и upstream-группа превратятся в IP и проверка/SNI станут неверными. |
| `proxy_ssl_verify` | `off` (nginx) | **ENFORCED; безопасный дефолт nginr — `on`.** Явный `on` требует успешной проверки цепочки и `ServerName` (DNS или IP SAN), срока действия, EKU. Явный `off` принимается только буквально, даёт WARN на старте и использует отдельный опасный verifier: он пропускает цепочку/имя/срок/отзыв, но проверяет TLS-handshake signature ключом листового сертификата. Никакого автоматического `off` при ошибке проверки нет. |
| `proxy_ssl_trusted_certificate` | нет | **ENFORCED при verify on.** PEM-файл до 1 MiB, непустой, ошибки чтения/парсинга — ошибка старта. Заменяет встроенный набор корней для этого профиля. Без директивы — `webpki-roots` (Mozilla), а не системное хранилище ОС. При явном `proxy_ssl_verify off` наличие доверительного файла — **REJECT**: конфиг не должен выглядеть проверяющим, когда проверка выключена. |
| `proxy_ssl_verify_depth` | `1` | **REJECT при наличии.** Как и на сервере, webpki verifier не предоставляет числовую настройку глубины. Без директивы действует стандартная проверка пути webpki, а не nginx-единица. |
| `proxy_ssl_protocols` | `TLSv1.2 TLSv1.3` | **ENFORCED.** Разрешены только эти два значения и их комбинация; SSLv3/TLSv1/1.1 отвергаются при разборе с сообщением про нижнюю границу. В `ClientConfig` передаётся точный список версий; TLS 1.2-наборы — ring default, если не появится отдельный accepted `proxy_ssl_ciphers`. |
| `proxy_ssl_certificate` + `proxy_ssl_certificate_key` | нет | **ENFORCED как пара.** Оба или ни одного; PEM-цепочка и поддерживаемый незашифрованный ключ; `with_client_auth_cert`. Ключ с паролем, несовпадение ключа/сертификата, отсутствие второго файла — ошибка старта. `proxy_ssl_password_file` — REJECT. |
| `proxy_ssl_session_reuse` | `on` | **ENFORCED.** `on` сохраняет in-memory resumption rustls (по умолчанию до 256 имён на `ClientConfig`); `off` ставит `ClientConfig.resumption = Resumption::disabled()`. Это возобновление TLS-сессии, а не HTTP keepalive: оно не выключает переиспользование готового HTTP/1.1-соединения и не заменяет keepalive-пул. |
| `proxy_ssl_ciphers` | `DEFAULT` | **REJECT в первом срезе.** Не принимать OpenSSL-выражение. После стабилизации общего строгого TLS 1.2 allowlist можно принимать те же шесть имён (отдельное решение, не молчаливое наследование серверного парсера). |
| `proxy_ssl_crl` | нет | **Вне базового минимума; рекомендуется отдельный небольшой срез.** rustls 0.23.49 умеет CRL и для серверного сертификата (`WebPkiServerVerifier::builder_with_provider(...).with_crls(...)`); до этого директиву REJECT. Без неё при `verify on` проверяется срок, но не отзыв — это надо честно писать в ограничениях и не называть «отзыв проверен». |
| `proxy_ssl_password_file`, `proxy_ssl_conf_command`, `proxy_ssl_certificate_cache`, `proxy_ssl_key_log` и прочие `proxy_ssl_*` | — | **REJECT** с указанием, что не поддерживается. Неизвестные не принимать. |

ALPN всегда ровно `http/1.1`; `h2` не предлагается. Upstream, который без HTTP/2 не работает, получит ошибку handshake → 502; это не повод включать H2. Ответ сервера 200 с HTTP/1.1 проходит как обычный proxy-ответ. Проверять на сервере факт отсутствия `h2` в ClientHello и согласованный ALPN.

### 4.2. Логическое имя, SNI, Host и проверка

Нужно ввести сохраняемую при разборе идентичность цели, например:

```
LogicalProxyTarget {
    scheme: Http | Https,
    authority_host: String,      // без порта; для группы — имя upstream
    authority_port: u16,         // для сообщения Host; 443 для прямого https по умолчанию
    destination: Id(literal) | Upstream(name),
}
```

Это не готовый API, а обязательные данные. `SocketAddr` выбирается позже из группы и не заменяет `authority_host`.

- **Прямой `proxy_pass https://localhost:8443`:** соединение на `127.0.0.1:8443` (как сейчас), но TLS-имя по умолчанию — `localhost`; при `proxy_ssl_server_name on` сервер должен увидеть SNI `localhost`. `https://127.0.0.1:8443` — TLS-имя `127.0.0.1`, SNI не отправляется, проверяется IP SAN. `https://127.0.0.1` без порта подключается на 443, а не 80.
- **`proxy_pass https://backend` + `upstream backend { server 127.0.0.1:8443; }`:** соединение на `127.0.0.1:8443`, TLS-имя по умолчанию — `backend` (имя группы, как `$proxy_host` у nginx), а не `127.0.0.1` и не `127.0.0.1:8443`. Для обычного сертификата на `api.backend.example` нужен явный `proxy_ssl_name api.backend.example`. Это не ошибка парсера, а nginx-семантика; пример должен быть в `user.md`.
- **`proxy_ssl_server_name off` + verify on:** проверка имени всё равно идёт по `ServerName` = `proxy_ssl_name`/логическому хосту. Отключён только SNI-extension, не проверка сертификата.
- **`proxy_ssl_name` задан, `Host` — нет:** заголовок Host по-прежнему определяется HTTP-правилами и `proxy_set_header`. SNI и Host не должны вычисляться друг из друга. Тест должен отдельно фиксировать оба значения у тестового TLS-сервера.
- **Ошибка в текущем `Host`:** сейчас nginx-эквивалентного `$proxy_host` для именованной группы нет: [`outgoing_headers`](../src/proxy/) подставляет выбранный `addr:port`, а `HeaderVal::ProxyHost` идёт через тот же путь. P0-06 должен исправить это для `Host`/`Host: $proxy_host` (включая upstream-имя) отдельным подготовительным изменением с регрессиями plain HTTP. Иначе HTTPS с `proxy_set_header Host $proxy_host` и без явного имени будет выглядеть настроенным, но отправит IP backend-а. Если менять Host для plain HTTP в этом цикле нельзя, TLS-имя всё равно обязано брать логическую цель, а расхождение Host должно быть явно задокументировано и не считаться выполненной совместимостью.

Проверка сертификата при `verify on`: `ServerName::try_from(effective_name)` (DNS или IP), цепочка до `proxy_ssl_trusted_certificate` или `webpki-roots`, дата/время и serverAuth-назначение — силами rustls/webpki. `proxy_ssl_verify off` не проверяет эти свойства; это не «проверка только имени». Истечение и отзыв нельзя путать: срок при `verify on` проверяется всегда, отзыв — только после появления `proxy_ssl_crl` (CRL без сетевого OCSP; просроченная CRL должна отвергаться политикой).

### 4.3. Транспорт, пул и повторы

1. Собирать `Arc<TlsClientProfile>` один раз при загрузке конфига: версии, provider, ALPN `http/1.1`, корни/verifier, клиентский сертификат/ключ, `enable_sni`, `proxy_ssl_name`, `resumption`. Для каждого профиля — свой `ClientConfig` и свой session store; не делать `ClientConfig` на запрос и не делить resumption между `verify off` и `verify on`/разными mTLS-профилями.
2. В попытке `send_once` после выбора `addr` обернуть TCP в `tokio_rustls::TlsConnector::connect(server_name, tcp)` (или через `ClientConnection`) до hyper `client::conn::http1::handshake`. Таймаут `proxy_connect_timeout` должен покрывать TCP connect **и** TLS handshake общим deadline, а не давать каждому по отдельному полному таймауту. Только после успешного handshake разрешать отправку HTTP-запроса.
3. IO сделать типом plain/TLS, не зависящим от hyper `SendRequest<ReqBody>`. Принудительное закрытие после частичного тела должно идти через `poll_shutdown` TLS-потока (close_notify), а не через shutdown голого TCP под шифрованием. Проверить, что pool не получает соединение с оборванным телом/незавершённым TLS.
4. Ключ пула: `{ addr, scheme, tls: Option<{ profile_id, server_name }> }`. `profile_id` присваивается неизменяемой сборке профиля и покрывает версии, ciphers/curves (если появятся), roots+verifier, mTLS, `enable_sni`, `resumption`; `server_name` — эффективное TLS-имя. Прямой `Target::Addr` остаётся без HTTP keepalive-пула; группы — как сейчас, но поиск и release идут по полному ключу. HTTP `Host` не является ключом TLS-безопасности и может отличаться у запросов на одном соединении с тем же SNI-профилем. Пустой `Host` SNI не подменяет.
5. Пул не является `proxy_ssl_session_reuse`: первым управляет готовое HTTP/1.1-соединение, вторым — возобновление TLS-рукопожатия на новом TCP. Для keepalive нужны `upstream { keepalive N; }` и нынешний `proxy_http_version 1.1`; при `proxy_http_version 1.0` (текущий дефолт nginr) пула нет. Не менять этот дефолт ради P0-06.
6. Ошибки: TCP connect timeout или истёкший deadline TLS-handshake → существующий `ConnectTimeout` → 504, если не сработал разрешённый повтор. TLS alert, отказ цепочки/имени/срока/CRL, отказ клиентского сертификата, отсутствие общего протокола/ALPN → ошибка соединения, не timeout → 502. Это классифицируется как `error`, поэтому возможен тот же `proxy_next_upstream`/`max_fails`, что и для TCP error, но только до отправки тела/ответа и без fallback на plaintext. После начала ответа статус не переписывается: обрыв тела остаётся обрывом тела.
7. Не логировать PEM, ключи, пароли, клиентские сертификаты и их содержимое. Метрики/спаны — только безопасные классы ошибок, версия/ALPN/факт SNI без имени/сертификата; имя хоста не должно попадать в метрики. Точный список атрибутов согласовать с `trace.rs`.

## 5. Порядок реализации

Каждый срез заканчивается тестами, `cargo fmt --all -- --check`, `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`; только после этого начинается следующий.

| Очередь | Срез | Содержание и критерий выхода |
|---:|---|---|
| 1 | **P0-05-0: устранить обход клиентской аутентификации через QUIC** | Один builder/verifier для TCP и QUIC либо REJECT `quic`+`ssl_verify_client on/optional`. Тест с UDP/HTTP3, если вариант с общим verifier; иначе тест ошибки старта. Без этого P0-05 не расширять. Заодно вынести общий `TlsServerPolicy`/provider из `tls::finish` и `quic_rustls`. |
| 2 | **P0-05-A: статическая политика TLS** | Строгий парсер `ssl_ciphers` (6+3, WARN по DHE), `ssl_prefer_server_ciphers`, `ssl_ecdh_curve`; REJECT `ssl_dhparam`, `ssl_verify_depth`, `ssl_session_ticket_key`, `optional_no_ca`; контекст и понятные ошибки. Это закрывает cipher/curve часть Mozilla-фрагмента без ложных обещаний; session-директивы заработают в P0-05-C, а OCSP/resolver остаются отвергнутыми до своих этапов. |
| 3 | **P0-06-A: HTTPS-клиент и логическая цель** | `LogicalProxyTarget` в парсере/config, дефолт 443, `proxy_ssl_name`/`server_name`/`verify`/trusted/`protocols`/cert+key, ALPN H1, общий connect deadline, 502/504, SNI/Host раздельно. Verify on по умолчанию, explicit off + WARN и signature-проверяющий no-identity verifier. Без keepalive-пулинга. Закрыть тестами valid/invalid/mTLS/SNI/ALPN. |
| 4 | **P0-06-B: TLS keepalive и resumption** | `proxy_ssl_session_reuse`; `ClientConfig` не на запрос; ключ пула с profile_id+server_name; запрет смешения профилей; close_notify при обрыве. Тесты reuse одного профиля и изоляции разных SNI/verify/mTLS. |
| 5 | **P0-05-B: клиентская проверка** | `ssl_trusted_certificate`, `optional` через `allow_unauthenticated`, `ssl_crl` через `with_crls` (fail-closed unknown/expired), проверить QUIC. `on` уже есть; `optional_no_ca` остаётся REJECT. |
| 6 | **P0-05-C: сессии** | TTL/bounded store для `ssl_session_cache`/`ssl_session_timeout`, single process shared зона с fingerprint политики, `ssl_session_tickets` on/off, WARN о lifetime tickets, отдельный диапазон времени. Это наиболее рискованный по памяти/семантике срез и его можно ставить после P0-06, если нужен быстрый HTTPS-upstream. |
| 7 | **P0-06-C (желательно): CRL и клиентские ciphers** | `proxy_ssl_crl` через `WebPkiServerVerifier::with_crls` с тем же fail-closed контрактом; при необходимости `proxy_ssl_ciphers` из общего строгого allowlist. Только после этого можно заявлять прохождение критерия gap-plan про отзыв; без него — только срок. |

Почему такой порядок: сначала закрывается уже существующий fail-open в QUIC; затем дешёвые, хорошо тестируемые проверки статической политики; затем транспорт P0-06, где основная цена ошибки — неверное имя/SNI или отключённая проверка; пулинг и session cache добавляют конкурентность и переиспользование секретов, поэтому идут после одиночных handshake-тестов. P0-05 и P0-06 не смешивать в одном изменении: у них разные модели состояния и разные риски.

## 6. Матрица проверок

Тесты локальные, без внешней сети; сертификаты/CRL генерируются `rcgen` в tempdir, ключи — только тестовые. TLS-серверы на `127.0.0.1:0`; SNI, ALPN и версии снимать на серверной стороне, а не по логу клиента. Для 502/504 — явный `proxy_connect_timeout`/`proxy_read_timeout` и таймауты теста, как в существующих proxy-тестах.

| Область | Обязательные случаи | Ожидание |
|---|---|---|
| Парсер P0-05 | Каждая директива в `server`; повторы; неверный контекст; `optional`; `optional_no_ca`; неизвестный cipher-token; `HIGH:...`; только DHE; смешанный список; `ssl_ecdh_curve` неизвестная/список; `ssl_verify_depth 1`; ticket-key; trusted без verify | Принято по матрице; неизвестное/неподдерживаемое — ошибка с директивой; DHE-only/selector не стартуют; DHE+supported даёт WARN и рабочий запуск без DHE |
| Шифры/порядок | TLS 1.2-клиент предлагает разрешённые/запрещённые/переставленные наборы; сервер с RSA и ECDSA сертификатом; TLS 1.3 при `ssl_ciphers` только AES128 | Выбран только разрешённый набор; `prefer off` следует порядку клиента, `on` — списку сервера; запрещённый набор не выбирается; TLS 1.3 использует фиксированные наборы; нет общих наборов → TLS alert, не fallback |
| Кривые/DH | `X25519`, `prime256v1`, `secp384r1`, `auto`; клиент только с запрещённой группой; `ssl_dhparam` | Только разрешённые группы, выбор внутри множества допустим; запрещённая группа → handshake failure; DH-конфиг не стартует |
| Сессии | `ssl_session_cache off/none/builtin:N/shared:name:size`; `ssl_session_timeout 1s` и `1d`; tickets on/off; истёкшая запись; переполнение count/bytes; два listener с одной зоной и разной mTLS-политикой; ticket-key | off не возобновляет; builtin ограничивает число, shared — байты записей; timeout реально истекает (часы в тесте инъектируются, без долгого сна); on выдаёт ticket, off не выдаёт; TTL не смешивается между политиками; ticket-key и 600-секундный предел не пропускают `1d` |
| Клиентский сертификат | on/optional без сертификата; доверенный CA; самоподписанный; чужой CA; истёкший/not-yet-valid; не ClientAuth EKU; отозванный CRL; просроченный/пустой CRL; trusted-only без hints; оба CA-файла; `ssl_verify_depth`; QUIC+on/optional | on без cert отклонён; optional без cert успешен, любой предъявленный невалидный — TLS-ошибка до HTTP; on/optional с CRL отвергает revoked и неопределённый статус; срок/CRL проверяются; QUIC не обходит on/optional; `optional_no_ca` не стартует |
| HTTPS-клиент: валидный путь | CA→сервер с SAN `localhost` и IP SAN; `proxy_ssl_verify on` + trusted; без trusted — публичный/встроенный корень недоступен локально, поэтому проверять trusted и отдельно unit-тест выбора `webpki-roots`; тело запроса/ответа, chunked, HEAD, keepalive | 200 и точное тело; POST/большое тело не теряется; TLS handshake не дублирует connect timeout; при keepalive второе обращение идёт по тому же соединению |
| HTTPS-клиент: отказ | Неверное имя, неизвестный/самоподписанный CA, истёкший/not-yet-valid сертификат, неверный EKU, отозванный CRL (после P0-06-C); сервер рвёт TCP до handshake; сервер принимает TCP и молчит до deadline; `proxy_ssl_protocols TLSv1.3` против TLS1.2-only; ALPN h2-only | Проверка/alert → 502, без plaintext-fallback; молчание до connect deadline → 504; при `proxy_next_upstream off` без повтора; после начала ответа поведение не меняется; `verify off` не превращает эти случаи в ошибки проверки |
| SNI / Host | `server_name on/off`; `proxy_ssl_name backend.test`; IP SAN; upstream-группа без `proxy_ssl_name`; Host `$host`/`$proxy_host`/явный; два TLS vhost на одном адресе | on отправляет ожидаемое DNS SNI; off не отправляет SNI, но при verify on всё равно проверяет имя; IP не даёт DNS SNI; SNI соответствует `proxy_ssl_name`/логической цели, не Host; Host отдельно сохраняется; upstream-имя по умолчанию — имя группы; дефолт 443 для прямого URL |
| mTLS upstream | Сервер требует клиентский cert; верный CA+EKU; без cert; чужой/истёкший/неверный ключ; нет одного из двух файлов; игнорирование сервером отсутствия cert | Верный → 200; отказ сервера → 502; непарная/неверная конфигурация → ошибка старта до bind; парольный ключ отвергается |
| Сессия/Pull | Два location на одну группу/адрес с разными SNI; verify on vs off; разные CA/mTLS; один профиль дважды; `proxy_http_version 1.0/1.1`; `keepalive`; `proxy_ssl_session_reuse on/off`; новый `ClientConfig` не создаётся на запрос | Нет reuse соединения с чужим SNI/TLS-профилем; одинаковый профиль переиспользует; plaintext и TLS не смешиваются; direct-адрес не пулится; reuse выключен не ломает HTTP keepalive и наоборот; при off нет TLS resumption, при on — есть (счётчик server accepts/resumed) |
| Регрессии | Существующие `tls/` тесты SNI/ALPN/TLS1.2-only/h2, gRPC TLS, proxy keepalive/timeout | Все зелёные; `optional` не ослабил `on`; изменения Host plain HTTP покрыты отдельными тестами до/после |

Для HTTP-level inheritance `ssl_*`: если она входит в P0-05, добавить тесты наследования http→server, переопределения в server, same-value конфликта на одном listen и запрета несогласованных TLS-настроек; если нет — явно закрепить REJECT с текстом «только server» и внести в ограничения. Не оставлять неоднозначность.

## 7. Документация и ограничения после реализации

Обновлять в том же изменении, что и соответствующий срез:

- [user.md](user.md): отдельный раздел «TLS-профиль и HTTPS к upstream» с таблицами ENFORCED/SHIM/REJECT, дефолтами nginr versus nginx, примерами SNI/Host/upstream-имени и migration note про `proxy_ssl_verify`.
- [components/tls.md](components/tls.md), [components/proxy.md](components/proxy.md), [components/grpc.md](components/grpc.md), [architecture.md](architecture.md): фактический контракт, поток handshake/pool, зависимости, отсутствие обещаний OpenSSL.
- [context.md](context.md), [nginx-gap-plan.md](nginx-gap-plan.md): статус P0-05/P0-06 только после зелёных тестов; не отмечать заранее.

Минимальный постоянный список ограничений, который нельзя прятать только в WARN:

- TLS 1.3-наборы не настраиваются; `ssl_ciphers` действует только на TLS 1.2 и только для точных 6 имён.
- нет произвольных OpenSSL cipher strings, DHE/DH-параметров, RSA key exchange, CBC/3DES/RC4 и неизвестных curves;
- нет `ssl_session_ticket_key`, общего ключа tickets между процессами и точного OpenSSL-времени жизни stateless tickets;
- `ssl_verify_depth` и `optional_no_ca` не принимаются; нет `$ssl_client_*`;
- CRL — локальная проверка при handshake, без OCSP и сетевых responder-ов; CRL не перечитывается без рестарта;
- HTTPS-upstream: нет DNS/resolver и `proxy_pass` с переменными; только IP/localhost/upstream с IP; только HTTP/1.1 и ALPN `http/1.1`; нет H2/H3 к обычному upstream;
- нет `proxy_ssl_verify_depth`, `proxy_ssl_ciphers` (до отдельного среза), `proxy_ssl_crl` (до отдельного среза), password-file, certificate cache; verify off отключает цепочку/имя/срок/отзыв;
- системное хранилище ОС для upstream по умолчанию не используется — `webpki-roots` или явный PEM;
- keepalive-пул существует только у `upstream` с `keepalive` и при `proxy_http_version 1.1`; прямой адрес не пулится;
- OCSP stapling/проверка клиентских сертификатов через OCSP остаются P2 и не должны молча приниматься.

## 8. Открытые решения для review

1. **Подтвердить `proxy_ssl_verify on` по умолчанию.** Это ломает drop-in замену старого nginx-конфига с самоподписанным backend, пока в него не добавлен явный `off`. Альтернатива «nginx-совместимый off» допустима только с безусловным WARN на старте и явной фиксацией, что продукт принял небезопасный дефолт; по умолчанию этот ADR выбирает `on`.
2. **Подтвердить отказ от числового `ssl_verify_depth` и `optional_no_ca` в P0-05.** Реализация потребует собственного verifier-аудита и новых переменных/канала сертификата; это не парсинг.
3. **Подтвердить политику «отсутствие директив = текущие rustls-дефолты»** для сессий (256 stateful записей, stateless tickets выключены) и `ssl_ciphers`/curves, а не подмену nginx-дефолтами. Иначе нужно отдельно менять поведение существующих TLS-конфигов и время жизни tickets.
4. **Подтвердить, что `ssl_session_cache shared` — TTL-кэш с байтовым бюджетом записей rustls в одном процессе**, с изоляцией по fingerprint TLS-политики, а не межпроцессный OpenSSL-кэш.
5. **Подтвердить исправление логического `$proxy_host` для Host** отдельным подготовительным шагом. Без него нельзя одновременно получить nginx-совместимый SNI по умолчанию и корректный Host для именованной upstream-группы.
6. **Решить, включать ли `proxy_ssl_crl` сразу в P0-06** (rustls это умеет; нужны CRL-тесты) или принять, что базовый P0-06 проверяет срок, но не отзыв, и не отмечать критерий gap-plan про отзыв выполненным.

## 9. Ссылки

Проверены 2026-12-15: [nginx `ngx_http_ssl_module`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) (дефолты и семантика `ssl_*`), [nginx `ngx_http_proxy_module`](https://nginx.org/en/docs/http/ngx_http_proxy_module.html) (дефолты `proxy_ssl_*`, `$proxy_host`, keepalive), [rustls `WebPkiClientVerifier`](https://docs.rs/rustls/0.23.49/rustls/server/struct.WebPkiClientVerifier.html) (`allow_unauthenticated`, `with_crls`, проверка цепочки). Внутренние ссылки на исходники и документы выше проверяются по рабочему дереву; внешние страницы доступны.

## 10. Состояние реализации (2026-12-15)

- **P0-05-0 — реализовано (итерация 28).** `TlsSetup.client_verifier` строится из `ssl_client_certificate` через `WebPkiClientVerifier` и применяется и в TCP TLS, и в `quic_rustls`; без CA оба используют `with_no_client_auth`. При `ssl_verify_client on` HTTP/3 больше не обходит mTLS; закрытие подтверждено реальным QUIC/h3 handshake тестом (без сертификата — ошибка, с валидным — HTTP/3 200).
- **P0-06 — реализовано (итерация 29; +17 тестов, 455 lib +2 bin +3 CLI).** `proxy_pass https://...` работает для direct и `upstream`-группы; логический `tls_host`/`$proxy_host` сохраняется до `SocketAddr` (direct default 443; для группы TLS-имя и Host по умолчанию — имя группы). Директивы http/server/location с наследованием: `proxy_ssl_server_name on|off` default off; `proxy_ssl_name` — literal DNS/IP default логический host/группа (без переменных/wildcard; invalid rustls name → ошибка с подсказкой set name); `proxy_ssl_verify on|off` **default ON** — безопасное отличие от nginx off, `off` даёт warning `Config.warnings`/main compat; `proxy_ssl_trusted_certificate` PEM roots (файл ≤1 МиБ); без директивы — webpki-roots; `proxy_ssl_protocols TLSv1.2|TLSv1.3` default оба, ниже 1.2 reject; `proxy_ssl_certificate`+`proxy_ssl_certificate_key` строгая пара mTLS; `proxy_ssl_session_reuse on|off` default on (только TLS resumption, HTTP keepalive независим). REJECT: `proxy_ssl_verify_depth`, `proxy_ssl_ciphers`, `proxy_ssl_crl`, `proxy_ssl_password_file`, `proxy_ssl_conf_command`, `proxy_ssl_certificate_cache`, `proxy_ssl_key_log`.
- P0-06 транспорт: ALPN только `http/1.1`; TLS/verify fail → 502 (существующие retry-правила ConnectReset), timeout → 504, plaintext fallback нет. Ключ пула — addr+secure+profile_id+server_name+verify+mtls; одинаковый TLS-профиль в разных location не разделяет пул/resumption; plain HTTP не затронут; Host/`$proxy_host` — логический `proxy.host_label`, не выбранный `SocketAddr`. Ограничения: нет DNS-resolver (IP/localhost/upstream), только HTTP/1.1 upstream, нет CRL/OCSP.
- **Ещё не реализовано:** P1 `secure_link`, `fastcgi_index`/`fastcgi_split_path_info`, `proxy_redirect`, cache-lock, resolver; OCSP — P2-07. P0-05 реализован для поддержанных директив (см. раздел 11).

## 11. P0-05: поддержанные директивы серверного TLS (2026-12-15)

**Статус: реализовано** (итерация 30; +10 тестов; итог **465 lib +2 bin +3 CLI**, clippy/fmt clean). `ssl_*` наследуются http → server с переопределением; дубли и конфликт эффективной политики на одном `listen` отвергаются; warnings объединяются.

- `ssl_verify_client on|off|optional`: `optional` использует `allow_unauthenticated` — без сертификата можно, предъявленный невалидный/чужой/истёкший/отозванный сертификат отклоняется; `optional_no_ca` reject. Один общий `WebPkiClientVerifier` для TCP TLS и QUIC/HTTP/3.
- `ssl_trusted_certificate` объединяет корни с `ssl_client_certificate`; `ssl_crl` — PEM-список или один DER ≤1 МиБ, проверка `with_crls` + `enforce_revocation_expiration` (unknown reject).
- `ssl_ciphers` — строгий двоеточийный allowlist шести точных OpenSSL-имён TLS 1.2 (`ECDHE-ECDSA`/`ECDHE-RSA` × `AES128-GCM`/`AES256-GCM`/`CHACHA20-POLY1305`) → порядок `ring` suites; TLS 1.3 — три фиксированных набора. Три Mozilla DHE-имени — SHIM+WARN, только если поддерживаемый suite остаётся. `ssl_prefer_server_ciphers on|off` default off → `ignore_client_order` (rustls применяет и к TLS 1.3). `ssl_ecdh_curve auto|X25519|prime256v1|P-256|secp384r1` (алиасы нормализуются; `auto` — текущий порядок rustls).
- `ssl_session_cache off|none|builtin[:N]|shared:name:size` — настоящий TTL `StoresServerSessions`, shared с байтовым бюджетом и fingerprint политики (certs/roots/CRL/verify/ALPN), ACME изолирован. `ssl_session_timeout 1s..30d`; `ssl_session_tickets on|off` — настоящий ring Ticketer/disable.
- **REJECT:** `optional_no_ca`, `ssl_dhparam`, `ssl_verify_depth`, `ssl_session_ticket_key`, `ssl_stapling`/`verify`/`ssl_ocsp`/`ssl_ocsp_cache`/`ssl_ocsp_responder`, `ssl_conf_command`, `ssl_password_file`, отсутствие roots для on/optional, `client_ca`/trusted/crl без verify, invalid CRL, неизвестные имена.
- **Ограничения:** TLS 1.3 suites не конфигурируются; нет DHE/CBC/RC4/3DES/RSA-kx/OpenSSL-выражений; нет OCSP/сетевого обновления CRL (restart-only); нет ticket key/межпроцессного shared session/OpenSSL stateless lifetime; нет `$ssl_client_*`/495/496; `prefer` действует и на TLS 1.3; отсутствующие директивы = defaults rustls, не nginx. P1 `secure_link`/`fastcgi_index`/`proxy_redirect`/cache-lock/resolver остаются backlog.
