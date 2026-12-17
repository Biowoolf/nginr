# План внедрения оставшихся компонентов

Дата: 2026-12-17.

Открытый набор этапов 1–18 уже работает. Этот план — очередь после срезов, которые доводят уже начатую функциональность до конечного контракта. Plus, njs/Perl/Lua, Brotli/zstd, настоящий sendfile, HTTP/2 push и полный набор шифров OpenSSL в очередь не входят.

## Закрыто в этом проходе

- Stream `split_clients` на уровне `stream`: те же правила, что HTTP и соседние `map`/`geo`. Тесты `stream_split_clients_accepts_stream_names_and_rejects_conflicts` и `stream_split_clients_selects_stable_arms_from_remote_addr`.
- SSI `if`/`elif`: `&&` и `||`, одинаковый приоритет, слева направо, короткое замыкание. Тест `if_and_or_are_left_associative_and_short_circuit`. `~` и арифметика остаются вне контракта.
- Stream `proxy_requests` / `proxy_responses`: UDP-сокет на адрес и порт клиента, лимит датаграмм клиента и лимит ответов. Пропущенный `proxy_responses` читает ровно один ответ. TCP директивы принимает и игнорирует. Ревью принято, 12 тестов прошли.
- Почтовый `XCLIENT NAME` через PTR и прямое подтверждение адреса. Без резолвера остаётся `[UNAVAILABLE]`. Ревью принято, тесты PTR и диалога прошли. `Client-Host` и ранний отказ без пароля остаются.

Родители P2-02 и P2-04 из-за этого не закрываются целиком: у XSLT ещё несколько стилей, у stream остаются динамический bind и GeoIP. `image_filter_interlace on` и `image_filter_transparency on` по-прежнему отвергает парсер, поэтому этот срез не идёт параллельно с владельцем `nginx_conf.rs`.

## Как вести работу

Один владелец `src/nginx_conf.rs`. Всё, что правит парсер, идёт по очереди. Параллельно можно брать только срезы в других каталогах. Субагент — low reasoning, с полным контрактом: файлы, текущие функции, семантика, тесты и явные исключения. Сборку и общий прогон делает интегратор.

## Волна 1. Довести начатое

Один парсерный срез за раз. Рядом с ним можно вести только строку «параллельно».

| Срез | Зачем | Файлы | Параллельно с парсером |
|---|---|---|---|
| Несколько `xslt_stylesheet` | Единственный крупный остаток XSLT после `xslt_last_modified` и `xml_entities` | `src/nginx_conf.rs`, `src/extra/xslt.rs`, `src/http.rs` | нет, общий парсер; `http.rs` не вместе с HTTP/3-прокси |
| Interlace и transparency `image_filter` | `off` уже принимается. `on` отвергает парсер, пока нет честного энкодера; WebP не входит | `src/nginx_conf.rs`, `src/extra/image_filter.rs` | нет, общий парсер |
| AUTH-04 | Сначала зафиксировать 2–3 недостающие комбинации `secure_link` и негативные тесты, legacy `secure_link_secret` не трогать | `src/nginx_conf.rs`, `src/extra/secure_link.rs`, `src/vars/` | нет |

После волны 1 P2-05 по картинкам остаётся только WebP и поля GeoIP. P2-02 остаётся без нескольких стилей XSLT, если этот срез не взят. P2-04 остаётся без динамического bind и stream GeoIP.

## Волна 2. Очередь парсера

Тоже по одному, каждый закрывает кусок уже существующего модуля.

1. **UPSTREAM-01 `sticky route`.** `sticky cookie` уже есть. `learn`, `zone`, Plus `queue`/`state`/`ntlm` не входят. Файлы: `src/nginx_conf.rs`, `src/proxy/upstream.rs`.
2. **P2-03 `scgi_buffering` и `uwsgi_buffering`.** Тот же контракт, что у `fastcgi_buffering`: `on` буферизует, `off` отдаёт поток, повтор только до заголовка. Файлы: `src/nginx_conf.rs`, `src/apps/`. Кэш FastCGI — отдельный большой срез после этого, не вместе с правками `upstream.rs`.
3. **P2-06 stream `access_log syslog:`.** HTTP syslog уже есть, переиспользовать разбор. Файлы: `src/nginx_conf.rs`, `src/stream/`. Не вместе с другим владельцем `src/stream/`.
4. **P2-07 `ssl_stapling_file`.** Только файл ответа OCSP, без сети на рукопожатии. Файлы: `src/nginx_conf.rs`, `src/tls/`. Responder и кэш — следующий крупный срез.

## Волна 3. Новые крупные компоненты

Их не мешать с волной 2, если каталог совпадает.

- **P2-01.** Прокси по HTTP/3: тело, обрыв, без gRPC, приложений и новых QUIC-опций. Файлы: `src/http.rs`, `src/proxy/`, `src/server/`. Не вместе со сквозным следом TLS→HTTP и с разрезом `http.rs`.
- **TRACE-UNIFY-01.** Один контекст от TLS к HTTP без ключей и имён сертификатов в атрибутах. После или вместо окна P2-01, не одновременно.
- **P2-03 кэш приложений.** `fastcgi_cache*` на общем слое кэша. Не вместе с `sticky route`.
- **DNS-04 SRV.** Сначала дизайн весов и порта, потом один `server hostname service=... resolve`. Не вместе с `upstream.rs`.
- **P2-08 TLS-ALPN-01.** Challenge на рукопожатии, без DNS-01. Не вместе с OCSP: общий `src/tls/`.
- **P2-04 остаток.** `proxy_bind_dynamic` / transparent и stream GeoIP MMDB. PTR для `XCLIENT NAME` закрыт. `Client-Host` и ранний отказ без пароля — отдельные мелкие срезы `src/mail/`, их можно вести, когда парсер занят другим.

Наблюдаемость без парсера, в любое окно кроме общего каталога:

- TRACE-PERF-01: один тихий Linux-прогон 5×30 с, дефолт `errors` и очередь 1024 не менять.
- TRACE-EDGE-01: жизненный цикл `stream.udp.worker`, не вместе с правками `src/stream/`.

## Упаковка

Не блокирует функциональные волны. Публикацию держат лицензия, ключи и registry — это решение владельца, не срез кода.

Локально и параллельно функциональной очереди: политика версии и pin базового образа (PKG-D0), glibc baseline и одна проверка обновления пакета (PKG-D1), smoke TLS/8443 и HTTP/3 уже собранного образа (PKG-D2), чистая установка Windows zip без MSI (PKG-D3). Свои apt/rpm на временных ключах (PKG-D4) — после пакета D1.

## Не делать

NGINX Plus (API, JWT, health-check, queue, cache_purge), njs/Perl/Lua и `load_module`, Brotli/zstd, настоящие sendfile/aio/directio, HTTP/2 server push, полный профиль шифров OpenSSL, реальная подпись и публикация без решения владельца. Рефакторинг `nginx_conf.rs` и `http.rs` — только в окно, когда эти файлы никто не меняет по функции.
