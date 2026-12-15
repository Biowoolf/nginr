# PHP-FPM: фактическая проверка совместимости

**Статус:** проверено 2026-12-15 на реальном `php:8.3-fpm` (PHP 8.3.37), `nginr-bench:iter33`; ROUTE-03 перепроверен на `nginr-bench:php-route03`; **P1-блокеры (stock `fastcgi_params`, относительный include, Unix-сокет, прямой hostname) исправлены и проверены на `nginr-bench:php-fpm-p1`: SMOKE OK, 71 PASS.**
**Коротко:** типовой PHP-FPM теперь работает с **TCP, Unix-сокетом, stock `fastcgi_params`/Debian snippet и прямым hostname**; ROUTE-03 raw-source leak остаётся исправленным. 11 конфигов проходят `--test`: minimal, safe, split-path, static-index, front-controller-plain/args, stock-params, stock-params-extra, Debian12/site, direct-host, unix-socket. Остаются только P2/специальные ограничения: `fastcgi_buffering`, `invalid_header` и прочие app-буферинг/next_upstream-токены; `$nginx_version` — собственная версия 0.1.0; Windows Unix runtime→502; scgi/uwsgi Unix не поддержан; keepalive-пул Unix отдельно не подтверждён (TCP keepalive без изменений). Не говорить «все stock PHP работает»: это типовые конфиги, не вся матрица.

Связанные материалы: [apps.md](components/apps.md),
[completion-board.md](completion-board.md) (ROUTE-03), [user.md](user.md).

## 1. Стенд и версии

- `nginr-bench:iter33`, image id
  `sha256:3dd80b2ebf2a180b7d8ebc7442d6153a1de9a8154879498f29231fcebc22a5d6`,
  создан `2026-12-15T17:33:52Z`; бинарник `/src/target/release/nginr`,
  `nginr --version` печатает `nginr 0.1.0` (commit не печатается). Проверка
  велась против HEAD `5962f30` на момент проверки (полный hash
  `5962f30e5b82884e5538940514051b1a33d8208c`).
- `php:8.3-fpm`, digest
  `sha256:f4156d29d5d5926242b563ae311a493b2718154d3030335564a3078638a9793c`;
  PHP 8.3.37. Штатный пул `[www]` из `docker.conf` слушает TCP 9000.
  Дополнительный пул из [pool.conf](../tests/php_fpm/php-fpm/pool.conf) слушает
  `/run/php/php-fpm.sock` с `mode = 0666`.
- Эталонные stock-файлы:
  - `nginx:stable` (nginx/1.30.9) — есть только `/etc/nginx/fastcgi_params`
    (файла `fastcgi.conf` и `snippets/` в этом образе нет); его копия —
    [fastcgi_params](../tests/php_fpm/conf/nginx-stable/fastcgi_params);
  - Debian 12 `nginx-common 1.22.1-9+deb12u12` — `fastcgi.conf`,
    `fastcgi_params` и `snippets/fastcgi-php.conf`; в тестах использованы
    скопированные оттуда `fastcgi.conf` и `snippets/fastcgi-php.conf` —
    [debian-12](../tests/php_fpm/conf/debian-12).
- Docker Desktop на Windows; сеть `nginr-php-test`, общий volume
  `nginr-php-test-run` для сокета; сайт — [www/index.php](../tests/php_fpm/www/index.php)
  (печатает `PHP_OK <версия>` и CGI-переменные).
- На момент проверки рабочее дерево уже содержало незакоммиченные правки других
  агентов. Тесты запускались только с образом `iter33`; исходники в `src/` не
  менялись. Если образ пересобран из текущего рабочего дерева, результаты —
  особенно поведение ROUTE-03 — нужно перепроверить.

## 2. Что реально работает

### 2.1. Минимальный TCP-конфиг

Файл: [minimal-tcp.conf](../tests/php_fpm/conf/minimal-tcp.conf).

```nginx
worker_shutdown_timeout 5s;
events { worker_connections 256; }

http {
    upstream php_backend {
        server php-fpm:9000;   # имя контейнера/сервиса Docker
    }

    server {
        listen 0.0.0.0:18080;
        root /var/www/html;

        location ~ \.php$ {
            fastcgi_pass php_backend;
        }
    }
}
```

`nginr --test` — успешно. Запросы:

| Запрос | Результат |
|---|---|
| `GET /index.php?x=1` | `200 OK`; есть `x-powered-by: PHP/8.3.37`, `x-php-test: nginr`; тело начинается с `PHP_OK 8.3.37`; `REQUEST_METHOD=GET`, `QUERY_STRING=x=1`, `REQUEST_URI=/index.php?x=1`, `SCRIPT_NAME=/index.php`, `SCRIPT_FILENAME=/var/www/html/index.php`, `DOCUMENT_ROOT=/var/www/html`, `GET_X=1`. |
| `POST /index.php?x=1&y=two` с `--data 'a=hello+world&x=7'`, `Cookie: sid=abc123`, `X-Test: marker-value`, `Content-Type: application/x-www-form-urlencoded` | `200 OK`; `REQUEST_METHOD=POST`, `CONTENT_TYPE=application/x-www-form-urlencoded`, `CONTENT_LENGTH=17`, `POST_A=hello world`, `COOKIE_SID=abc123`, `HTTP_COOKIE=sid=abc123`, `HTTP_X_TEST=marker-value`, `INPUT=a=hello+world&x=7`. |
| `POST /index.php` с `Content-Type: text/plain` и телом `RAW_BODY_123` | `200 OK`; `CONTENT_LENGTH=12`, `INPUT=RAW_BODY_123`. |
| `GET /info.php` | `200 OK`, `text/html; charset=UTF-8`, вывод `phpinfo()` (около 80 КБ). |
| `GET /nope.php` | `404 Not Found` от PHP-FPM, тело `File not found.`, `x-powered-by` сохраняется. |

Вывод: базовый FastCGI-транспорт, разбор CGI-ответа, заголовки, тела POST,
`php://input`, cookies и query string работают с настоящим PHP-FPM. В минимальном
конфиге **не нужны** строки `fastcgi_param`: встроенные значения по умолчанию уже
содержат `REQUEST_METHOD`, `SCRIPT_NAME`, `SCRIPT_FILENAME` (= `root` + скрипт),
`PATH_INFO`, `REQUEST_URI`, `DOCUMENT_ROOT`, `QUERY_STRING`, `CONTENT_LENGTH`,
`CONTENT_TYPE` и `HTTP_*` из заголовков запроса. Явный `fastcgi_param` переопределяет
их по имени. `SERVER_PROTOCOL` и `REQUEST_SCHEME` по умолчанию пустые.

### 2.2. Адрес FastCGI: IP, прямой hostname и unix

`fastcgi_pass 172.22.0.2:9000;` (IP контейнера) работает; с `fastcgi_param SCRIPT_FILENAME $request_filename;` запрос `/index.php?x=rf` возвращает `200 OK` и правильный `SCRIPT_FILENAME=/var/www/html/index.php`.

**P1 fixed:** прямой `fastcgi_pass php-fpm:9000;` (и `localhost:port`) принимается, hostname резолвится **при запуске** через ОС во все A/AAAA (dedup, IPv4 первыми) как TCP peers; неразрешимое имя — `ConfigError`. Имя без порта остаётся именем `upstream` (upstream-группа по-прежнему поддерживается). `direct-host.conf` проверен с реальным PHP: `PHP_OK 8.3.37`. Для Docker это устраняет обязательный обход через `upstream php_backend { server php-fpm:9000; }` (сам upstream также работает; после смены IP контейнера нужен restart).

**P1 fixed — Unix:** `fastcgi_pass unix:/abs/path;` (только FastCGI; scgi/uwsgi/memcached Unix по-прежнему отвергаются), путь absolute/nonempty, без NUL/control. Parser принимает Unix на Windows, но runtime-connect даёт 502. Транспорт — `Stream::Tcp|Unix` с теми же timeouts/errors/cancel. Unix-socket проверен на реальном PHP (`/run/php/php-fpm.sock`, volume mode 0666), GET и POST → `PHP_OK`. TCP keepalive-пул без изменений; Unix отдельным keepalive-smoke не подтверждён (не обещать reuse без проверки).

### 2.3. `fastcgi_index`, `fastcgi_split_path_info` и PATH_INFO

Файл: [split-path.conf](../tests/php_fpm/conf/split-path.conf). Location с
регулярным выражением `~ \.php(/|$)` (важно: Debian-овский `~ \.php$` не
захватывает `/extra`), внутри:

```nginx
fastcgi_split_path_info ^(.+?\.php)(/.*)$;
fastcgi_index index.php;
fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
fastcgi_param SCRIPT_NAME $fastcgi_script_name;
fastcgi_param PATH_INFO $fastcgi_path_info;
fastcgi_pass php_backend;
```

`nginr --test` — успешно. Результаты:

| Запрос | SCRIPT_NAME | SCRIPT_FILENAME | PATH_INFO | QUERY_STRING |
|---|---|---|---|---|
| `/index.php` | `/index.php` | `/var/www/html/index.php` | пусто | пусто |
| `/index.php/extra` | `/index.php` | `/var/www/html/index.php` | `/extra` | пусто |
| `/index.php/extra/more?x=9` | `/index.php` | `/var/www/html/index.php` | `/extra/more` | `x=9` |

Все три запроса вернули `200 OK` и `PHP_OK 8.3.37`: PHP-FPM корректно принял
переданные `SCRIPT_FILENAME` и `PATH_INFO`. `$fastcgi_script_name`,
`$fastcgi_path_info`, `$document_root`, `$request_filename` работают. Строка
`set $path_info $fastcgi_path_info;` из Debian-сниппета парсером принимается.

### 2.4. Прочее, что проверено

- nginr в контейнере под UID `65534:65534` (`--user 65534:65534`) с
  [minimal-tcp.conf](../tests/php_fpm/conf/minimal-tcp.conf) вернул `200` и
  `PHP_OK 8.3.37` на `/index.php?x=nonroot` — TCP-путь не требует root.
- `upstream php_backend { server php-fpm:9000; keepalive 4; }` +
  `fastcgi_keep_conn on;`: восемь последовательных запросов к `/index.php`
  вернули `200` (реальный PHP-FPM, не mock). `--test` также принимает
  `fastcgi_intercept_errors on`, `fastcgi_pass_request_headers off`,
  `fastcgi_pass_request_body off`, `fastcgi_read_timeout 30s`.
- Сокет `/run/php/php-fpm.sock` существует и имеет вид
  `srw-rw-rw- 1 www-data www-data` (mode `0666`). Permissions для не-root
  клиента не проблема; проблема — отсутствие `unix:` в nginr (см. ниже).

## 3. Stock-параметры и Debian include — ИСПРАВЛЕНО (P1)

На `nginr-bench:php-fpm-p1` реальный smoke: **SMOKE OK, 71 PASS**; проверены 11 конфигов, включая `stock-params.conf`, `stock-params-extra.conf`, `debian-12/site.conf`, `direct-host.conf`, `unix-socket.conf`. Старый отказ «ещё не принимается» на stock-переменных больше не воспроизводится.

Новые FCGI-переменные/семантика: `$query_string` — алиас `$args`; `$request_scheme` — алиас `$scheme`; `$server_protocol` — `HTTP/1.0`/`HTTP/1.1`, для H2 `HTTP/2.0`, для H3 `HTTP/3.0`; `$nginx_version` = `CARGO_PKG_VERSION` (`0.1.0`; документированное отличие от версии nginx); `$realpath_root` = canonicalize(`$document_root`) если путь существует, иначе текстовый fallback. Все переменные stock `nginx:stable fastcgi_params`, Debian `fastcgi.conf` и `snippets/fastcgi-php.conf` покрыты. `fastcgi_param NAME VALUE if_not_empty;`: третий литерал — только `if_not_empty`; missing/empty значение опускается, непустое отправляется; другие third/extra args — ошибка конфига. Явные `fastcgi_param` сохраняют порядок/дубликаты; defaults пропускаются для переопределённых имён (case-insens).

Относительный `include` теперь сначала ищется от главного каталога конфига/nginx prefix, и только если там нет — fallback от каталога включающего файла. Debian snippet `include fastcgi.conf;` работает; существующие `../common`-фикстуры сохранены. Реальный smoke на stock `fastcgi_params`: `SERVER_PROTOCOL=HTTP/1.1`, `REQUEST_SCHEME=http`, пустой `HTTPS` опущен, `GATEWAY_INTERFACE=CGI/1.1`, `REDIRECT_STATUS=200`, `SERVER_SOFTWARE=nginx/0.1.0`; `$request_scheme`/`$realpath_root` корректны; `if_not_empty` пустой опускается, непустой отправляется, два аргумента с пустым значением всё равно отправляют пустое (nginx-семантика). POST работает. Debian12 `site.conf`: `/index.php?x=snippet` → `PHP_OK` с параметрами из `fastcgi.conf`. Замечание: `/` в этом fixture может дать 404, потому что в нём нет `location /`/index-маршрута; это не блокер.

## 4. Unix-сокет — ИСПРАВЛЕНО (P1)

`unix-socket.conf` (`fastcgi_pass unix:/run/php/php-fpm.sock;`) проходит `--test`; реальный GET и POST через Unix-сокет дают `PHP_OK`. Сокет создаётся PHP-FPM в общем Docker-volume; nginx-контроль также работает. Parser: только FastCGI, absolute/nonempty path, без NUL/control; Windows parser принимает, но runtime connect → 502. `Stream` имеет `Tcp`/`Unix` с теми же timeouts/errors/cancel. TCP keepalive-пул не менялся; отдельного Unix keepalive smoke нет — не заявлять reuse Unix как проверенный. scgi/uwsgi/memcached Unix-сокеты по-прежнему не поддерживаются.

## 5. ROUTE-03: `try_files`/`index` — ИСПРАВЛЕНО (2026-12-15)

В `nginr-bench:iter33` типовой `index index.php;` + `try_files $uri $uri/ =404;` + PHP-location отдавал на `GET /` **исходник index.php** (`200 application/octet-stream`), а front-controller fallback давал raw source/404/args-ошибку. Это был критичный P0. **На свежем образе `nginr-bench:php-route03` дефект закрыт:** `static-index.conf`, `front-controller-plain.conf` и `front-controller-args.conf` проходят `--test`; `GET /` → `PHP_OK 8.3.37` (нет `<?php`), `/index.php`, статика, missing404, front fallback `/foo/bar`, query string и POST body/POST_A/INPUT проверены. Smoke-скрипт обновлён под эти последовательности.

Реализация ROUTE-03 (7 новых тестов с FastCGI mock): `try_files` последний аргумент никогда не файл — это `=code` или URI fallback с `?query`, `@name` — явная ошибка конфига; предыдущие аргументы file/dir/литералы/шаблоны через `Files.base` root/alias, `mapped_path`, `join_decoded`/`resolve_under` отвергают `..`, `%2e%2e`, backslash, NUL и symlink escape. Найденный файл: static→static, app location→fastcgi/scgi/uwsgi/memcached handler (не static). Найденный каталог: static→index. Fallback — общий internal redirect ROUTE-02: лимит 10 hops, cycle→500; `req.uri`/args обновляются, `internal_request=true`, заново выполняются location/rewrite/access/precontent. Method/body сохраняются включая POST. Query: `?$args` сохраняет, `?new` заменяет, `?` очищает, **без `?` args очищаются**; `try_files` раскрывает `$uri`, `$args`, `$is_args`, `$request_uri`, `$fastcgi_script_name`, `$fastcgi_path_info`. `index` — relative & absolute URI; absolute fallback делает internal redirect без stat; relative проверяется через root/alias только для URI, заканчивающегося `/`, затем redirect и повтор location/rewrite/access/handler с сохранением args. `index` — только static module; для app handler приоритет у `fastcgi_index`. `index.php` больше не отдаётся как статика: `/` и `/sub/` уходят internal redirect в `/index.php`/`/sub/index.php` → regex PHP-location → FastCGI. `static index.html` работает; каталог без index → autoindex/403 (было 404); `/file/`→404; missing→404. Default `try_files` теперь пуст как в nginx (default index.html сохранён), static-поведение покрыто тестами. Для app locations снято общее запрещение `fastcgi_pass`+files для всех app passes: Files effective root/alias, inherited index/error_page, location-level try_files (server-level try_files не переносится в app, чтобы сохранить PATH_INFO), default `SCRIPT_FILENAME` root/alias+uri, `SCRIPT_NAME`/`PATH_INFO` после try_files split. `=code` использует error_response/error_page. Proxy/gRPC pass по-прежнему отвергают try_files. Access: first screen заряжает limit_conn/req; после try_files/index redirect access перезапускается, но лимиты повторно не заряжаются; guard держится до конца запроса. В `auth_request_set` тестах ожидания обновлены (GET / с index.html теперь auth-подзапрос дважды из-за rerun; 401/403 один раз; логи без изменений). Ограничения: named @locations reject; try_files всё ещё не с proxy/grpc_pass; alias regex reject, prefix/exact works; переменные в index-именах reject; absolute index без query; literal try_files `%`/`..` reject; каталог без trailing `/` в static non-exact → internal redirect `<uri>/` (не external 301); exact direct index; error_page остаётся файлом, не internal redirect; `REQUEST_URI` оригинальный.

Workaround-конфиги (`safe-tcp.conf`, `front-controller-workaround.conf`) сохранены для сравнения и старых образов; для свежего образа они больше не обязательны.

## 6. Остаточные ограничения и приоритеты (после P1 fixes)

| Приоритет | Что | Почему / что именно |
|---|---|---|
| **P0/P1 (исправлено)** | ROUTE-03 raw-source, app-location try_files/index, stock `fastcgi_params`/vars, relative include, Unix socket, direct hostname | Проверено на реальном PHP 8.3.37 (`php-route03`, затем `php-fpm-p1`: **SMOKE OK 71 PASS**); типовые TCP/Unix/stock-конфиги работают. Сохранять регрессионные smoke-тесты. |
| **P2** | `fastcgi_buffering`, `invalid_header` и прочие app buffering/next_upstream token-ы | `fastcgi_buffering off` → «ещё не принимается»; `fastcgi_next_upstream invalid_header` → «ещё не принимается». Не блокируют типовой PHP-FPM. |
| **Ограничения, не блокеры** | `$nginx_version` — собственная версия `0.1.0`, не версия nginx; Unix keepalive reuse отдельно не подтверждён; Windows Unix-connect →502; scgi/uwsgi/memcached Unix не поддержан; app cache/буферизация относятся к P2 | Документированные отличия/особые платформы. |

### Предлагаемый порядок работ

1. **P2 app buffering/next_upstream:** `fastcgi_buffering`, `invalid_header` и остальные токены/буферные режимы для приложений.
2. **Регрессионный CI:** вынести [tests/php_fpm](../tests/php_fpm) в nightly/тегируемый Docker-тест: `php:8.3-fpm` + свежий образ nginr, 11 конфигов `--test`, реальные GET/POST через TCP и Unix, stock params и negative checks.
3. **Документировать отличия:** `$nginx_version` = 0.1.0, Windows Unix runtime 502, scgi/uwsgi Unix reject, Unix keepalive не подтверждён.

## 7. Артефакты и воспроизведение

Новые файлы — преимущественно в [tests/php_fpm](../tests/php_fpm); эта документация — новый файл в `docs/`. После ROUTE-03 исходники исправления и smoke обновлены; коммитов нет.

```text
tests/php_fpm/
  smoke.ps1                             # автотест реального PHP-FPM + nginr
  www/{index.php,info.php,plain.txt}
  php-fpm/pool.conf                      # Unix-пул [nginr-php-test], mode 0666
  conf/minimal-tcp.conf                 # проверенный TCP-минимум
  conf/safe-tcp.conf                    # безопасный обход без $uri/ и index
  conf/split-path.conf                  # split_path_info + fastcgi_index
  conf/static-index.conf                # типовой index/try_files; на свежем образе PHP_OK без raw source
  conf/front-controller-{args,plain,workaround}.conf
  conf/stock-params.conf                # include nginx:stable fastcgi_params
  conf/nginx-stable/fastcgi_params
  conf/debian-12/{site.conf,fastcgi.conf,snippets/fastcgi-php.conf}
  conf/direct-host.conf, unix-socket.conf, snippet-try-files.conf
  conf/nginx-control-{unix,snippet}.conf  # контрольные конфиги nginx:stable
```

Минимальные команды (из корня репозитория; bash):

```bash
docker network create nginr-php-test
docker volume create nginr-php-test-run

docker run -d --name nginr-php-fpm-test --network nginr-php-test \
  --network-alias php-fpm \
  -v "$PWD/tests/php_fpm/www:/var/www/html:ro" \
  -v "$PWD/tests/php_fpm/php-fpm/pool.conf:/usr/local/etc/php-fpm.d/zz-nginr-test.conf:ro" \
  -v nginr-php-test-run:/run/php php:8.3-fpm

docker run --rm --network nginr-php-test \
  --entrypoint /src/target/release/nginr \
  -v "$PWD/tests/php_fpm:/test:ro" \
  nginr-bench:php-fpm-p1 --test /test/conf/safe-tcp.conf

docker run -d --name nginr-php-nginr-test --network nginr-php-test \
  -p 127.0.0.1:18080:18080 \
  -v "$PWD/tests/php_fpm:/test:ro" \
  -v "$PWD/tests/php_fpm/www:/var/www/html:ro" \
  -v nginr-php-test-run:/run/php \
  nginr-bench:php-fpm-p1 /test/conf/safe-tcp.conf

curl -i 'http://127.0.0.1:18080/index.php?x=1'
curl -i 'http://127.0.0.1:18080/'
curl -i -X POST 'http://127.0.0.1:18080/index.php?x=1&y=two' \
  --data 'a=hello+world&x=7' -H 'Cookie: sid=abc123' \
  -H 'X-Test: marker-value'
```

Автоматический прогон (сам поднимает и убирает контейнеры, сеть и volume;
проверены GET/POST/headers/static/`/` без утечки исходника):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\php_fpm\smoke.ps1
```

`smoke.ps1` использует `nginr-bench:php-fpm-p1` и `php:8.3-fpm` по умолчанию, порт `18090` (меняется `-Port`), `-Keep` оставляет контейнеры для отладки. На этом образе: **SMOKE OK, 71 PASS**; `--test` на 11 конфигах (minimal/safe/split-path/static-index/front-controller-plain/args/stock-params/stock-params-extra/debian-12/direct-host/unix-socket), реальные GET/POST TCP и Unix, stock params и `if_not_empty`. Образ `nginr-bench:iter33` — исторический снимок с прежним ROUTE-03 дефектом; `nginr-bench:php-route03` подтвердил исправление ROUTE-03, `nginr-bench:php-fpm-p1` — P1. Остаточные ограничения только P2/особые (fastcgi_buffering/invalid_header, $nginx_version=0.1.0, Windows Unix runtime 502, scgi/uwsgi Unix reject, Unix keepalive не подтверждён).

ROUTE-03 raw-source leak больше не воспроизводится на `nginr-bench:php-route03`: `GET /` с `static-index.conf` должен дать `PHP_OK 8.3.37`, не текст `<?php`.

Очистка после проверки: `docker rm -f nginr-php-fpm-test nginr-php-nginr-test`
(и контрольные `nginr-php-nginx-control*`), затем
`docker network rm nginr-php-test; docker volume rm nginr-php-test-run`.
Образы `php:8.3-fpm`, `nginr-bench:iter33`, `nginr-bench:php-route03` и `nginr-bench:php-fpm-p1` в рамках проверки не удалялись.
