# PHP-FPM: фактическая проверка совместимости

**Статус:** проверено 2026-12-15 на реальном `php:8.3-fpm` (PHP 8.3.37) и `nginr-bench:iter33`; после ROUTE-03 перепроверено на свежем `nginr-bench:php-route03`.
**Коротко:** **ROUTE-03 исправлен — raw-source leak закрыт.** Типовые `static-index.conf`, `front-controller-plain.conf` и `front-controller-args.conf` проходят `--test`; `GET /` и front-controller fallback дают `PHP_OK`, а не исходник `<?php`; проверены `/index.php`, статика, missing404, `/foo/bar`, query string и POST через fallback. PHP через TCP FastCGI работает типовыми конфигами; **stock PHP-FPM всё ещё не считать полностью рабочим** из-за оставшихся блокеров: stock `fastcgi_params`/переменные, относительный `include`, Unix-сокет, прямой hostname в `fastcgi_pass`, `fastcgi_buffering`/`invalid_header` и др. Рабочие и workaround-конфиги сохранены в harness; workaround больше не обязателен для закрытого leak.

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

### 2.2. Адрес FastCGI: IP можно, имя хоста — только через upstream

`fastcgi_pass 172.22.0.2:9000;` (IP контейнера) работает; вместе с
`fastcgi_param SCRIPT_FILENAME $request_filename;` запрос `/index.php?x=rf`
вернул `200 OK` и правильный `SCRIPT_FILENAME=/var/www/html/index.php`.

Прямое имя хоста отклоняется ещё при `--test`:

```text
fastcgi_pass: адрес или upstream
```

(пример — [direct-host.conf](../tests/php_fpm/conf/direct-host.conf)).

Рабочий вариант для Docker:

```nginx
upstream php_backend { server php-fpm:9000; }
location ~ \.php$ { fastcgi_pass php_backend; }
```

Имя `php-fpm` в `upstream server` разрешается при загрузке конфигурации; после
пересоздания контейнера PHP с другим IP nginr нужно перезапустить.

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

## 3. Типовой Debian/Ubuntu-конфиг: где именно он ломается

### 3.1. `include fastcgi_params;` из nginx:stable

[stock-params.conf](../tests/php_fpm/conf/stock-params.conf) подключает
[nginx-stable/fastcgi_params](../tests/php_fpm/conf/nginx-stable/fastcgi_params)
внутри `location ~ \.php$`. Первая ошибка:

```text
fastcgi_params:2: fastcgi_param: $query_string: ещё не принимается
```

Если последовательно исправлять только первую ошибку, получается такая цепочка
(все ошибки — из `nginr --test`):

| Шаг | Исправление | Следующая ошибка |
|---|---|---|
| 0 | stock-файл | `fastcgi_params:2: fastcgi_param: $query_string: ещё не принимается` |
| 1 | `$query_string` → `$args` | `fastcgi_params:11: fastcgi_param: $server_protocol: ещё не принимается` |
| 2 | удалить строку `SERVER_PROTOCOL` | `fastcgi_params:12: fastcgi_param: имя и значение` (это `HTTPS $https if_not_empty;`) |
| 3 | убрать `if_not_empty` (`fastcgi_param HTTPS $https;`) | `fastcgi_params:15: fastcgi_param: $nginx_version: ещё не принимается` |
| 4 | `SERVER_SOFTWARE nginx/$nginx_version` → литерал (`nginr`) | `--test` успешно |

Дополнительные переменные, встречающиеся в примерах (в stock-файле nginx:stable
их нет), тоже отклоняются:

| Строка `fastcgi_param` | Ошибка `--test` |
|---|---|
| `REQUEST_SCHEME $request_scheme` | `fastcgi_param: $request_scheme: ещё не принимается` |
| `REALPATH_ROOT $realpath_root` | `fastcgi_param: $realpath_root: ещё не принимается` |

При этом принимаются и работают: `$document_root`, `$request_filename`,
`$fastcgi_script_name`, `$fastcgi_path_info`, `$args`, `$uri`, `$request_uri`,
`$request_method`, `$content_type`, `$content_length`, `$scheme`, `$https`,
`$host`, `$remote_addr`, `$remote_port`, `$server_addr`, `$server_port`,
`$server_name`, `$remote_user`. Форма `fastcgi_param NAME VALUE if_not_empty;`
не поддерживается: парсер ждёт ровно два аргумента и сообщает
`fastcgi_param: имя и значение`.

### 3.2. `include snippets/fastcgi-php.conf;` из Debian 12

[site.conf](../tests/php_fpm/conf/debian-12/site.conf) повторяет
`sites-available/default`-стиль: `include snippets/fastcgi-php.conf;` и
`fastcgi_pass php_backend;`. Реальный stock-сниппет
[snippets/fastcgi-php.conf](../tests/php_fpm/conf/debian-12/snippets/fastcgi-php.conf)
заканчивается строкой `include fastcgi.conf;`.

Первая ошибка nginr:

```text
не удалось прочитать /test/conf/debian-12/snippets/fastcgi.conf:
No such file or directory (os error 2)
```

Причина: nginr раскрывает относительный `include` относительно каталога
**включающего файла** (`snippets/`), а nginx — относительно префикса конфигурации
(`/etc/nginx`, где и лежит `fastcgi.conf`). Контрольный `nginx:stable` с теми же
`snippets/fastcgi-php.conf` и `/etc/nginx/fastcgi.conf` вернул `200 OK` и
`PHP_OK 8.3.37` на `/index.php?x=snippet`, то есть сам сниппет и FPM-пул
исправны.

Если положить `fastcgi.conf` рядом со сниппетом (под правило nginr), следующая
ошибка:

```text
/probes/snippets/fastcgi.conf:3: fastcgi_param: $query_string: ещё не принимается
```

Если заменить `fastcgi.conf` на вариант только с поддерживаемыми параметрами,
следующая ошибка:

```text
fastcgi_pass вместе с файлами
```

Это реакция на строку `try_files $fastcgi_script_name =404;` внутри
`fastcgi-php.conf`. После её удаления из сниппета `nginr --test` проходит, и
`/index.php?x=41` возвращает `200` / `PHP_OK 8.3.37`. Но запрос `/` при
`index index.php index.html;` на уровне `server` и без `location /` возвращает
`404` «не найдено» — индекс каталога в PHP-location не превращается.

`try_files` и `index` рядом с `fastcgi_pass` в одном location отклоняются:

| Директива в location с `fastcgi_pass` | Ошибка `--test` |
|---|---|
| `try_files $fastcgi_script_name =404;` | `fastcgi_pass вместе с файлами` |
| `try_files $uri =404;` | `fastcgi_pass вместе с файлами` |
| `index index.php;` | `fastcgi_pass вместе с файлами` |
| `alias /var/www/html/;` в regex-location | `alias у регулярного location не задаётся` |

`fastcgi_buffering off;` (частая convenience-директива) даёт
`fastcgi_buffering ещё не принимается`. `fastcgi_next_upstream` принимает только
`error`, `timeout`, `non_idempotent`, `off`; например `invalid_header` даёт
`invalid_header ещё не принимается`.

## 4. Unix-сокет

[unix-socket.conf](../tests/php_fpm/conf/unix-socket.conf):

```nginx
location ~ \.php$ {
    fastcgi_pass unix:/run/php/php-fpm.sock;
}
```

`nginr --test`:

```text
/test/conf/unix-socket.conf:10: fastcgi_pass: unix ещё не принимается
```

Это отказ парсера, до попытки соединения. При этом:

- сокет реально создан PHP-FPM в общем Docker-volume и виден в nginr-контейнере:
  `srw-rw-rw- 1 www-data www-data 0 ... /run/php/php-fpm.sock`;
- контрольный `nginx:stable` с
  [nginx-control-unix.conf](../tests/php_fpm/conf/nginx-control-unix.conf) и
  `fastcgi_pass unix:/run/php/php-fpm.sock;` вернул `200 OK` / `PHP_OK 8.3.37`;
- nginr-контейнер под UID `65534` (nobody) может читать каталог сокета; для
  не-root nginr понадобится сокет с mode `0666` (или общая группа), но это
  условие не проверяется, пока нет самого `unix:`-транспорта.

Вывод: блокер Unix-сокета — только nginr (`fastcgi_pass`/транспорт/пул), а не
PHP-FPM и не права Docker-volume.

## 5. ROUTE-03: `try_files`/`index` — ИСПРАВЛЕНО (2026-12-15)

В `nginr-bench:iter33` типовой `index index.php;` + `try_files $uri $uri/ =404;` + PHP-location отдавал на `GET /` **исходник index.php** (`200 application/octet-stream`), а front-controller fallback давал raw source/404/args-ошибку. Это был критичный P0. **На свежем образе `nginr-bench:php-route03` дефект закрыт:** `static-index.conf`, `front-controller-plain.conf` и `front-controller-args.conf` проходят `--test`; `GET /` → `PHP_OK 8.3.37` (нет `<?php`), `/index.php`, статика, missing404, front fallback `/foo/bar`, query string и POST body/POST_A/INPUT проверены. Smoke-скрипт обновлён под эти последовательности.

Реализация ROUTE-03 (7 новых тестов с FastCGI mock): `try_files` последний аргумент никогда не файл — это `=code` или URI fallback с `?query`, `@name` — явная ошибка конфига; предыдущие аргументы file/dir/литералы/шаблоны через `Files.base` root/alias, `mapped_path`, `join_decoded`/`resolve_under` отвергают `..`, `%2e%2e`, backslash, NUL и symlink escape. Найденный файл: static→static, app location→fastcgi/scgi/uwsgi/memcached handler (не static). Найденный каталог: static→index. Fallback — общий internal redirect ROUTE-02: лимит 10 hops, cycle→500; `req.uri`/args обновляются, `internal_request=true`, заново выполняются location/rewrite/access/precontent. Method/body сохраняются включая POST. Query: `?$args` сохраняет, `?new` заменяет, `?` очищает, **без `?` args очищаются**; `try_files` раскрывает `$uri`, `$args`, `$is_args`, `$request_uri`, `$fastcgi_script_name`, `$fastcgi_path_info`. `index` — relative & absolute URI; absolute fallback делает internal redirect без stat; relative проверяется через root/alias только для URI, заканчивающегося `/`, затем redirect и повтор location/rewrite/access/handler с сохранением args. `index` — только static module; для app handler приоритет у `fastcgi_index`. `index.php` больше не отдаётся как статика: `/` и `/sub/` уходят internal redirect в `/index.php`/`/sub/index.php` → regex PHP-location → FastCGI. `static index.html` работает; каталог без index → autoindex/403 (было 404); `/file/`→404; missing→404. Default `try_files` теперь пуст как в nginx (default index.html сохранён), static-поведение покрыто тестами. Для app locations снято общее запрещение `fastcgi_pass`+files для всех app passes: Files effective root/alias, inherited index/error_page, location-level try_files (server-level try_files не переносится в app, чтобы сохранить PATH_INFO), default `SCRIPT_FILENAME` root/alias+uri, `SCRIPT_NAME`/`PATH_INFO` после try_files split. `=code` использует error_response/error_page. Proxy/gRPC pass по-прежнему отвергают try_files. Access: first screen заряжает limit_conn/req; после try_files/index redirect access перезапускается, но лимиты повторно не заряжаются; guard держится до конца запроса. В `auth_request_set` тестах ожидания обновлены (GET / с index.html теперь auth-подзапрос дважды из-за rerun; 401/403 один раз; логи без изменений). Ограничения: named @locations reject; try_files всё ещё не с proxy/grpc_pass; alias regex reject, prefix/exact works; переменные в index-именах reject; absolute index без query; literal try_files `%`/`..` reject; каталог без trailing `/` в static non-exact → internal redirect `<uri>/` (не external 301); exact direct index; error_page остаётся файлом, не internal redirect; `REQUEST_URI` оригинальный.

Workaround-конфиги (`safe-tcp.conf`, `front-controller-workaround.conf`) сохранены для сравнения и старых образов; для свежего образа они больше не обязательны.

## 6. Блокеры и приоритеты (после исправления ROUTE-03)

| Приоритет | Что | Почему / что именно |
|---|---|---|
| **P0 (исправлен)** | **ROUTE-03**: `index`/`try_files` в static location теперь внутренние redirect в app-location, а не статическая отдача | На `nginr-bench:php-route03` raw-source не воспроизводится; типовые static-index/front-controller тесты дают PHP_OK. Остаётся следить регрессионными тестами. |
| **P1 (совместимость)** | Stock `fastcgi_params`/`fastcgi.conf` | Нет `$query_string` (алиас `$args`), `$server_protocol`, `$nginx_version`; нет `if_not_empty`; нет `$realpath_root`; `$request_scheme` не поддерживается. |
| **P1 (совместимость)** | Семантика `include` | Относительный include сейчас от каталога включающего файла; nginx — от префикса конфигурации; Debian-сниппет после `include fastcgi.conf;` ищет `snippets/fastcgi.conf`. |
| **P1 (инфраструктура)** | Unix domain socket для FastCGI | `fastcgi_pass: unix ещё не принимается`; нужен `unix:` в парсере, `UnixStream` в транспорте и ключ пула для sockaddr. Многие образы PHP-FPM по умолчанию используют Unix-сокет. |
| **P1 (удобство/Docker)** | Имя хоста прямо в `fastcgi_pass` | `fastcgi_pass php:9000` → `адрес или upstream`; обход — `upstream php_backend { server php:9000; }`. |
| **P2 (удобство)** | `fastcgi_buffering`, остальные `next_upstream`-токены, `fastcgi_index` в `location = /` и т.п. | Не блокируют базовый PHP; `fastcgi_buffering off` → «ещё не принимается», `invalid_header` → «ещё не принимается». |

### Предлагаемый порядок работ

1. **Параметры и include:** добавить `$query_string` = `$args`, `$server_protocol`, `$nginx_version` (или `nginx/$nginx_version` литерал), `$realpath_root`; поддержать `fastcgi_param ... if_not_empty`; привести относительный `include` к семантике nginx (префикс конфигурации) и покрыть тестами `fastcgi_params`/`fastcgi.conf`.
2. **Unix-сокет:** парсер `fastcgi_pass unix:/path`, Unix-транспорт и пул; тест с реальным PHP-FPM на общем volume; права (`mode=0666`/группа) и non-root nginr.
3. **Хост в `fastcgi_pass`:** принять `host:port` (резолв на старте, как у upstream) или оставить upstream как обязательный документированный способ.
4. **Buffering/next_upstream:** `fastcgi_buffering`, `invalid_header` и остальные app-буферные режимы (P2).
5. **CI:** вынести [tests/php_fpm](../tests/php_fpm) в nightly/тегируемый Docker-тест: `php:8.3-fpm` + свежий образ nginr, рабочие конфиги (`minimal-tcp.conf`, `safe-tcp.conf`, `split-path.conf`, `static-index.conf`, `front-controller-plain.conf`, `front-controller-args.conf`) и отрицательные stock-проверки. Реальный PHP-FPM, не mock.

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
  nginr-bench:iter33 --test /test/conf/safe-tcp.conf

docker run -d --name nginr-php-nginr-test --network nginr-php-test \
  -p 127.0.0.1:18080:18080 \
  -v "$PWD/tests/php_fpm:/test:ro" \
  -v "$PWD/tests/php_fpm/www:/var/www/html:ro" \
  -v nginr-php-test-run:/run/php \
  nginr-bench:iter33 /test/conf/safe-tcp.conf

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

`smoke.ps1` использует `nginr-bench:iter33` и `php:8.3-fpm` по умолчанию, порт `18090` (меняется `-Port`), `-Keep` оставляет контейнеры для отладки. Для проверки ROUTE-03 передайте свежий образ: `-NginrImage nginr-bench:php-route03`. Скрипт поднимает safe/minimal, затем static-index, front-controller-plain и front-controller-args и проверяет `PHP_OK`, отсутствие `<?php`, статику, query string и POST через fallback; старый iter33 содержит прежний дефект. Оставшиеся пробелы (stock-параметры, Unix и др.) описаны выше и воспроизводятся отдельными конфигами из `tests/php_fpm/conf`.

ROUTE-03 raw-source leak больше не воспроизводится на `nginr-bench:php-route03`: `GET /` с `static-index.conf` должен дать `PHP_OK 8.3.37`, не текст `<?php`.

Очистка после проверки: `docker rm -f nginr-php-fpm-test nginr-php-nginr-test`
(и контрольные `nginr-php-nginx-control*`), затем
`docker network rm nginr-php-test; docker volume rm nginr-php-test-run`.
Образы `php:8.3-fpm`, `nginr-bench:iter33` и свежий `nginr-bench:php-route03` в рамках проверки не удалялись.
