# PHP-FPM: фактическая проверка совместимости

**Статус:** проверено 2026-12-15 на реальном `php:8.3-fpm` и `nginr-bench:iter33`.
**Коротко:** PHP уже работает через TCP FastCGI с nginr-специфичным минимальным
конфигом. Типовой Debian/Ubuntu-конфиг и Unix-сокет пока не работают. Отдельно
нашлась опасная особенность ROUTE-03: связка `index index.php;` +
`try_files ... $uri/ ...` + PHP-location отдаёт клиенту **исходный код PHP**.
До исправления ROUTE-03 типовые конфиги nginx использовать нельзя.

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

## 5. ROUTE-03: `try_files`/`index` отдают исходники PHP (критично)

Это не «красивые URL не работают», а раскрытие исходного кода. Воспроизведение
на [static-index.conf](../tests/php_fpm/conf/static-index.conf):

```nginx
server {
    listen 0.0.0.0:18080;
    root /var/www/html;
    index index.php index.html;

    location / { try_files $uri $uri/ =404; }
    location ~ \.php$ { fastcgi_pass php_backend; }
}
```

`nginr --test` проходит. Фактические ответы:

| Запрос | Ответ |
|---|---|
| `GET /` | `200 OK`, `content-type: application/octet-stream`, тело начинается с `<?php declare(strict_types=1);` — **исходник index.php** |
| `GET /index.php?x=1` | `200 OK`, `PHP_OK 8.3.37` (прямой запрос к PHP-location исполняется) |
| `GET /plain.txt` | `200 OK`, `STATIC_OK` |

Причина в текущем `locate` для `try_files`: `$uri/` находит индексный файл и
возвращает его как статический файл, без внутреннего redirect в PHP-location.
`try_files` с fallback-файлом ведёт себя так же. В
[front-controller-plain.conf](../tests/php_fpm/conf/front-controller-plain.conf):

```nginx
index index.php;
location / { try_files $uri $uri/ /index.php; }
location ~ \.php$ { fastcgi_pass php_backend; }
```

`GET /` и `GET /foo/bar?x=1` возвращают `200` и **исходник index.php**
(`application/octet-stream`).

Типичный Laravel/Symfony-вариант с query string
([front-controller-args.conf](../tests/php_fpm/conf/front-controller-args.conf)):

```nginx
location / { try_files $uri $uri/ /index.php?$args; }
location ~ \.php$ { fastcgi_pass php_backend; }
```

`nginr --test` его принимает, но это не внутренний redirect: `/index.php?$args`
считается литеральным именем файла. Поэтому `/foo/bar?x=1` возвращает `404`
«не найдено»; параметры запроса в fallback не подставляются. При этом `/` всё
равно отдаёт исходник через `$uri/` + `index index.php;`.

### 5.1. Что можно использовать как безопасный обход сейчас

**Консервативный вариант** — [safe-tcp.conf](../tests/php_fpm/conf/safe-tcp.conf):
не задавать `index index.php;`, не использовать `$uri/` и файловые fallback;
корень явно отправлять в PHP через `fastcgi_index`.

```nginx
server {
    listen 0.0.0.0:18080;
    root /var/www/html;

    location = / {
        fastcgi_index index.php;
        fastcgi_pass php_backend;
    }

    location / { try_files $uri =404; }
    location ~ \.php$ { fastcgi_pass php_backend; }
}
```

Проверено: `/` → `200` / `PHP_OK 8.3.37`, `/index.php?x=1` → `200` /
`PHP_OK 8.3.37`, `/plain.txt` → `200` / `STATIC_OK`, `/foo/bar` → `404`,
`/index.php/extra` → `404`. Исходники PHP не отдаются. Красивые URL при этом не
работают; для PATH_INFO нужен отдельный location из п. 2.3.

**Экспериментальный обход для front-controller** —
[front-controller-workaround.conf](../tests/php_fpm/conf/front-controller-workaround.conf):
статические расширения обслуживает regex-location с `try_files $uri =404;`,
`.php` идут в PHP, а `location /` сам подставляет front controller:

```nginx
location ~* \.(?:css|js|mjs|png|jpe?g|gif|ico|svg|webp|txt|html?|xml|woff2?)$ {
    try_files $uri =404;
}
location ~ \.php$ { fastcgi_pass php_backend; }
location / {
    fastcgi_param SCRIPT_FILENAME $document_root/index.php;
    fastcgi_param SCRIPT_NAME /index.php;
    fastcgi_pass php_backend;
}
```

Проверено: `/` → `200` / `PHP_OK 8.3.37`; `/foo/bar?x=7` → `200` /
`PHP_OK 8.3.37`, `REQUEST_URI=/foo/bar?x=7`, `QUERY_STRING=x=7`,
`SCRIPT_NAME=/index.php`, `SCRIPT_FILENAME=/var/www/html/index.php`;
`/plain.txt` → `STATIC_OK`; `/index.php?x=2` → `PHP_OK`; `/missing.css` → `404`.
Это не замена ROUTE-03: список статических расширений нужно поддерживать вручную,
`try_files` для приложения не выполняется, `SCRIPT_NAME` переопределён, а
`/index.php/extra` уходит в front controller с пустым `PATH_INFO`. Для продакшена
до исправления ROUTE-03 такой обход следует считать временным и проверять на
конкретном приложении.

## 6. Блокеры и приоритеты

| Приоритет | Что | Почему / что именно |
|---|---|---|
| **P0 (безопасность)** | **ROUTE-03**: `index`/`try_files` в статических location должны делать внутренний redirect в app-location, а не отдавать файл как статику | Сейчас типовой `index index.php;` + `try_files $uri $uri/ =404;` отдаёт **исходник PHP** на `/`; `try_files ... /index.php;` — на произвольный путь. Это блокер для любых типовых конфигов. |
| **P1 (совместимость)** | `try_files`/`index`/`alias` рядом с `fastcgi_pass` | Без этого не проходит `snippets/fastcgi-php.conf`; ошибка `fastcgi_pass вместе с файлами`. Нужно, как минимум, `try_files $fastcgi_script_name =404;` для app-location. |
| **P1 (совместимость)** | Stock `fastcgi_params`/`fastcgi.conf` | Нет `$query_string` (алиас `$args`), `$server_protocol`, `$nginx_version`; нет `if_not_empty`; нет `$realpath_root`; `$request_scheme` не поддерживается. Ошибки — в п. 3.1. |
| **P1 (совместимость)** | Семантика `include` | Относительный include сейчас от каталога включающего файла; nginx — от префикса конфигурации. Из-за этого stock Debian-сниппет после `include fastcgi.conf;` ищет `snippets/fastcgi.conf`. |
| **P1 (инфраструктура)** | Unix domain socket для FastCGI | `fastcgi_pass: unix ещё не принимается`; нужен `unix:` в парсере, `UnixStream` в транспорте и ключ пула для sockaddr. Многие образы PHP-FPM по умолчанию используют Unix-сокет. Плюс документировать права (`listen.mode=0666` или общая группа; nginr под non-root). |
| **P1 (удобство/Docker)** | Имя хоста прямо в `fastcgi_pass` | Сейчас `fastcgi_pass php:9000` → `адрес или upstream`; обход — `upstream php_backend { server php:9000; }`. Для compose-примеров это неочевидно; можно либо принять host:port в `fastcgi_pass`, либо явно документировать upstream. |
| **P2 (удобство)** | `fastcgi_buffering`, остальные `next_upstream`-токены, `fastcgi_index` в `location = /` и т.п. | Не блокируют базовый PHP; `fastcgi_buffering off` → `ещё не принимается`, `invalid_header` → `ещё не принимается`. |

### Предлагаемый порядок работ

1. **ROUTE-03 / безопасность:** реализовать внутренний redirect для index-файлов
   и `try_files`-fallback (включая app-location и query args), закрыть утечку
   исходников регрессионными тестами: `/` с `index index.php` + `try_files $uri $uri/ =404;`
   должен исполняться, `/foo/bar` с `/index.php`-fallback — попадать в PHP, а не
   отдавать `<?php`.
2. **App-location `try_files`/`index`:** разрешить
   `try_files $fastcgi_script_name =404;` (и `index`) вместе с `fastcgi_pass`,
   проверить split/path-info как в Debian-сниппете.
3. **Параметры и include:** добавить `$query_string` = `$args`,
   `$server_protocol`, `$nginx_version` (или `nginx/$nginx_version` литерал),
   `$realpath_root`; поддержать `fastcgi_param ... if_not_empty`; привести
   относительный `include` к семантике nginx (префикс конфигурации) и покрыть
   тестами `fastcgi_params`/`fastcgi.conf`.
4. **Unix-сокет:** парсер `fastcgi_pass unix:/path`, Unix-транспорт и пул;
   тест с реальным PHP-FPM на общем volume; в документации — mode/группа и
   поведение non-root nginr.
5. **Хост в `fastcgi_pass`:** принять `host:port` (резолв на старте, как у
   upstream) или оставить upstream как обязательный документированный способ.
6. **CI:** вынести [tests/php_fpm](../tests/php_fpm) в nightly/тегируемый
   Docker-тест: поднять `php:8.3-fpm` + `nginr-bench`, прогнать рабочие
   конфиги (`minimal-tcp.conf`, `safe-tcp.conf`, `split-path.conf`) и
   отрицательные проверки stock-конфигов. Реальный PHP-FPM, не mock.

## 7. Артефакты и воспроизведение

Новые файлы только в [tests/php_fpm](../tests/php_fpm); эта документация —
единственный новый файл в `docs/`. Исходники не менялись, коммитов нет.

```text
tests/php_fpm/
  smoke.ps1                             # автотест реального PHP-FPM + nginr
  www/{index.php,info.php,plain.txt}
  php-fpm/pool.conf                      # Unix-пул [nginr-php-test], mode 0666
  conf/minimal-tcp.conf                 # проверенный TCP-минимум
  conf/safe-tcp.conf                    # безопасный обход без $uri/ и index
  conf/split-path.conf                  # split_path_info + fastcgi_index
  conf/static-index.conf                # воспроизводит утечку исходников (ROUTE-03)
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

`smoke.ps1` использует `nginr-bench:iter33` и `php:8.3-fpm` по умолчанию,
порт `18090` (меняется `-Port`), `-Keep` оставляет контейнеры для отладки.
Скрипт проверяет только рабочий безопасный путь; известные пробелы
(stock-параметры, Unix, ROUTE-03) описаны выше и воспроизводятся отдельными
конфигами из `tests/php_fpm/conf`.

Для воспроизведения утечки ROUTE-03 остановить nginr-контейнер и запустить его с
`/test/conf/static-index.conf` (при тех же volume-монтированиях), затем:

```bash
curl -i 'http://127.0.0.1:18080/'   # ожидается сейчас: 200 + исходник <?php
```

Очистка после проверки: `docker rm -f nginr-php-fpm-test nginr-php-nginr-test`
(и контрольные `nginr-php-nginx-control*`), затем
`docker network rm nginr-php-test; docker volume rm nginr-php-test-run`.
Образы `php:8.3-fpm` и `nginr-bench:iter33` в рамках проверки не удалялись.
