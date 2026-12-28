# Руководство

`nginr` читает текстовую конфигурацию и обслуживает HTTP, поток TCP/UDP и почтовые протоколы IMAP, POP3 и SMTP. Это отдельная программа на Rust.

Сборка и запуск на Linux, Windows, macOS, из пакета и из Docker описаны в [корневом README](../README.md). Ниже — как устроен процесс и как писать конфигурацию. Полный список директив и их параметров — в [справочнике](directives/README.md).

## Запуск

Процессу нужен путь к файлу конфигурации:

```text
nginr [--] <конфиг>
nginr --test <конфиг>
nginr -s reload <конфиг>
nginr --print-default-config
nginr --help
nginr --version
```

`--test` загружает конфигурацию и не открывает слушающие сокеты. Файлы журналов из конфигурации при этом могут быть созданы. `--print-default-config` печатает минимальный пример в stdout. На Windows `nginr -s reload <конфиг>` будит уже запущенный процесс с тем же файлом. Коды возврата: `0` успех, `1` ошибка конфигурации или запуска, `2` ошибка аргументов.

Из каталога проекта пример запускается так:

```bash
cargo run -- config.example.conf
```

Пример слушает `127.0.0.1:8080` и отдаёт каталог `public`. Рабочий каталог процесса должен быть корнем репозитория, иначе `root public` не найдёт файлы.

`pid` пишет файл с номером процесса после успешного bind и удаляет его при остановке. `--test` этот файл не пишет.

Остановка: Ctrl+C. На Unix ещё SIGTERM. На Unix SIGHUP перечитывает тот же файл конфигурации без остановки процесса. Живые клиентские сессии HTTP, stream и mail остаются открытыми. Новые соединения видят новую конфигурацию. Кэш TLS-сессий и ticketer сохраняются, если байты сертификата двери и `ssl_session_*` не менялись. Смена сертификата сбрасывает старые TLS-сессии этой двери и не закрывает уже открытое соединение. Ошибка разбора или неудачный bind оставляет прежнюю конфигурацию и прежние двери. На Windows тот же файл перечитывает команда `nginr -s reload <конфиг>`: она открывает именованное событие работающего процесса. Если процесс с этим конфигом не запущен, команда пишет ошибку в stderr и выходит с кодом 1. Журнал процесса идёт в stdout. Уровень задаёт `RUST_LOG`, иначе `info`. Тело запроса в журнал не пишется.

## Синтаксис конфигурации

Конфигурация — текст: директивы, блоки, комментарии `#`, строки в кавычках и `include`. Это не TOML.

Верхний уровень содержит блоки `events`, `http`, `stream` и `mail`. HTTP-сервер описывают `events` и `http` с вложенными `server` и `location`.

Путь в `include` считается от каталога файла, который его подключил. Цикл `include`, файл больше 1 МиБ и вложенность глубже 16 уровней останавливают запуск.

Неизвестная директива останавливает запуск, в ошибке есть её имя. Директива nginx, которой у `nginr` пока нет, тоже останавливает запуск: в ошибке есть файл, строка и текст «есть в nginx, у нас пока нет». Процесс не пропускает неподдерживаемую настройку молча. Ошибка конфигурации при reload оставляет прежнюю конфигурацию, а в журнале пишется, что именно неверно.

Адрес `listen` обязателен. Два `listen` на один адрес, из которых один с `ssl`, а другой без, не стартуют.

На Windows конфигурация с сокетом `unix:` принимается, обращение к такому сокету во время работы даёт 502.

## Пример: статика

Файл [`config.example.conf`](../config.example.conf) отдаёт каталог `public` на петлевом адресе:

```nginx
worker_shutdown_timeout 30s;
worker_processes 1;

events {
    worker_connections 1024;
}

http {
    client_max_body_size 1m;
    large_client_header_buffers 4 8k;
    client_header_timeout 60s;
    client_body_timeout 60s;
    send_timeout 60s;

    server {
        listen 127.0.0.1:8080;
        root public;
        index index.html;
        error_page 404 /404.html;

        location / {
            try_files $uri $uri/ =404;
        }
    }
}
```

| Опция | Зачем нужна |
|---|---|
| `worker_shutdown_timeout` | сколько ждать закрытия соединений при остановке |
| `worker_processes` | число циклов accept; `auto` — по числу ядер |
| `worker_connections` | потолок соединений одного цикла accept |
| `client_max_body_size` | наибольшее тело запроса; длиннее — 413 |
| `large_client_header_buffers` | число и размер буферов большого заголовка |
| `client_header_timeout`, `client_body_timeout`, `send_timeout` | сроки чтения заголовка, тела и отправки ответа |
| `listen` | адрес и порт |
| `root` | каталог файлов |
| `index` | файл каталога, если URI заканчивается на `/` |
| `error_page` | страница для указанного статуса |
| `try_files` | какой файл искать; последний аргумент — код или URI, не файл |

Минимальный пример без лимитов печатает `nginr --print-default-config`. Конфигурация пакета лежит в [`packaging/nginr.conf`](../packaging/nginr.conf): слушает `127.0.0.1:8080`, корень `/var/lib/nginr/www`, журналы в `/var/log/nginr/`. Конфигурация образа — [`packaging/oci/nginr.conf`](../packaging/oci/nginr.conf): слушает `0.0.0.0:8080`.

Перед выходом в сеть замените `listen` и `root`.

## Пример: HTTPS

```nginx
events {
    worker_connections 1024;
}

http {
    server {
        listen 127.0.0.1:8443 ssl;
        http2 on;
        server_name example.test;
        root public;
        index index.html;

        ssl_certificate cert.pem;
        ssl_certificate_key cert.key;
        ssl_protocols TLSv1.2 TLSv1.3;

        location / {
            try_files $uri $uri/ =404;
        }
    }
}
```

| Опция | Зачем нужна |
|---|---|
| `listen ... ssl` | TLS на этом адресе |
| `ssl_certificate`, `ssl_certificate_key` | сертификат и ключ; оба обязательны при `ssl` |
| `ssl_protocols` | `TLSv1.2` и `TLSv1.3` |
| `http2 on` | HTTP/2 на TLS-порту; по умолчанию выключен |
| `server_name` | имя виртуального хоста |

HTTP/3 включается отдельно: `listen ... quic`, `ssl` и `http3 on` вместе. Без `http3 on` UDP не открывается. Нужен сертификат и TLSv1.3. Остальные параметры TLS, HTTP/2 и HTTP/3 — в [tls.md](directives/tls.md) и [http.md](directives/http.md).

Пути сертификатов считаются от каталога файла конфигурации. Переменные в этих путях не подставляются.

Клиентский сертификат: `ssl_verify_client on|off|optional`, `ssl_client_certificate`, при необходимости `ssl_trusted_certificate` и `ssl_crl`.

## Пример: обратный прокси

```nginx
events {
    worker_connections 1024;
}

http {
    upstream app_backend {
        server 127.0.0.1:9000;
        keepalive 32;
    }

    server {
        listen 127.0.0.1:8080;

        location /api/ {
            proxy_pass http://app_backend;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header Connection "";
            proxy_connect_timeout 5s;
            proxy_read_timeout 60s;
        }
    }
}
```

| Опция | Зачем нужна |
|---|---|
| `upstream` | группа серверов |
| `server` внутри `upstream` | адрес узла; можно указать имя, тогда нужен `resolver` |
| `keepalive` | пул соединений к группе |
| `proxy_pass` | куда переслать запрос: `http://` или `https://` |
| `proxy_http_version` | версия HTTP к апстриму; для пула обычно `1.1` |
| `proxy_set_header` | заголовки запроса к апстриму |
| `proxy_connect_timeout`, `proxy_read_timeout` | сроки соединения и чтения ответа |

Обрыв после приёма соединения к апстриму даёт 502. Таймаут даёт 504. Для HTTPS к апстриму по умолчанию включена проверка сертификата: `proxy_ssl_verify on`. Корни задаёт `proxy_ssl_trusted_certificate`; без этой директивы берутся системные корни.

Кэш включается зоной и ссылкой из `location`:

```nginx
proxy_cache_path /var/lib/nginr/cache keys_zone=one:10m max_size=100m;

location /api/ {
    proxy_pass http://app_backend;
    proxy_cache one;
    proxy_cache_valid 200 10m;
}
```

`proxy_cache_path` задаёт каталог, имя зоны и пределы. `proxy_cache` выбирает зону. `proxy_cache_valid` задаёт срок годности ответа с указанным статусом. Полный набор `proxy_*` и параметров `upstream` — в [proxy.md](directives/proxy.md).

## Пример: FastCGI

```nginx
events {
    worker_connections 1024;
}

http {
    server {
        listen 127.0.0.1:8080;
        root public;
        index index.php index.html;

        location / {
            try_files $uri $uri/ =404;
        }

        location ~ \.php$ {
            fastcgi_pass 127.0.0.1:9000;
            fastcgi_index index.php;
            fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
            fastcgi_param PATH_INFO $fastcgi_path_info;
        }
    }
}
```

| Опция | Зачем нужна |
|---|---|
| `fastcgi_pass` | адрес PHP-FPM или имя `upstream` |
| `fastcgi_index` | имя индексного скрипта |
| `fastcgi_param` | параметры CGI; `SCRIPT_FILENAME` собирает путь к скрипту |
| `fastcgi_split_path_info` | делит URI на скрипт и `PATH_INFO` |

У `location` один обработчик: файлы, `proxy_pass`, `grpc_pass`, `fastcgi_pass`, `scgi_pass`, `uwsgi_pass` или `memcached_pass`. Параметры FastCGI, SCGI, uWSGI и memcached — в [apps.md](directives/apps.md). Параметры gRPC — в [grpc.md](directives/grpc.md).

## Пример: поток TCP

Блок `stream` стоит рядом с `http`, не внутри него.

```nginx
events {
    worker_connections 1024;
}

stream {
    upstream mqtt_backend {
        server 127.0.0.1:1883;
    }

    server {
        listen 127.0.0.1:1884;
        proxy_pass mqtt_backend;
        proxy_connect_timeout 5s;
        proxy_timeout 3m;
    }
}
```

`listen ... udp` пересылает датаграммы. Один worker держит не больше 256 клиентских привязок. Ожидание ответа одного клиента не останавливает приём датаграмм остальных. Если `proxy_requests` не задан или равен `0`, привязка закрывается после 256 датаграмм клиента. `proxy_timeout 0` на UDP закрывает простой через 60 с. `ssl_preread on` выбирает сервер по имени из ClientHello и передаёт те же байты дальше, без расшифровки. `return` в `stream server` отвечает локальным текстом и к апстриму не ходит. Все директивы потока — в [stream.md](directives/stream.md).

## Пример: почта

Блок `mail` стоит рядом с `http` и `stream`.

```nginx
events {
    worker_connections 1024;
}

mail {
    server_name mail.example.test;
    auth_http http://127.0.0.1:9000/auth;
    timeout 30s;
    proxy_timeout 5m;
    starttls on;

    ssl_certificate cert.pem;
    ssl_certificate_key cert.key;
    ssl_protocols TLSv1.2 TLSv1.3;

    server {
        listen 127.0.0.1:143;
        protocol imap;
    }

    server {
        listen 127.0.0.1:110;
        protocol pop3;
    }

    server {
        listen 127.0.0.1:25;
        protocol smtp;
    }
}
```

| Опция | Зачем нужна |
|---|---|
| `auth_http` | HTTP-адрес проверки логина |
| `protocol` | `imap`, `pop3` или `smtp` |
| `starttls` | `on` разрешает STARTTLS, `only` требует TLS до логина |
| `ssl_certificate`, `ssl_certificate_key` | сертификат для implicit TLS и STARTTLS |

Остальные директивы почты — в [mail.md](directives/mail.md).

## Основные директивы HTTP

Короткая таблица ниже нужна для первого конфига. Синтаксис, контекст и все параметры каждой директивы — в справочнике:

- [процесс, блоки и файлы](directives/core.md)
- [HTTP, HTTP/2 и HTTP/3](directives/http.md)
- [прокси и апстримы](directives/proxy.md)
- [gRPC](directives/grpc.md)
- [приложения](directives/apps.md)
- [TLS](directives/tls.md)
- [ACME](directives/acme.md)
- [доступ](directives/access.md)
- [ответ](directives/reply.md)
- [дополнения](directives/extra.md)
- [переменные](directives/vars.md)
- [поток](directives/stream.md)
- [почта](directives/mail.md)

| Директива | Контекст | Смысл |
|---|---|---|
| `listen` | `server` | адрес; флаги `ssl`, `http2`, `quic`, `proxy_protocol`, `backlog`, `ipv6only`, `reuseport`, `rcvbuf`, `sndbuf`, `so_keepalive`. Подробнее: [core.md](directives/core.md) |
| `server_name` | `server` | имя хоста |
| `root`, `alias` | `http`, `server`, `location` | каталог файлов; `..` отвергается. При `disable_symlinks off` symlink следуется, как в nginx |
| `sendfile` | `http`, `server`, `location` | `on` отдаёт обычный файл по HTTP/1 без TLS кусками не больше `sendfile_max_chunk`. Подробнее: [core.md](directives/core.md) |
| `small_file_cache_valid` | `http`, `server`, `location` | окно сверки кэша мелкого файла; по умолчанию `500ms`, `off` сверяет каждый запрос. Подробнее: [core.md](directives/core.md) |
| `index` | `http`, `server`, `location` | индексный файл |
| `try_files` | `server`, `location` | поиск файла и запасной код или URI |
| `location` | `server` | точное совпадение, префикс или регулярное выражение |
| `error_page` | `http`, `server`, `location` | страница ошибки |
| `return` | `server`, `location` | код и тело или редирект |
| `rewrite` | `server`, `location` | перепись URI. Подробнее: [vars.md](directives/vars.md) |
| `allow`, `deny` | `http`, `server`, `location` | доступ по адресу. Подробнее: [access.md](directives/access.md) |
| `auth_basic`, `auth_basic_user_file` | `http`, `server`, `location` | Basic; файл хранит хэши `{SHA}`, `{SSHA}`, `$apr1$` или bcrypt |
| `gzip` | `http`, `server`, `location` | сжатие ответа; 204, 304 и 206 не сжимаются. Подробнее: [reply.md](directives/reply.md) |
| `access_log`, `error_log` | см. ниже | журналы |
| `resolver` | `http`, `server`, `location`, `upstream` | DNS для имён апстрима. Подробнее: [proxy.md](directives/proxy.md) |

`types` и `default_type` задают MIME. `include mime.types;` допускается в `http`.

Какие директивы меняют скорость и какие значения ставить на горячем пути — в [performance.md](performance.md).

## Журналы

`access_log path [format]|off` работает в `http`, `server`, `location` и `stream`. `error_log path|stderr|off [level]` работает в верхнем уровне, `http`, `server` и `location`. Уровни — от `debug` до `emerg`. CR и LF в тексте `error_log` и syslog экранируются.

`log_format` задаётся в `http` и в `stream`. Встроенный HTTP-формат — `combined`. У потока формат нужно указать явно. Родительские каталоги журналов процесс сам не создаёт. Параметры журналов — в [core.md](directives/core.md).

Без `access_log` файловый журнал доступа не создаётся. Строки доступа по-прежнему могут идти во внутренний журнал процесса.

## Переменные

В шаблонах доступны `$uri`, `$host`, `$remote_addr`, `$request`, `$status`, `$hostname`, `$pid`, `$uid_got`, `$uid_set` и другие переменные запроса. HTTP GeoIP отдаёт код и имя страны, поля города и `$geoip_org`. `set`, `map`, `geo` и `split_clients` задают свои значения. В `root`, `alias`, путях сертификатов переменные не подставляются. Синтаксис этих директив — в [vars.md](directives/vars.md).

## ACME

Заказ сертификата описывается в `http`. Проверка HTTP-01 отвечает на путь токена, пока заказ открыт. TLS-ALPN-01 идёт на `listen ssl`. DNS-01 отвечает UDP TXT `_acme-challenge.<имя>`; порт задаёт `acme_dns_port`, по умолчанию 53. На Unix закрытые ключи аккаунта и сертификата пишутся с правами только владельца. `state_path off` держит аккаунт и сертификат только в памяти процесса. Параметры issuer и сертификата — в [acme.md](directives/acme.md).

## Наблюдение

`NGINR_METRICS_LISTEN` включает HTTP-эндпоинт метрик. `GET /healthz` отвечает `ok`. `GET /metrics` и `GET /metrics/prometheus` отдают снимок счётчиков. Без `NGINR_METRICS_TOKEN` эндпоинт разрешён только на петлевом адресе. Заданный токен должен быть из видимых ASCII-символов без пробелов, длиной от 16 до 4096.

Встроенная трассировка по умолчанию выключена. Её включает `NGINR_TRACE_SAMPLE_PERCENT` от 1 до 100. Адрес коллектора задаёт `NGINR_TRACE_ENDPOINT`. Включение трассировки снижает производительность. Входящий `traceparent` с `sampled=1` сам запись и экспорт не включает: решение принимает только локальная доля выборки.

Директивы OpenTelemetry: `otel_exporter`, `otel_service_name`, `otel_trace` и соседние имена в `http`, `server` и `location`. Атрибут `http.target` содержит только путь запроса, без query и fragment. Параметры блока экспортёра — в [extra.md](directives/extra.md).

## Что конфигурация должна обеспечить

1. Есть `listen`.
2. Для статики задан существующий `root` или `alias`.
3. Для TLS заданы сертификат и ключ.
4. Для прокси задан `proxy_pass` или другой `*_pass`.
5. Все директивы известны процессу.
6. Пути журналов доступны на запись, если журналы включены.

Проверка без запуска: `nginr --test <конфиг>`.
