# nginr

[![coverage](https://img.shields.io/endpoint?url=https://biowoolf.github.io/nginr/coverage.json)](https://biowoolf.github.io/nginr/coverage/)
[![stand](https://img.shields.io/endpoint?url=https://biowoolf.github.io/nginr/stand.json)](https://biowoolf.github.io/nginr/bench/)

`nginr` — веб-сервер и обратный прокси на Rust. Конфигурация пишется текстом: директивы, блоки и `include`. Процесс читает один файл конфигурации, при необходимости подключает `include` и слушает адреса из `listen`.

Сервер принимает HTTP/1.1, HTTP/2 и HTTP/3, отдаёт статику, проксирует HTTP, HTTPS, gRPC, FastCGI, SCGI, uwsgi и memcached, кэширует ответы, обслуживает поток TCP/UDP и почтовые протоколы IMAP, POP3 и SMTP. Неизвестная директива останавливает запуск: процесс не пропускает неподдерживаемую настройку молча.

Версия в `Cargo.toml` — `0.2.1`. Лицензия MIT, copyright Andrew Volkomorov. Исходники: [GitHub](https://github.com/Biowoolf/nginr).

## Содержание

1. [Продукт](#продукт)
2. [Функции](#функции)
3. [Требования](#требования)
4. [Сборка](#сборка)
5. [Запуск](#запуск)
6. [Командная строка](#командная-строка)
7. [Конфигурация](#конфигурация)
8. [Производительность](#производительность)
9. [Тесты](#тесты)
10. [Документация](#документация)
11. [Лицензия](#лицензия)

## Продукт

`nginr` отдаёт файлы, держит виртуальные хосты, работает как reverse proxy, завершает TLS и ведёт прикладные шлюзы. Кадры HTTP берёт hyper, HTTP/3 — h3 и quinn, TLS — rustls. Разбор конфигурации, маршрутизация, лимиты и протоколы апстримов реализованы в этом репозитории.

Пакеты deb/rpm и OCI-образ собираются для Linux. На Windows и macOS сервер собирают из исходников.

Примеры конфигурации и описание опций — в [руководстве](docs/user.md). Полный список директив и параметров — в [справочнике](docs/directives/README.md). Сравнение функций с nginx — в [docs/nginx-compat.md](docs/nginx-compat.md).

## Функции

**HTTP и TLS.** HTTP/1.1, HTTP/2 и HTTP/3. Серверный TLS, клиентские сертификаты, выпуск сертификатов ACME по HTTP-01, TLS-ALPN-01 и DNS-01.

**Статика и ответ.** `root`, `alias`, `try_files`, `index`, диапазоны байт, gzip, правка тела, SSI, charset, WebDAV, FLV/MP4, image filter, XSLT, каталог, GeoIP.

**Прокси.** HTTP/1.1 и HTTPS к апстриму, gRPC по HTTP/2, FastCGI, SCGI, uwsgi, memcached. Группы `upstream`, DNS-имена, пул соединений, повтор на другом узле.

**Кэш.** Зоны на диске с горячим слоем в памяти, ключ, срок годности, обход, блокировка заполнения, отдача устаревшего ответа.

**Край.** Доступ по адресу, Basic, `auth_request`, лимиты соединений и частоты, realip, PROXY protocol, подписанные ссылки.

**Поток и почта.** TCP/UDP proxy, `ssl_preread`, IMAP, POP3, SMTP, STARTTLS.

**Наблюдение.** `access_log` и `error_log`, OpenTelemetry, встроенная трассировка, метрики JSON и Prometheus. Журнал процесса по умолчанию идёт в stdout. Тело запроса в журнал не пишется.

На Windows конфигурация с сокетом `unix:` принимается, обращение к такому сокету во время работы даёт 502.

## Требования

Для сборки из исходников:

- Rust `1.100.1` и Cargo, канал задан в [`rust-toolchain.toml`](rust-toolchain.toml)
- системный линкер и компилятор C: их требует `ring`
- Git, если нужен commit в `nginr --version`

Для Linux-пакетов бинарник из `rust:1.100.1-bookworm` требует glibc не ниже 2.34.

Для OCI-образа нужен Docker с Buildx.

## Сборка

Все команды ниже выполняются из корня репозитория.

### Linux

```bash
cargo build --locked --release
./target/release/nginr --version
```

Бинарник: `target/release/nginr`.

Пакеты deb и rpm собираются на Linux-хосте нужной архитектуры. Нужен nFPM 2.49.2. Полная последовательность, SBOM и контрольные суммы — в [packaging/README.md](packaging/README.md). Кратко:

```bash
NGINR_BUILD_COMMIT="$(git rev-parse HEAD)" cargo build --locked --release
nfpm package --config packaging/nfpm.yaml --packager deb --target dist/
nfpm package --config packaging/nfpm.yaml --packager rpm --target dist/
```

OCI-образ:

```bash
sh scripts/build-oci.sh --tag nginr:dev --arch amd64
```

Для `arm64` на amd64-хосте нужен QEMU или отдельный arm64 builder. Подробности — в [packaging/oci/README.md](packaging/oci/README.md).

### Windows

Нужны Rust `1.100.1`, MSVC toolchain и Git.

```powershell
cargo build --locked --release
.\target\release\nginr.exe --version
```

Бинарник: `target\release\nginr.exe`.

OCI-образ с Windows собирается тем же Docker:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-oci.ps1 -ImageTag nginr:dev -Arch amd64
```

### macOS

Если установлены Rust `1.100.1`, Cargo и компилятор C, сборка из исходников совпадает с Linux:

```bash
cargo build --locked --release
./target/release/nginr --version
```

Пакеты Homebrew, `pkg` и подписанные архивы для macOS не выпускаются.

## Запуск

Процессу нужен путь к конфигурации. Пример из репозитория слушает `127.0.0.1:8080` и отдаёт каталог `public`. Рабочий каталог должен быть корнем репозитория, иначе `root public` не найдёт файлы.

### Linux, из исходников

```bash
./target/release/nginr --test config.example.conf
./target/release/nginr config.example.conf
curl http://127.0.0.1:8080/
```

Остановка: Ctrl+C или SIGTERM. На Unix SIGHUP перечитывает тот же файл конфигурации: живые клиентские сессии остаются открытыми, новые соединения видят новую конфигурацию. Если новая конфигурация не читается или новый listen не открывается, процесс оставляет прежнюю конфигурацию и прежние двери.

Без отдельной сборки: `cargo run -- config.example.conf`.

### Windows, из исходников

```powershell
.\target\release\nginr.exe --test config.example.conf
.\target\release\nginr.exe config.example.conf
curl.exe http://127.0.0.1:8080/
```

Остановка: Ctrl+C. После правки конфигурации: `.\target\release\nginr.exe -s reload config.example.conf`. Команда будит уже запущенный процесс с тем же файлом и не останавливает его. Живые клиентские сессии остаются открытыми, новые соединения видят новую конфигурацию. Если процесс с этим конфигом не запущен, команда пишет ошибку и выходит с кодом 1. Если новая конфигурация не читается или новый listen не открывается, процесс оставляет прежнюю конфигурацию и прежние двери.

Без отдельной сборки: `cargo run -- config.example.conf`.

### macOS, из исходников

Запуск тот же, что на Linux:

```bash
./target/release/nginr --test config.example.conf
./target/release/nginr config.example.conf
```

### Linux, пакет deb или rpm

Пакет ставит бинарник в `/usr/sbin/nginr`, конфигурацию в `/etc/nginr/nginr.conf`, документы по умолчанию в `/var/lib/nginr/www`. Сервис после установки сам не включается.

```bash
sudo dpkg -i dist/nginr_0.2.1-1_amd64.deb
# или: sudo rpm -Uvh dist/nginr-0.2.1-1.x86_64.rpm
sudo nginr --test /etc/nginr/nginr.conf
sudo systemctl enable --now nginr
sudo systemctl status nginr
```

На чистой Debian/Ubuntu после `dpkg -i` может понадобиться `sudo apt-get install -f`, если ещё нет `ca-certificates`. После правки конфигурации: `sudo systemctl reload nginr`. Команда посылает SIGHUP и не останавливает процесс. Живые клиентские сессии остаются открытыми.

Конфигурация по умолчанию слушает только `127.0.0.1:8080`. Перед выходом в сеть поправьте `listen` и `root`.

### Docker

Сначала соберите образ, затем запустите его. Конфигурация образа слушает `0.0.0.0:8080`, документы лежат в `/var/lib/nginr/www`.

```bash
docker run --rm -p 127.0.0.1:8080:8080 nginr:dev
curl http://127.0.0.1:8080/
```

Пример Compose с read-only rootfs:

```bash
docker compose -f packaging/oci/compose.yaml up -d
```

Проверка конфигурации внутри образа:

```bash
docker run --rm nginr:dev --test /etc/nginr/nginr.conf
```

## Командная строка

```text
nginr [--] <конфиг>           запустить сервер
nginr --test <конфиг>         проверить конфигурацию без запуска сервера
nginr -t <конфиг>             то же, что --test
nginr -s reload <конфиг>      на Windows перечитать конфигурацию работающего процесса
nginr --print-default-config  вывести минимальный пример конфигурации
nginr --help | -h             показать справку
nginr --version | -V          показать версию и commit сборки
```

`--test` загружает конфигурацию и не открывает слушающие сокеты. Файлы журналов из конфигурации при этом могут быть созданы. Коды возврата: `0` успех, `1` ошибка конфигурации или запуска, `2` ошибка аргументов.

Уровень журнала задаёт `RUST_LOG`, иначе `info`.

## Конфигурация

Конфигурация — текстовый файл с директивами и блоками, не TOML. Неизвестная директива останавливает запуск. Адрес `listen` обязателен. Путь в `include` считается от каталога файла, который его подключил.

Рабочий пример из репозитория:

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
| `worker_connections` | потолок соединений одного цикла accept |
| `worker_processes` | число циклов accept; по умолчанию 1 |
| `client_max_body_size` | наибольшее тело запроса |
| `large_client_header_buffers` | буферы большого заголовка |
| `client_header_timeout`, `client_body_timeout`, `send_timeout` | сроки чтения и отправки |
| `listen` | адрес и порт |
| `root` | каталог файлов |
| `index` | файл каталога |
| `try_files` | какой файл искать |

Тот же текст лежит в [`config.example.conf`](config.example.conf). Минимальный пример печатает `nginr --print-default-config`. Пакетный default: [`packaging/nginr.conf`](packaging/nginr.conf). Примеры HTTPS, прокси, FastCGI, потока и почты — в [docs/user.md](docs/user.md).

## Производительность

Сравнение с nginx снято 27 декабря 2026 на лабораторном стенде Proxmox. Это ориентир для этого стенда. Влияние директив и рекомендуемые значения — в [docs/performance.md](docs/performance.md).

### Стенд

| Узел | Роль | Ресурсы |
|---|---|---|
| `biowoolf-pve` | гипервизор Proxmox | 2× Intel Xeon Gold 6154, 72 потока, 376 ГиБ |
| `load-gen`, CT 402, `10.77.40.11` | генератор Go, HTTP/1.1 | 16 ядер, 16 ГиБ |
| `load-target`, CT 403, `10.77.40.12` | nginx и nginr в Docker, `--network host` | 8 ядер, 8 ГиБ |
| `load-ui`, CT 401 | запуск сценариев | 2 ядра, 4 ГиБ |

Сеть нагрузки: `10.77.40.0/24`. Цель слушает `0.0.0.0:8080`. У контейнеров `nofile=65535`. На цели `worker_connections` поднимается до 16384, `access_log` выключается. У nginx `worker_processes` равен числу ядер цели, то есть 8. У nginr в сравнительном конфиге `worker_processes` нет, поэтому остаётся один цикл accept. `sendfile` выключен.

Участники: nginx `1.30.9` из образа `nginx:stable` и nginr `0.2.1` из текущего дерева. Нагрузка: 1000 пользователей, 10 с, keep-alive, если не сказано иное. Во всех строках ниже 0 ошибок.

### Статика

![Статика, keep-alive](docs/perf/rps-static.png)

| Сценарий | nginx, запросов/с | nginr, запросов/с | nginx p95, мс | nginr p95, мс |
|---|---:|---:|---:|---:|
| `hello.txt` | 216695 | 159676 | 11 | 13 |
| 1 КиБ | 195230 | 157983 | 11 | 14 |
| 4 КиБ | 137143 | 126006 | 38 | 22 |
| 64 КиБ | 34731 | 34524 | 101 | 104 |
| 1 МиБ | 8807 | 8431 | 554 | 581 |
| `hello.txt`, `Connection: close` | 62848 | 62553 | 27 | 27 |

### Сценарии стенда

![Сценарии стенда, keep-alive](docs/perf/rps-paths.png)

| Сценарий | nginx, запросов/с | nginr, запросов/с | nginx p95, мс | nginr p95, мс |
|---|---:|---:|---:|---:|
| Range `bytes=0-3` | 196896 | 97122 | 11 | 23 |
| TLS, `return 200` | 224871 | 217057 | 10 | 11 |
| `allow` | 228346 | 206525 | 10 | 13 |
| переменные | 227395 | 206151 | 10 | 13 |
| прокси без пула | 5972 | 6074 | 179 | 171 |
| прокси, `keepalive 32` | 29853 | 23453 | 35 | 49 |
| FastCGI | 5938 | 5777 | 178 | 181 |
| gRPC | 1395 | 3204 | 742 | 315 |

### Окно кэша мелкого файла

По умолчанию `small_file_cache_valid 500ms`. Для сравнения тот же прогон снят с `1s` и с `off`.

![Окно сверки кэша мелкого файла](docs/perf/rps-cache.png)

| Сценарий | nginx | nginr `500ms` | nginr `1s` | nginr `off` |
|---|---:|---:|---:|---:|
| `hello.txt` | 216695 | 159676 | 161946 | 147322 |
| 1 КиБ | 195230 | 157983 | 155380 | 145194 |
| 1 МиБ | 8807 | 8431 | 8537 | 8550 |

## Тесты

Покрытие строк и сравнение с nginx, Caddy и HAProxy публикуются на GitHub Pages.

- [Покрытие](https://biowoolf.github.io/nginr/coverage/)
- [Сравнение](https://biowoolf.github.io/nginr/bench/)
- [Как устроены проверки](docs/testing.md)

![График покрытия строк](https://biowoolf.github.io/nginr/coverage/chart.svg)

![График совпадения сценариев](https://biowoolf.github.io/nginr/bench/chart.svg)

![График RPS сравнения](https://biowoolf.github.io/nginr/bench/rps.svg)

## Документация

- [GitHub Pages](https://biowoolf.github.io/nginr/) — описание проекта и документация
- [docs/README.md](docs/README.md) — оглавление документации
- [docs/user.md](docs/user.md) — руководство и примеры конфигурации
- [docs/directives/README.md](docs/directives/README.md) — справочник директив и параметров
- [docs/architecture.md](docs/architecture.md) — схемы запуска и обработки запроса
- [docs/components/_index.md](docs/components/_index.md) — модули сервера
- [docs/nginx-compat.md](docs/nginx-compat.md) — сравнение функций с nginx
- [packaging/README.md](packaging/README.md) — пакеты, архивы, подпись
- [packaging/oci/README.md](packaging/oci/README.md) — OCI-образ
- [docs/testing.md](docs/testing.md) — слои тестов, покрытие и внешний стенд
- [CONTRIBUTING.md](CONTRIBUTING.md) — проверки перед изменением
- [SECURITY.md](SECURITY.md) — сообщение об уязвимости
- [CHANGELOG.md](CHANGELOG.md) — история изменений

## Лицензия

MIT. Текст лицензии: [LICENSE](LICENSE). Сторонние crate: [NOTICE](NOTICE).
