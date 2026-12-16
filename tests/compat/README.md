# COMPAT-01 — stock-подобные конфиги и fail-closed gate

Каталог — QA-контракт совместимости конфигураций. Фикстуры фиксируют, что
публичный `nginr::load` и `nginr --test` принимают реалистичный (намеренно
обрезанный) набор stock-подобных шаблонов, и что неподдерживаемое не
проскакивает молча. Это **не** заявление о полном паритете с nginx и не
проверка рантайм-поведения: принятый конфиг означает «загрузчик принял эти
директивы», а не «соответствующая функция полностью реализована».

## Состав

| Путь | Назначение |
|---|---|
| [`main.rs`](main.rs) | Интеграционный тест `cargo test --test compat` (9 тестов). |
| [`inventory.tsv`](inventory.tsv) | Авторитетный список: `fixture<TAB>directive`, по строке на каждую ожидаемую директиву принятой фикстуры (блоки и `include` считаются). Сейчас 193 строки, 106 уникальных имён. |
| [`fixtures/accepted/`](fixtures/accepted) | 7 принятых шаблонов; вход — `nginx.conf` в каталоге фикстуры. |
| [`fixtures/rejected/`](fixtures/rejected) | 9 отвергаемых шаблонов; [`cases.tsv`](fixtures/rejected/cases.tsv) задаёт `case<TAB>expected_error_contains`. |
| [`fixtures/pki/`](fixtures/pki) | Тестовый self-signed CA + серверный сертификат/ключ (`example.test`, `localhost`). Сгенерированы `rcgen` только для этих тестов; **не секрет и не для повторного использования**. |
| [`scripts/compat/`](../../scripts/compat) | Обёртки `run.ps1` / `run.sh` вокруг `cargo test --offline --locked --test compat`. |

### Принятые шаблоны

Всего 7 фикстур / 106 уникальных директив / 193 строки инвентаря.

| Фикстура | Что покрывает |
|---|---|
| `static-mime` | `include mime.types` с полным блоком `types { ... }`; `default_type`, `root`/`index`, `try_files`, `location` exact/prefix/regex, `error_page`, `expires`, `add_header ... always`, `access_log off`, `log_format`, `gzip*`, `large_client_header_buffers`, таймауты и P0-04 hints (`sendfile`, `tcp_nopush`, `tcp_nodelay`, `types_hash_max_size`, `server_names_hash_bucket_size`). |
| `tls-https` | Два `listen ... ssl`: TLS 1.2/1.3, allowlist `ssl_ciphers`, `ssl_prefer_server_ciphers`, `ssl_ecdh_curve`, `ssl_session_cache`/`_timeout`/`_tickets`, `ssl_certificate*`, `http2 on` + `http2_*`; отдельный listener с `ssl_verify_client optional`, `ssl_client_certificate`, `ssl_trusted_certificate`. |
| `reverse-proxy` | `upstream` с `keepalive`, weight/`max_fails`/`fail_timeout`/`backup`; `proxy_pass`, `proxy_http_version 1.1`, разрешённые формы `proxy_set_header` (включая пустой `Connection`), `proxy_hide_header`, `proxy_redirect off`, таймауты/`proxy_next_upstream`; `proxy_cache_path` + зона и `proxy_cache_*` (key/valid/methods/min_uses/lock/bypass/no_cache/stale/revalidate/background_update). Относительные include: `conf.d/http/*.conf`, `conf.d/api/*.conf` и вложенный `../common/proxy-headers.conf` относительно включающего файла. |
| `fastcgi-php` | PHP-FPM-подобный `location ~ \.php$`: `fastcgi_pass` на upstream с `keepalive`, `fastcgi_index`, `fastcgi_split_path_info`, параметры через относительный `include fastcgi_params.conf` (подмножество stock-файла), `fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name` и `$request_filename` (ROUTE-01), `fastcgi_connect/read/send_timeout`, `fastcgi_next_upstream`, `fastcgi_hide_header`, `deny all` для dotfiles. |
| `stream-tcp` | Блок `stream`: `upstream` с `least_conn`/weight/backup, TCP-listen, `proxy_pass`, `allow`/`deny`, таймауты/`proxy_next_upstream`, отдельный listener с `ssl_preread on` (passthrough без терминации TLS). |
| `mail-submission` | Блок `mail`: `auth_http`, `auth_http_timeout`, `timeout`, `proxy_timeout`, `max_errors`, `starttls on`, `ssl_certificate*`, `ssl_protocols`; SMTP/IMAP/POP3 listeners. |
| `mail-auth-masks` | P2-04 M3a: `smtp_auth`, `pop3_auth`, `imap_auth` в mail server; конфиг принимает все три директивы, команды аутентификации этих механизмов реализуются отдельными M4–M7. |

### Отвергаемые шаблоны

Каждая строка `cases.tsv` должна присутствовать и в `nginr::load` ошибке, и в
stderr `nginr --test`; CLI обязан вернуть код 1 и ничего не печатать в stdout.

| Case | Причина отказа | Ожидаемая подстрока |
|---|---|---|
| `brotli` | Сторонняя модульная директива; неизвестная директива. | `brotli` |
| `fastcgi-cache` | Кэш FastCGI вне текущего профиля (P2-03). | `fastcgi_cache` |
| `hint-invalid-value` | Compatibility hint `sendfile` с неверным значением: no-op всё равно валидируется строго. | `sendfile` |
| `http2-push` | `http2_push on` намеренно не поддержан (принимается только `off`). | `http2_push` |
| `included-unknown` | Неподдерживаемая директива лежит во включаемом файле: include не обходит gate, ошибка указывает на включённый файл. | `client_body_in_file_only` |
| `proxy-buffering` | Stock-директива не входит в P0-04 hint allowlist. | `proxy_buffering` |
| `stream-ssl` | `listen ... ssl` в stream — открытый P2-04. | `ssl:` |
| `tls-missing-certificate` | Загрузчик читает cert при `load`; отсутствующий файл — ошибка с именем директивы. | `ssl_certificate` |
| `tls-missing-key` | То же для ключа. | `ssl_certificate_key` |
| `tls-stapling` | OCSP/stapling — открытый P2-07; не no-op. | `ssl_stapling` |

## Контракт, который проверяют тесты

1. Каталоги `fixtures/accepted/*` и строки `inventory.tsv` совпадают один в один.
   Для каждой фикстуры множество имён директив, извлечённых из `nginx.conf` с
   раскрытием относительных `include` и glob (`*`/`?`), **равно** множеству строк
   инвентаря. Содержимое `types { ... }` — MIME-записи, а не директивы, и в
   инвентарь не попадает; сам блок `types` и `include` — попадают.
2. Каждая принятая фикстура загружается через публичный `nginr::load` без ошибки.
3. Каждая принятая фикстура проходит `nginr --test` (код 0, непустой stdout с
   путём проверенного конфига). Тест запускает бинарник, который Cargo собрал
   для этого test target; переменная `NGINR_COMPAT_BINARY` позволяет подставить
   другой (например, упакованный) бинарник для той же проверки.
4. Hints из `static-mime` видны в `Config::warnings` (имя каждой hint-директивы
   присутствует в предупреждении) — «принято как no-op» не означает «молча».
5. Каталоги `fixtures/rejected/*` и `cases.tsv` совпадают один в один. Для каждого
   case `nginr::load` возвращает ошибку, а `nginr --test` — код 1, пустой stdout
   и stderr с ожидаемой подстрокой. Неподдерживаемая директива должна быть
   названа в ошибке; широкое «принято всё» запрещено.
6. Тесты не открывают порты и не подключаются к сети: вызываются только
   `nginr::load` и `nginr --test` (последний по контракту CLI только загружает
   конфиг). В конфигах — loopback-адреса и порты `127.0.0.1:*`; тесты их не
   занимают. Сам факт наличия `listen`/`proxy_pass` — только данные
   конфигурации.
7. Загрузка и `--test` не создают, не меняют и не удаляют файлы под
   `fixtures/`: тест снимает слепок дерева до и после. Поэтому в фикстурах
   используются `access_log off;` и `error_log stderr ...`; файловые логи сюда
   добавлять нельзя (они создадут файл относительно каталога запуска).
8. В фикстурах только зарезервированные имена `*.example.test`/`localhost`,
   private/loopback адреса и тестовый PKI. Реальных хостов, паролей и секретов
   нет. Закрытый ключ в `fixtures/pki` — одноразовый тестовый.

## Запуск

```text
cargo test --offline --locked --test compat
```

Обёртки (передают дополнительные аргументы в `cargo test`):

```text
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/compat/run.ps1
pwsh -File scripts/compat/run.ps1
sh scripts/compat/run.sh
```

Проверить упакованный бинарник на тех же фикстурах:

```text
# powershell
$env:NGINR_COMPAT_BINARY = "C:\path\to\nginr.exe"
cargo test --offline --locked --test compat

# sh
NGINR_COMPAT_BINARY=/path/to/nginr sh scripts/compat/run.sh
```

`NGINR_COMPAT_BINARY` влияет только на запуск `--test`; `nginr::load` всё равно
вызывается из тестируемой ревизии исходников. `cargo test` без фильтра `--test`
подхватит этот target автоматически; отдельных CI-правок в этом каталоге нет.

## Как менять

* **Добавили поддержку директивы.** Добавьте её в подходящую принятую фикстуру
  (и при необходимости в `include`-файл), затем строку(и) в `inventory.tsv`.
  Обновите таблицы/счётчики в этом README. Не добавляйте директиву в фикстуру
  до реализации: тест должен оставаться красным для неподдерживаемого.
* **Реализовали ранее отвергнутую директиву.** Перенесите case из
  `fixtures/rejected/<case>/` в `fixtures/accepted/<новое-имя>/` (или замените
  фикстуру на положительную), удалите строку из `cases.tsv`, добавьте имена
  директив в `inventory.tsv` и обновите README. Для `fastcgi-cache`,
  `tls-stapling`, `stream-ssl` сначала проверьте, что пакет
  действительно закрыт, а не просто «скрыт» из фикстур.
* **Новый rejected case.** Создайте `fixtures/rejected/<case>/nginx.conf` с
  минимальным валидным окружением вокруг одной неподдерживаемой директивы и
  добавьте строку в `cases.tsv` (обычно подстрока = имя директивы). Для
  `stream-ssl` намеренно используется `ssl:`, чтобы не ловить слово `ssl` в
  путях и других сообщениях.
* **Новый accepted template.** Заведите `fixtures/accepted/<name>/nginx.conf`,
  все include-файлы и, если нужны TLS-файлы, используйте только общий
  `fixtures/pki` (относительные пути вида `../../pki/cert.pem`). Прогоните
  `cargo test --offline --locked --test compat`; тест сам покажет diff с
  инвентарём. Не используйте абсолютные пути в `include`/`ssl_certificate` и
  не добавляйте реальные домены/учётные данные.
* **Extractor в `main.rs`.** Это маленький сканер для имён директив, а не
  копия продакшн-парсера. Он раскрывает `include` относительно каталога
  включающего файла и glob только в имени файла. Он особо обрабатывает
  `types { ... }`: записи внутри — MIME-типы, а не директивы; `include` или
  вложенный блок внутри `types` он не поддерживает. Если появится блок с
  произвольными ключами (например `map`/`geo`), сканер нужно осознанно
  расширить, а не просто добавить ключи в инвентарь.
* **Логи.** Файловые `access_log`/`error_log` в фикстурах запрещены тестом
  read-only. Если нужна проверка файлового лога, копируйте конфиг во временный
  каталог и работайте там, а не в `fixtures/`.

## Границы (чего эти тесты не доказывают)

* Не проверяют рантайм: реальные HTTP/HTTPS/FastCGI/stream/mail-сессии,
  маршрутизацию, кэш, заголовки, TLS-handshake, сертификаты и их сроки,
  keepalive-пулы, балансировку, лимиты и т. п. Для поведения нужны отдельные
  интеграционные тесты; здесь только приём конфигурации загрузчиком.
* Не сравнивают с настоящим nginx/OpenResty и не требуют Docker. Набор
  зафиксирован на поддерживаемом подмножестве; «stock-подобность» — форма
  шаблонов и типичные комбинации директив, а не полный stock-конфиг.
* Инвентарь фиксирует только **имена** директив в фикстурах, не аргументы,
  значения, контексты и семантику. Опечатка в значении, меняющая смысл, но не
  отвергнутая загрузчиком, этим gate не ловится (для этого есть юнит-тесты
  парсера/конфига).
* Покрыты не все поддержанные директивы: 102 уникальных имени — это выборка
  для шести шаблонов; расширение покрытия приветствуется, но каждая новая
  строка должна быть отражена в `inventory.tsv`.
* Принятый TLS-шаблон проверяет, что загрузчик прочитал и принял cert/key/CA и
  построил TLS-профиль; рукопожатие и проверка цепочки клиентом здесь не
  выполняются.
