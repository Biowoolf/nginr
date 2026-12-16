# Доступ

**План:** [этап 7](../../plan.md)
**Тесты:** `src/access.rs`, `cargo test`

## Назначение

Решает, пускать ли запрос: сеть, Basic, подзапрос, лимит соединений и лимит частоты. Чужой сосед не подменяет адрес клиента.

## Контракты

- `allow` и `deny`: первое совпадение. Нет совпадения — пуск. Отказ — 403, тело запроса дальше не читается.
- `satisfy all` требует все включённые проверки. `satisfy any` довольствуется одной. Выключенная проверка не считается.
- Basic сверяет `{SHA}`, `{SSHA}` (LDAP SHA1(password+salt)+salt, salt1..64), `$apr1$` Apache MD5 crypt 1000 rounds и bcrypt `$2a$`/`$2b$`/`$2y$` (pure-Rust Blowfish, cost4..16); `{PLAIN}`/plain отвергаются. Пароль: bcrypt ≤72 байт (73 reject), SHA/APR1/SSHA ≤1024; хэш ≤512, строка ≤4096; сравнение constant-time, ошибки/Debug не раскрывают секреты. Нет или неверные данные — 401. Файл пользователей читается не дальше 1 МиБ.
- `auth_request` — один подзапрос без тела. 2xx пускает, 401 и 403 запрещают, иной статус — 500. Свой `auth_request` у цели не уходит вторым прыжком.
- `auth_request_set` — http/server/location; свой локальный список полностью заменяет inherited, иначе наследуется; порядок важен. Проверяются `$name`, unknown vars, builtin/reserved collisions, duplicate maps; повтор `auth_request_set`/пересечение с `set` разрешены, побеждает более позднее выполнение. Вычисляется после подзапроса ДО маппинга статуса (2xx/401/403/прочие); представление включает assigned vars + request/response-поля; последовательные set видят предыдущие; доступны `$upstream_http_*`, `$upstream_status`, request vars, `$status`/`$sent_http_*` подзапроса. 401 копирует `WWW-Authenticate`; 403 заголовки не форвардятся, но значения доступны через set; эти upstream-переменные не глобальные builtins. Значения идут в `add_header` (вкл. always на 401/403) и `access_log`/`log_format` через `LogSnapshot.auth_vars`. `rewrite`/`return` до access, поэтому auth_request_set там пуст; early return не запускает auth/лимиты. Debug `AuthSet` скрывает значение; trace/error log значения по умолчанию не пишут. Ограничения: `proxy_set_header` после auth не подключён; `$upstream_http_*` видит только returned proxy headers (скрытые `proxy_hide_header` не видны); прочие `$upstream_*` не расширены.
- `limit_except` — только `location`: фиксированная таблица методов (GET включает HEAD; all/TRACE/пусто reject; один HEAD не освобождает HEAD), внутри только `allow`/`deny`/`auth_basic`/`auth_basic_user_file`; свои allow/deny заменяют внешние, basic-auth сливается независимо, `satisfy`/`auth_request`/лимиты наследуются. Перечисленные методы получают внешнюю политику, остальные — вложенную; применяется на входе, после rewrite и в auth_request.
- `internal;` — только `location`, не наследуется; внешний запрос в internal-location получает 404 до доступа. Маркер `Req.internal_request` ставится только совпавшим rewrite URI с `last`/`break` и сохраняется на весь запрос; заголовками не подделывается.
- `set_real_ip_from` — единственные соседи, чей заголовок меняет адрес в HTTP. Битый заголовок оставляет адрес соседа.
- Лимит частоты режет ключ `$remote_addr` или `$binary_remote_addr`, не весь сервер. Размер зоны в память заранее не берётся. Разных ключей не больше 100 000.

LIMITS-01: `limit_conn_zone`/`limit_req_zone` generic key templates via vars::parse_template (text/vars/map/geo/set/header; sync reject; empty key skipped), evaluated per zone after realip/location rewrite/set; stream keys peer IP. limit_req burst=nodelay|delay=N: delay default0 all excess delayed, nodelay none, delay=N first N not delayed then proportional; nodelay+delay conflict; no artificial1s cap; burst exceed limit_req_status default503/dryrun allows; multi-zone waits=max, not sum; mutex not held during await/cancellation semantics. limit_req_dry_run default off counts/updates/logs without reject/delay; limit_conn_dry_run single log. log_level info|notice|warn|error default error (debug/crit/emerg reject); delayed one level lower error→warn→notice→info→info; exactly one event, message dry run if dry. Duplicates/validation/context/inheritance for status/dryrun/log_level; MAX_ZONE_KEYS=100k no eviction; delay/burst u32; waits until client/read timeout. +12 access/parser/runtime tests.

EDGE-REALIP-01: `real_ip_header proxy_protocol` accepted; only trusted socket peer in set_real_ip_from gets `$remote_addr`/`$binary_remote_addr`/`$remote_port` from PROXY source (auth subrequest/proxy ctx too); untrusted keeps socket peer and ignores realip headers; UNKNOWN/LOCAL/UNIX/UNSPEC no replacement. X-Real-IP/XFF unchanged; real_ip_recursive no effect for proxy_protocol (no chain). Header path semantics fully documented: trusted neighbor set_real_ip_from; default X-Real-IP or XFF; untrusted ignores header, malformed leaves peer; X-Real-IP one addr/header repeated appended, XFF comma-separated repeated appended; off default rightmost, on right-to-left skip trusted first untrusted, all trusted→socket peer; header path remote_port unchanged (only trusted proxy_protocol updates port). `$realip_remote_*` not implemented. Header path realip already `[x]`; access/allow/limit_req/limit_conn see trusted proxy_protocol source.

M1 mail realip: `set_real_ip_from` в `mail { }`/`mail server { }` использует тот же `access::parse_net` (IPv4/IPv6-адрес или CIDR), но проверяется в `mail::drive` по исходному socket peer. Доверенный source из входного PROXY v1/v2 заменяет effective IP+порт только для mail-соединения; UNKNOWN/LOCAL/UNIX/UNSPEC замены не дают. `real_ip_header`/`real_ip_recursive` в mail отвергаются; HTTP realip/allow/deny не менялись.

## Зависимости

`ring` для SHA-1 пароля. Адрес после real_ip видят переменные и geo.

## Журнал

Пароль, `Authorization` и файл пользователей не пишутся. Значения `auth_request_set` по умолчанию не попадают в trace/error log; в access-log они выводятся только явно через шаблон.
