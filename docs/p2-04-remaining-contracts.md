# P2-04: оставшиеся mail-контракты — декомпозиция

Срез: 2026-12-16. Reference: `target/nginx_ref` = nginx **1.27.0**, ветка `main` = `e88fd14`.
Это только контракт для планирования: существующие код/доки/CHANGELOG не менялись.

Mail `resolver`/`resolver_timeout` реализованы отдельно P2-04i (плюс shared `resolver off;` mail/server и http/server/location/upstream). В объём M1–M8 они не входят. Ниже — только оставшиеся контракты realip/XCLIENT/auth methods; P2-04 остаётся `[ ]`.

## 1. Рамка: что именно есть в nginx mail

- **Realip в mail — только PROXY protocol.** Модуль `ngx_mail_realip_module` объявляет одну
  директиву `set_real_ip_from`; `real_ip_header` и `real_ip_recursive` в mail отсутствуют.
  Адрес берётся только из `c->proxy_protocol.src_addr/src_port`, если **socket peer** входит
  в `set_real_ip_from`. `X-Real-IP`, `X-Forwarded-For`, `XCLIENT` как входной realip не
  поддерживаются.
- **`XCLIENT` — только исходящий**, в backend SMTP, вместе с `proxy_smtp_auth` (модуль
  `ngx_mail_proxy_module`). Он не меняет `c->sockaddr`/`$remote_addr` на входе.
- **Входной и исходящий `proxy_protocol` — разные вещи:** `listen ... proxy_protocol`
  (mail core) читает PROXY v1/v2 от клиента; `proxy_protocol on|off;` (mail proxy) пишет
  PROXY v1 в backend. В nginx оба могут быть включены независимо, в том числе с `ssl`.
- **Backend-диалог nginx.** После успешного `auth_http` nginx сам читает приветствие backend
  и заново логинится в него сохранёнными/подменёнными `login`/`passwd`: POP3 — `USER`/`PASS`,
  IMAP — `<tag> LOGIN {len}`-литералы, SMTP — `EHLO server_name`, `XCLIENT`, при
  `proxy_smtp_auth on` — `AUTH PLAIN`. Текущий nginr вместо этого пишет клиентский `prelude`
  в backend и сразу склеивает потоки (`src/mail/backend.rs:169-208`). Это главное
  архитектурное расхождение, от которого зависят новые AUTH-механизмы и XCLIENT.
- **Текущий parser nginr** отвергает как unready: `imap_auth`, `pop3_auth`, `smtp_auth`,
  `smtp_greeting_delay`, `proxy_pass_error_message`, `proxy_protocol`,
  `proxy_smtp_auth`, `xclient`, `set_real_ip_from`
  (`src/nginx_conf.rs:11752-11765`). `listen` в mail пока принимает только `ssl`
  (`src/nginx_conf.rs:12357-12379`).

## 2. Задачи

| ID | Задача | Основной write-set | Зависит от | Примечание к параллели |
|---|---|---|---|---|
| **M1** | Входной PROXY protocol + mail `set_real_ip_from` | `mail/session.rs`, `mail/tls.rs`, `mail/auth.rs`, `server/proxy_protocol.rs` (доступ), `mail/tests.rs`; parser — `nginx_conf.rs` | нет | независима от M3; с M2/M7 делит `auth.rs`/`tls.rs` |
| **M2** | Исходящий `proxy_protocol on|off` в backend | `mail/backend.rs`, `mail/session.rs`, `mail/tests.rs`; parser | M1 (нужен effective client addr, можно по контракту) | мелкая; конфликт с M7 в `backend.rs` — делать до M7 |
| **M3** | `*_auth`: конфиг, defaults, реклама; общий auth_http слой | parser+`mail/session.rs`, `mail/auth.rs`, `mail/backend.rs`, `smtp.rs`/`pop3.rs`/`imap.rs` (реклама), `mail/tests.rs` | нет | фундамент для M4–M7; parser-слот один |
| **M4** | POP3 механизмы: `AUTH …`, `APOP`, salt в greeting | `mail/pop3.rs`, `mail/auth.rs` (общие helper'ы), `mail/protocol.rs` (State), `mail/tests.rs` | M3; для реального backend — M7 | свой протокольный файл; smtp/imap — параллельно |
| **M5** | IMAP `AUTHENTICATE …` + capability `AUTH=` | `mail/imap.rs`, `mail/auth.rs`, `mail/protocol.rs`, `mail/tests.rs` | M3; для реального backend — M7 | параллельна M4/M6 |
| **M6** | SMTP `AUTH CRAM-MD5`, `EXTERNAL` (+ проверка битов) | `mail/smtp.rs`, `mail/auth.rs`, `mail/protocol.rs`, `mail/tests.rs` | M3; для реального backend — M7 | M7 также меняет `smtp.rs` (`none`/MAIL/RCPT) — не параллелить без разделения write-set |
| **M7** | Backend-диалог nginx-style: `xclient`, `proxy_smtp_auth`, SMTP `none`, reauth POP3/IMAP | `mail/backend.rs` + новые `mail/backend_*.rs`, `mail/smtp.rs`, `mail/session.rs`, `mail/tests.rs` | M1 (addr), M3 (effective creds/методы), M4–M6 (клиентские механизмы) | самая крупная; после M2; один mail-владелец |
| **M8** | `smtp_greeting_delay` | `mail/session.rs`, `mail/protocol.rs`/`mail/tls.rs`, `mail/tests.rs`; parser | нет | конфликт с M1 в `tls.rs::drive`/сигнатуре `talk` |

Все задачи, кроме M1/M2/M8, меняют `src/mail/tests.rs`: либо один тестовый writer, либо
новые файлы `src/mail/tests_<task>.rs` и одна правка `src/mail/mod.rs`.

## 3. Контракты задач

### M1 — входной PROXY protocol и mail realip

**Конфиг.** В `listen address:port [ssl] [proxy_protocol]` разрешить оба флага в любом
порядке; повторы флага отвергать; `unix:` по-прежнему не поддерживается; duplicate
`address:port` между listeners остаётся ошибкой. `set_real_ip_from address|CIDR` в
`mail { }` и `mail server { }`: 1 аргумент, повторы на уровне дописываются, первая директива
у потомка заменяет унаследованный список; по умолчанию список пуст. Поддерживаемый project
subset — IPv4/IPv6 IP или CIDR через `access::parse_net`; `unix:`/hostname не добавлять
(как HTTP). `real_ip_header` и `real_ip_recursive` в mail **не принимать**.

**Поведение.**
- Если `listen ... proxy_protocol`: до TLS-handshake и до любого приветствия прочитать
  PROXY v1/v2. Годный парсер уже есть: `src/server/proxy_protocol.rs:78-104`
  (`read_header`, лимиты v1=107, v2=16 КиБ, `ProxyInfo {source,destination}`). Таймаут —
  mail `timeout` (`session.command_timeout`, default 60 s), не `proxy_timeout`.
  Отсутствие/мусор/обрезка/oversize/таймаут → закрыть соединение без greeting, без
  backend. Это работает и для `listen ... ssl proxy_protocol`: PROXY идёт **до** ClientHello.
- `read_header` возвращает уже прочитанный «хвост». Его нужно без потерь вернуть в поток
  (TLS-handshake или plaintext-приветствие). `Prefixed` сейчас приватный в
  `src/server/tcp.rs` — либо сделать общий, либо локальный wrapper в mail.
- Effective peer: `source` из заголовка применяется только если **исходный socket peer**
  (не адрес из заголовка) матчится любым `set_real_ip_from`. Иначе остаётся socket peer.
  Для `UNKNOWN`/`LOCAL`/`UNIX`/`AF_UNSPEC` (`source == None`) замены нет. Меняются
  remote IP+port; local/destination не меняются. Замена живёт на всё соединение.
- `X-Real-IP`/`X-Forwarded-For` не читать. Отдельных `$remote_addr`-переменных в mail нет —
  не добавлять.
- В `auth_http` запрос: `Client-IP` = effective IP (без порта, как сейчас `peer.ip()`);
  если PROXY-заголовок был разобран, дополнительно отправлять как nginx
  `Proxy-Protocol-Addr`, `Proxy-Protocol-Port`, `Proxy-Protocol-Server-Addr`,
  `Proxy-Protocol-Server-Port` (исходные source/destination; для отсутствующих полей
  заголовки не слать). Отправка этих четырёх не зависит от доверия `set_real_ip_from`.
  Trace `client.addr` и любые новые логи использовать effective peer.
- Порядок nginx: PROXY read → realip → TLS handshake → greeting/auth.

**Evidence.** `ngx_mail_realip_module.c:27-37,67-100,258-268`;
`ngx_mail_handler.c:172-181,198-269`; `ngx_mail_core_module.c:561-564`;
`ngx_mail_auth_http_module.c:1352-1370`; `nginx_ref/src/core/ngx_proxy_protocol.c:320-530`.

**Приёмка.** v1 TCP4/TCP6 и v2 IPv4/IPv6; trusted подменяет `Client-IP` и remote, untrusted
нет; `listen ssl proxy_protocol` с настоящим TLS ClientHello; хвост после заголовка не
теряется; битый/обрезанный/просроченный заголовок закрывает без greeting/backend;
четыре `Proxy-Protocol-*` в auth_http; `real_ip_header` в mail отвергается.

### M2 — исходящий `proxy_protocol on|off` в backend

**Конфиг.** `proxy_protocol on|off;` в `mail { }` и `mail server { }` (модуль mail proxy,
не `listen`-флаг). Default **off**, наследуется, duplicate на уровне — ошибка, только
`on|off`. Не путать с `listen ... proxy_protocol` (M1): флаги независимы.

**Поведение.** После TCP-connect к backend (и после `proxy_ssl` handshake, если он включён)
и **до любых** почтовых байт отправить ровно одну строку PROXY v1, построенную из
клиентского соединения: `PROXY TCP4 <effective-src-ip> <local-listener-ip> <src-port> <local-port>\r\n`;
для IPv6 — `PROXY TCP6` с адресами без скобок; иной family — `PROXY UNKNOWN\r\n`. Это
адреса **клиентского** соединения (effective peer после M1!) и локального адреса listener'а,
а не адреса backend-сокета. v2 nginx здесь не пишет. Источник nginx:
`ngx_mail_proxy_module.c:87-92,864-917,1369`; writer
`core/ngx_proxy_protocol.c:280-319`.
- Ошибка записи/таймаут — штатная ошибка backend-этапа (protocol-appropriate reject), без
  отправки prelude/диалога.
- Порядок с M7: PROXY → (чтение greeting backend) → EHLO/XCLIENT/AUTH/prelude.
- В `authenticated_tunnel` (или его замене из M7) заголовок не должен попасть в клиентский
  трафик и не должен считаться `bytes_tx` клиента, если счётчики разделяются.

**Приёмка.** Mock backend видит точную строку до всех почтовых байт; IPv4/IPv6/UNKNOWN;
`off` ничего не шлёт; при `proxy_ssl on` строка идёт внутри TLS; ошибка записи не вызывает
prelude.

### M3 — `smtp_auth` / `pop3_auth` / `imap_auth`: конфиг, defaults, реклама, общий auth_http

**Директивы.** Все три — в `mail { }` и `mail server { }`, `1+` аргумент, только у
соответствующего протокола имеют эффект, но парсер принимает их в любом mail server.
Токены **case-insensitive** (`ngx_conf_set_bitmask_slot` использует `ngx_strcasecmp`),
неизвестный токен — ошибка, ноль аргументов — ошибка. Повтор токена допустим (nginx пишет
warning `duplicate value`, не ошибку). Значение на уровне — объединение (OR) всех директив
уровня; если на уровне/в сервере задано хоть что-то, это **заменяет** унаследованное
значение целиком (merge: `conf == 0 ? prev/default : conf`), иначе наследуется.

| Директива | Допустимые токены | Default (если нигде не задано) | Особенности |
|---|---|---|---|
| `smtp_auth` | `plain`, `login`, `cram-md5`, `external`, `none` | `plain login` | `none` только здесь; `none` не рекламируется как AUTH |
| `pop3_auth` | `plain`, `apop`, `cram-md5`, `external` | `plain` | при наличии `plain` merge добавляет `LOGIN` (SASL-имя, не токен директивы); `login` токеном **не** принимается |
| `imap_auth` | `plain`, `login`, `cram-md5`, `external` | `plain` | `LOGIN`-команда и `AUTHENTICATE LOGIN/PLAIN` в nginx доступны независимо от битов (см. ниже) |

Evidence: `ngx_mail_smtp_module.c:20-27,160-164`; `ngx_mail_pop3_module.c:28-34,142-149`;
`ngx_mail_imap_module.c:28-34,155-158`; `core/ngx_conf_file.h:262-266`,
`core/ngx_conf_file.c:1389-1432`.

**Реклама (порядок nginx фиксирован: PLAIN, LOGIN, CRAM-MD5, EXTERNAL).**
- SMTP EHLO: вместо текущей жёсткой `AUTH LOGIN PLAIN` (`src/mail/smtp.rs:207-225`) строка
  `250 AUTH ...` только из включённых битов; `none` ничего не добавляет; если ни один
  AUTH-метод не включён, строки AUTH нет, последняя предыдущая строка получает пробел.
  STARTTLS-only до TLS AUTH не рекламируется (как сейчас).
- POP3 CAPA: добавить строку `SASL <PLAIN LOGIN CRAM-MD5 EXTERNAL по битам>` (SASL-имена;
  APOP в неё не входит). nginx добавляет строку SASL **всегда**, даже пустую. Default:
  `SASL PLAIN LOGIN`. Текущий `pop3_capa_text` (`src/mail/pop3.rs:87-103`) SASL не выводит.
  Скрытие STLS/USER в starttls-only сохранить. `AUTH` без аргументов — часть M4.
- IMAP CAPABILITY: добавить `AUTH=PLAIN`, `AUTH=LOGIN`, `AUTH=CRAM-MD5`, `AUTH=EXTERNAL`
  по битам **перед** `STARTTLS`/`LOGINDISABLED`; default `AUTH=PLAIN`. Сейчас
  `imap_capability_text` (`src/mail/imap.rs:77-91`) AUTH= не выводит.
- Новые механизмы не рекламировать, пока соответствующие команды реально не реализованы
  (после M3 реклама меняется синхронно с разбором конфигурации; M4–M6 добавляют команды).

**Общий auth_http слой (делает M3, используют M4–M7).**
- `Auth-Method` принимать из таблицы nginx: `plain`, `apop`, `cram-md5`, `external`,
  `none`. **`login` не существует**: SMTP/IMAP `AUTH LOGIN` (и `LOGIN_USERNAME`) — это
  `Auth-Method: plain`. Сейчас nginr шлёт `login` для SMTP LOGIN
  (`src/mail/smtp.rs:149-156`), это исправить; обновить ожидания `src/mail/tests.rs:395,1024,3360`.
- `Attempt` расширить: метод из enum, `login`, `passwd` (эффективные для backend),
  `salt: Option`, флаги наличия `smtp_helo`/`smtp_from`/`smtp_to`. `Auth-User` и `Auth-Pass`
  экранировать тем же `escape_mail_auth`, что уже применяется к cert
  (`src/mail/auth.rs:215-232`); сейчас user/pass пишутся сырыми (`:191-193`).
- `Auth-Salt` отправлять при `method != plain` и наличии salt: значение — challenge-salt
  **без** CRLF, тот же, что получил клиент. После этого nginx обнуляет `s->passwd`
  (`ngx_mail_auth_http_module.c:1324-1329`): для CRAM-MD5/APOP effective backend-password
  берётся только из ответа `Auth-Pass`; для EXTERNAL его также нет изначально. Если его
  нет, backend reauth/`proxy_smtp_auth` должны завершиться внутренней ошибкой, а не
  отправлять digest как пароль.
- Разобрать ответные `Auth-User` и `Auth-Pass` как override effective login/passwd для
  backend (nginx `:598-639`), с последующей валидацией (см. §5). Сейчас nginr их игнорирует.
- `Auth-Login-Attempt`: nginx увеличивает счётчик на каждую попытку соединения
  (`ngx_mail_handler.c:919`). Пока retry нет — остаётся `1`; при добавлении повторов
  (вне этих задач) — настоящий счётчик. `Auth-Status: WAIT`/`Auth-Wait`, не-200 HTTP
  status, тексты `Auth-Error-Code` в объём M3 не входят; текущую строгую проверку
  `HTTP 200 && Auth-Status: OK` (`src/mail/auth.rs:146-173`) не расширять молча.

### M4 — POP3 AUTH-механизмы

- `USER name`/`PASS pass` остаются доступны всегда, независимо от `pop3_auth` (как в nginx
  `ngx_mail_pop3_handler.c:309-366`); prelude — `USER.../PASS...`. `STLS`/starttls-only
  поведение не менять.
- `AUTH` без аргументов → `+OK methods supported:\r\n` + по одному включённому SASL-имени
  в порядке `PLAIN LOGIN CRAM-MD5 EXTERNAL` + `.\r\n` (имена, не токены; `LOGIN`
  появляется при `plain`; `APOP` в списке отсутствует).
- `AUTH LOGIN [b64-user]`: без стартового аргумента `+ VXNlcm5hbWU6`, затем
  `+ UGFzc3dvcmQ6`; декодировать user/pass, method `plain`. Принимать независимо от бита
  `login` (в nginx `login` для POP3 не токен; проверки бита для LOGIN/PLAIN нет).
- `AUTH PLAIN [b64]`: без initial — `+ \r\n`, затем base64 `\0user\0pass`; method `plain`.
  Принимать независимо от бита `plain` (поведение nginx 1.27.0; advertisement при этом
  всё равно управляется `pop3_auth`).
- `AUTH CRAM-MD5`: только при бите `cram-md5`. Salt генерируется на соединение (формат
  nginx `<random.time@server_name>`), в greeting **и** в challenge один и тот же.
  Greeting при включённом `apop` или `cram-md5`: `+OK ... <salt>\r\n`; challenge —
  `+ <base64(salt без CRLF)>\r\n`. Ответ клиента: base64 `username SP 32-hex`; ровно
  32 байта digest, иначе ошибка. Method `cram-md5`, `Auth-Pass` = digest,
  `Auth-Salt` = salt (через M3).
- `AUTH EXTERNAL [b64]`: только при бите `external`; без initial — `+ VXNlcm5hbWU6`;
  декодированный authzid → login; pass пустой; method `external`.
- `APOP user digest`: только при бите `apop`, ровно 2 аргумента; login=user,
  pass=digest (как есть), method `apop`; salt — из greeting. Digest не пересчитывать.
- Ошибки — `-ERR invalid command` (nginx) или существующий project reject; главное —
  не менять `max_errors` семантику и не падать. Salt хранить в `State`/`Attempt`, не в
  общем `Session`. Генератор salt — криптостойкий RNG проекта (nginx использует
  `ngx_random`, повторять это не обязательно).
- **Backend:** nginx после greeting делает `USER <effective login>` / `PASS <effective pass>`.
  Это M7. До M7 новые механизмы считаются реализованными только на клиентской стороне +
  auth_http; current prelude replay для APOP/CRAM-MD5 с реальным backend **некорректен**
  (backend имеет свой salt), это нельзя заявлять как parity.

Evidence: `ngx_mail_pop3_module.c:28-44,142-149,183-234`;
`ngx_mail_pop3_handler.c:42-64,309-366,423-544`; `ngx_mail_parse.c:903-975`;
`ngx_mail_handler.c:523-753`; `ngx_mail_auth_http_module.c:148-156`.

### M5 — IMAP AUTHENTICATE

- `LOGIN`-команда (tag `LOGIN user pass`) остаётся всегда доступной; method `plain`.
  `imap_auth login` влияет только на рекламу `AUTH=LOGIN` (quirk nginx, не гейтить команду).
- `AUTHENTICATE <mech> [initial-response]`, тег ответа — тег клиента:
  - `PLAIN [b64]` — `+ \r\n` без initial, base64 `\0user\0pass`; принимается независимо
    от бита `plain` (в nginx проверки нет).
  - `LOGIN [b64-user]` — `+ VXNlcm5hbWU6`, затем `+ UGFzc3dvcmQ6`; принимается независимо
    от бита `login`.
  - `CRAM-MD5` — ровно один аргумент (initial запрещён), только при бите; challenge
    `+ <base64(salt)>\r\n`; salt генерируется лениво на соединение (`ngx_mail_handler.c:645-719`),
    хранится в State. Ответ — base64 `user SP 32-hex`; method `cram-md5`.
  - `EXTERNAL [b64-authzid]` — только при бите; без initial `+ VXNlcm5hbWU6`; login =
    декодированный authzid, pass пустой; method `external`.
- Продолжения — отдельные строки без тега; финальный ответ на успех/ошибку тегируется
  тегом исходной команды. `max_errors`/`* BAD` для неизвестной команды как сейчас.
- `AUTH=...` в CAPABILITY — из M3; `LOGINDISABLED` только в starttls-only, не от
  `imap_auth`.
- Backend reauth (`<tag> LOGIN {len}\r\n<user> {len}\r\n<pass>\r\n`) — M7.

Evidence: `ngx_mail_imap_module.c:28-44,155-158,184-219`;
`ngx_mail_imap_handler.c:199-222,303-423`; `ngx_mail_parse.c:903-975`.

### M6 — SMTP AUTH CRAM-MD5 / EXTERNAL

- `AUTH PLAIN [initial]` и `AUTH LOGIN [initial]` уже есть; method для обоих — `plain`
  (M3). Принимать их независимо от битов `plain`/`login`, как nginx
  (`ngx_mail_smtp_handler.c:681-700`): биты управляют только рекламой, пока проект
  сознательно не решит ужесточить (тогда это отдельное deviation, не parity).
- `AUTH CRAM-MD5` (ровно один аргумент, initial-response запрещён): только при бите
  `cram-md5`; `334 <base64(salt)>\r\n` (`334 ` + base64 salt без CRLF), salt на
  соединение; ответ `base64(user SP 32-hex)`; method `cram-md5`.
- `AUTH EXTERNAL [initial]`: только при бите `external`; без initial —
  `334 VXNlcm5hbWU6`; login=authzid, pass пустой; method `external`.
- Неизвестный/выключенный механизм — как у nginx `500 5.5.1 Invalid command` (текущий
  `504` можно оставить только как осознанное отличие; не менять без теста).
- `none` и `MAIL FROM` без AUTH — **не здесь**, а в M7 (нужен backend-диалог с
  `Auth-Method: none`).
- Backend: при `xclient on` (default) nginx шлёт XCLIENT, затем при `proxy_smtp_auth on` —
  `AUTH PLAIN`; см. M7. До M7 текущий prelude replay отправит backend клиентский
  `AUTH CRAM-MD5` с чужим salt — с реальным backend не работает.

Evidence: `ngx_mail_smtp_module.c:20-44,210-224,249-264`;
`ngx_mail_smtp_handler.c:657-736`; `ngx_mail_parse.c:903-975`.

### M7 — backend-диалог nginx-style: XCLIENT, proxy_smtp_auth, SMTP none, reauth POP3/IMAP

**Конфиг (parser).**
- `xclient on|off;` mail main|server, default **on** (`ngx_mail_proxy_module.c:73-78,1367`).
- `proxy_smtp_auth on|off;` mail main|server, default **off** (`:80-85,1368`).
- Оба наследуются, duplicate на уровне — ошибка. `xclient` и `proxy_smtp_auth`
  применяются только к SMTP-сессии; в POP3/IMAP безвредны.
- **Default-on XCLIENT — ломающее изменение backend-wire.** Текущие SMTP-моки ждут первым
  делом prelude (`src/mail/tests.rs`, `spawn_backend` без приветствия). Вариант по
  умолчанию для parity — `xclient on` и миграция тестов/моков; вариант «оставить off для
  совместимости» — только как явно задокументированное отклонение. Решение принять до M7.

**SMTP backend (после M2-заголовка, если он включён).**
1. Прочитать greeting backend (ждут `220`); затем отправить `EHLO <server_name>` и ждать
   `250`. `<server_name>` — `Session.server_name`, fallback `nginr` (nginx fallback —
   hostname). При `xclient on` nginx шлёт EHLO даже если клиент использовал HELO.
2. `xclient on`: отправить ровно
   `XCLIENT ADDR=[IPV6:]<effective-client-ip> [LOGIN=<effective-login>] NAME=<client-host>\r\n`
   — порядок полей именно такой, LOGIN только если login непуст **и**
   `proxy_smtp_auth off`, адрес после realip (M1), IPv6 — с префиксом `IPV6:`,
   `NAME=` — **не** клиентский HELO, а host из PTR/forward-confirmed lookup (nginx `s->host`),
   без resolver-результата — `[UNAVAILABLE]` (tempfail — `[TEMPUNAVAIL]`). Ответ backend
   принимать `220` или `250`. PTR-lookup клиента в объём не входит; не подменять его
   HELO-строкой.
3. Если клиент присылал HELO/EHLO: после XCLIENT переслать его (EHLO, если был ESMTP,
   иначе HELO) и ждать `250` (nginx `:682-713`).
4. Если метод клиента не `none`:
   - `proxy_smtp_auth on`: нужен effective pass (после override из auth_http; для
     CRAM-MD5/APOP без override его нет — ошибка `451 ... Internal server error`).
     Отправить `AUTH PLAIN <base64(\0<login>\0<pass>)>\r\n` (ведущий NUL, как nginx
     `:729-756`), ждать `235`. В XCLIENT LOGIN= при этом уже опущен.
   - после успеха (или если `proxy_smtp_auth off`) отправить клиенту
     `235 2.0.0 OK\r\n` сами (nginx синтезирует этот ответ в `:801-814`) и перейти в
     двунаправленный tunnel, не пересылая клиентский AUTH в backend.
5. Если `none` (SMTP `smtp_auth none` включён): `MAIL FROM`/`RCPT TO` клиента принимать
   без AUTH (иначе `530 5.7.1 Authentication required`), хранить `smtp_helo`,
   `smtp_from`, `smtp_to`; на `RCPT TO` инициировать auth_http с
   `Auth-Method: none`, пустыми user/pass и полями `Auth-SMTP-Helo`, `Auth-SMTP-From`,
   `Auth-SMTP-To` (без CRLF; nginx `:1372-1391`). После успеха: XCLIENT (LOGIN опущен),
   `AUTH PLAIN` не слать, отправить backend сохранённые `MAIL FROM` и `RCPT TO`, затем
   tunnel с буфером ответа backend для клиента. `none` не рекламируется в AUTH.
6. Коды ответов backend (nginx `:1053-1088`): greeting `220`, EHLO/HELO `250`,
   XCLIENT `220|250`, AUTH `235`, MAIL FROM `250`, RCPT TO — любой ответ принимается.
   Иное — ошибка backend (протокольный internal error), без передачи клиенту чужого
   текста (см. `proxy_pass_error_message` вне объёма).

**POP3/IMAP backend reauth (нужно для M4/M5 и для полного parity).**
- POP3: прочитать greeting `+OK`; `USER <effective login>\r\n`, ждать `+OK`;
  `PASS <effective pass>\r\n`, ждать `+OK`; затем tunnel. Если effective pass отсутствует
  (CRAM-MD5/APOP/EXTERNAL и нет `Auth-Pass` в ответе auth_http) — внутренняя ошибка, не
  отправлять digest/пустой PASS (`ngx_mail_auth_http_module.c:764-773`).
- IMAP: прочитать `* OK`; `tag LOGIN {login.len}\r\n<login> {pass.len}\r\n<pass>\r\n`
  (литералы; tag — тег клиентской AUTHENTICATE/LOGIN-команды), ждать `<tag> OK`; затем
  tunnel (`ngx_mail_proxy_module.c:417-477`).
- Для этого `Attempt`/состояние должны хранить method, effective login/pass и (для IMAP)
  tag, а не только готовый prelude. Таймауты — существующие command/proxy timeout,
  отмена — `shutdown`.

**XCLIENT/proxy_smtp_auth evidence.** `ngx_mail_proxy_module.c:73-92,598-758,801-814,
864-917,1053-1088,1367-1369`; POP3/IMAP reauth `:277-345,417-477`.

**Приёмка.** SMTP: xclient on/off, default on, IPv6 `IPV6:`, LOGIN опущен при
`smtp_auth on`, `proxy_smtp_auth on` шлёт корректный AUTH PLAIN и требует pass, `235`
клиенту; `none` с `MAIL/RCPT` и `Auth-SMTP-*`; POP3/IMAP reauth эффективными creds после
Auth-User/Auth-Pass override; без override для CRAM/APOP — fail-closed.

### M8 — `smtp_greeting_delay`

- Директива `smtp_greeting_delay time;` в `mail { }` и `mail server { }`, ровно 1 аргумент,
  default `0` = выключено, наследуется, duplicate на уровне — ошибка. Это
  `ngx_conf_set_msec_slot`: допустимы `ms` и `0`; текущий `proxy_time`/`check_duration`
  требует ≥1 s и для этой директивы не подходит — нужен zero-allowed парсер (как
  `cache_lock_time`) с project-потолком 365 дней. Влияет только на SMTP-сессию; на
  POP3/IMAP (даже если директива задана в `mail {}`) — никак.
- Runtime: после TLS-handshake (если implicit TLS) и **до** отправки SMTP greeting, если
  delay > 0: взвести чтение с таймаутом delay.
  - Пришли любые байты раньше срока → прочитать/отбросить команду, отправить
    `503 5.5.0 Improper use of SMTP command pipelining\r\n`, закрыть соединение
    (`s->quit`), backend не открывать.
  - Таймер истёк без байт → отправить обычное `220 ... ESMTP ready\r\n` и далее вести
    обычный `timeout`/authentication flow.
  - Клиент закрылся/ошибка IO → закрыть без greeting.
- Таймер delay — отдельный от `timeout`; после приветствия command timeout снова обычный.
  Для STARTTLS delay применяется только к первому (до TLS) приветствию; после upgrade
  второго greeting нет.
- Evidence: `ngx_mail_smtp_module.c:66-71,157-158`;
  `ngx_mail_smtp_handler.c:45-46,281-373`.

## 4. auth_http: что должен понимать backend

Таблица — фактическое поведение nginx 1.27.0 (`ngx_mail_auth_http_module.c:148-156,
1299-1450`); M3/M4–M7 обязаны слать это, а не только текущий минимум
(`src/mail/auth.rs:176-213`).

| Поле запроса | Значение |
|---|---|
| `Auth-Method` | `plain` (PLAIN, LOGIN, LOGIN_USERNAME), `apop`, `cram-md5`, `external`, `none`; `login` отсутствует |
| `Auth-User` | декодированный user (EXTERNAL: authzid), percent-escape `NGX_ESCAPE_MAIL_AUTH`; может быть переопределён ответом |
| `Auth-Pass` | PLAIN/LOGIN — пароль; CRAM-MD5 — 32-hex digest клиента; APOP — digest клиента; EXTERNAL/none — пусто; также escape |
| `Auth-Salt` | только не-plain при наличии salt; значение challenge без CRLF; после него plain pass для backend считается отсутствующим до override ответом |
| `Auth-Protocol` | `smtp`/`pop3`/`imap` (как сейчас) |
| `Auth-Login-Attempt` | 1 на первую попытку соединения; увеличивается на каждую новую попытку |
| `Client-IP` | effective IP (после realip) |
| `Proxy-Protocol-Addr/Port/Server-Addr/Server-Port` | при разобранном входном PROXY (M1) |
| `Auth-SMTP-Helo/From/To` | только `Auth-Method: none` (M7) |
| `Auth-SSL-Cert` | как в P2-04g, без изменений |
| `Client-Host`, `Auth-SSL-Protocol/Cipher/Verify/Subject/Issuer/Serial/Fingerprint` | nginx шлёт при наличии; в этот объём не входят |

Ответ: `Auth-Status: OK` + `Auth-Server`/`Auth-Port` — успех; `Auth-User`/`Auth-Pass` в
ответе — override effective credentials для backend (обязательно для CRAM-MD5/APOP
reauth); иной `Auth-Status` — ошибка (в nginx её текст/`Auth-Error-Code`/`Auth-Wait`
превращаются в протокольный ответ; текущий nginr шлёт фиксированный reject — это
известное ограничение, не расширять в этих задачах).

## 5. Инъекции, валидация и секреты (обязательно для M3–M7)

- **auth_http request:** любые клиентские `user`/`pass` писать только через
  `escape_mail_auth`; готовые строки не конкатенировать. `Auth-Method`/`Auth-Protocol` —
  только фиксированные enum-значения. `Auth-Salt` — только server-generated.
  `Auth-SMTP-*` формировать из уже разобранных строк без CR/LF и дополнительно
  проверять отсутствие C0/DEL.
- **Декодированные base64:** после декодирования user/pass/authzid/digest проверять
  `utf8_clean`/`header_safe` (текущий `header_safe` — `0x20..0x7e`, `auth.rs:319-321`);
  для CRAM — ровно 32 ASCII hex; для XCLIENT `LOGIN=` — только безопасный токен без
  пробелов/управляющих символов (иначе LOGIN не слать/ошибка, но не вставлять сырьё).
- **XCLIENT:** `ADDR` — только отформатированный SocketAddr; `NAME` — только результат
  доверенного PTR/FCrDNS или фиксированные `[UNAVAILABLE]`/`[TEMPUNAVAIL]`, **не**
  `EHLO`-аргумент клиента и не произвольный заголовок. `LOGIN` — из effective login после
  валидации. Вся строка — одна, без CR/LF внутри полей.
- **Backend-команды:** POP3 `USER/PASS`, IMAP literals, SMTP `AUTH PLAIN` (base64) и
  `MAIL FROM/RCPT TO` строить из валидированных значений; CR/LF/NUL в login/pass —
  reject. Значения `Auth-User`/`Auth-Pass` из ответа auth_http — тоже недоверенные:
  перевалидировать перед backend-XCLIENT/reauth.
- **Salt/challenge:** генерировать на сервере CSPRNG; base64 без переводов строк; один
  salt на соединение; не логировать пароли/digest; в trace/логи не добавлять значения
  credentials. Существующее правило «пароль не пишется» сохранить.
- **ERROR/тексты:** если позже начнёте пересылать `Auth-Status`/`Auth-Error-Code`/
  `proxy_pass_error_message`, очищать CR/LF и вставлять только как одну строку ответа
  (в этих задачах не требуется).

## 6. Очерёдность и parser single-writer

По правилам `docs/completion-board.md` (`:173-182`) `src/nginx_conf.rs`/`config/**` и модель
директив пишет ровно один parser-агент; runtime-агенты приносят ему контракт и не трогают
parser. `src/mail/**` — отдельный mail-владелец; один файл — один writer.

1. **До старта:** закоммитить/стабилизировать текущие незакоммиченные правки mail resolver.
2. **Один parser-пакет (последовательно, один агент):** снять с `mail_unready` и добавить
   в `mail_setting`/`apply_mail`: `set_real_ip_from`, `proxy_protocol` (proxy-флаг),
   `smtp_auth`, `pop3_auth`, `imap_auth`, `xclient`, `proxy_smtp_auth`,
   `smtp_greeting_delay`; расширить `parse_mail_listen` флагом `proxy_protocol` и `Door`;
   поля `MailDraft`/`Session`: trusted-список, auth-битмаски, xclient/proxy_smtp_auth,
   smtp_greeting_delay, outbound proxy_protocol. `proxy_pass_error_message` пока оставить
   в `mail_unready`. Парсерные тесты — defaults/inherit/override/токены/контексты/
   duplicate/`listen`-флаги. **Поля добавлять сразу для всех задач**, чтобы runtime не
   редактировал `session.rs`/`nginx_conf.rs`.
3. **Mail-runtime после M3-ядра (последовательно по конфликтам):** M3 (auth_http ядро +
   реклама; меняет `auth.rs`, `backend.rs`, три протокольных файла) → затем параллельно
   M4 (`pop3.rs`) и M5 (`imap.rs`); M6 (`smtp.rs`) — до/вместе с решением по M7.
   M1 и M8 можно вести параллельно с M3, но между собой они конфликтуют в
   `mail/tls.rs::drive`/`talk`; M2 — до M7. M7 — один mail-владелец после M1/M3/M2
   (и по возможности после M4–M6), трогает `backend.rs` и новые `backend_*.rs`.
4. **Тесты:** `src/mail/tests.rs` — общий hotspot; предпочтительно новые
   `src/mail/tests_<task>.rs` + одна правка `mod.rs`, иначе один тестовый writer.
   При M3 поменять ожидания `Auth-Method: login` → `plain` и текущие mock-backend'ы без
   greeting (они понадобятся для M7).

## 7. Вне объёма этого файла

- `proxy_pass_error_message` — отдельный небольшой контракт после M7.
- `resolver`/`resolver_timeout` (уже в незакоммиченных правках), PTR/FCrDNS-резолв
  клиентского hostname для `Client-Host`/XCLIENT `NAME`/задержки SMTP greeting.
- `proxy`, `proxy_buffer`, `smtp_client_buffer`, `imap_client_buffer`, `error_log` в mail;
  дополнительные `Auth-SSL-*`, `Client-Host`, `Auth-Wait`/retry-цикл, `Auth-Error-Code`-
  тексты; outbound PROXY v2.
- `real_ip_header`/`real_ip_recursive` в mail не появляются; X-Real-IP/XFF/XCLIENT как
  входной realip не поддерживаются.

## 8. Источники

**nginx (`target/nginx_ref`, 1.27.0):** `src/mail/ngx_mail_realip_module.c:27-37,67-100,
258-268`; `ngx_mail_core_module.c:450-469,561-564,601-614`; `ngx_mail_handler.c:172-269,
479-495,523-753,919`; `ngx_mail_auth_http_module.c:148-156,497-678,764-773,1299-1450,
1476-1497`; `ngx_mail_smtp_module.c:20-44,66-71,157-164,210-264,279-309`;
`ngx_mail_smtp_handler.c:45-46,281-373,657-825`; `ngx_mail_pop3_module.c:28-44,142-149,
183-234`; `ngx_mail_pop3_handler.c:42-64,309-366,423-544`; `ngx_mail_imap_module.c:28-44,
155-158,184-219,240-255`; `ngx_mail_imap_handler.c:303-423`; `ngx_mail_parse.c:903-975`;
`ngx_mail_proxy_module.c:43-92,277-345,417-477,580-758,801-814,864-917,1053-1088,
1367-1369`; `src/core/ngx_proxy_protocol.c:280-319`; `src/core/ngx_conf_file.h:262-266`;
`src/core/ngx_conf_file.c:1389-1432`.

**nginr (текущее дерево):** `src/mail/auth.rs:146-232,319-321`; `src/mail/backend.rs:74-208`;
`src/mail/smtp.rs:105-109,149-156,196-225`; `src/mail/pop3.rs:37-68,87-103`;
`src/mail/imap.rs:23-91`; `src/mail/protocol.rs:5-13,32-81`; `src/mail/tls.rs:201-304`;
`src/mail/session.rs:162-213`; `src/nginx_conf.rs:11572-11609,11752-11765,11903-12037,
12280-12509`; `src/server/proxy_protocol.rs:24-104`; `src/mail/tests.rs:89-120,395,656-665,
1024,3360`.
