# Почта

**План:** [этап 16](../../plan.md)
**Тесты:** `src/mail.rs`

## Назначение

Корень `mail` отдельно от `http` и `stream`. Сервер принимает один логин IMAP, POP3 или SMTP, проверяет его одним HTTP-запросом и склеивает байты с почтовым сервером. Ящик не буферизуется.

## Контракты

- Вход: `mail { server { listen IP:port; protocol imap | pop3 | smtp; auth_http http://IP:port/путь; } }`. Нет `protocol` или `auth_http` — процесс не стартует. `https://` и `$` в `auth_http` тоже.
- `listen` — только TCP. `unix:` и `listen ssl` — «ещё не принимается».
- Приветствие, затем не больше одного логина. Строка команды длиннее 8 КиБ закрывает сессию. IMAP: `* OK nginr` и `LOGIN`. POP3: `+OK nginr`, затем `USER` и `PASS`. SMTP без `server_name`: `220 nginr`. С `server_name` приветствие такое же, как у nginx: `220 <имя> ESMTP ready`. Дальше `EHLO`, затем `AUTH LOGIN` или `AUTH PLAIN`. Другой метод SMTP отвергается.
- На принятом TCP, на сокете к ящику и на сокете `auth_http` включён `TCP_NODELAY`.
- Один GET на `auth_http` без редиректа. Заголовки: `Auth-Method`, `Auth-User`, `Auth-Pass`, `Auth-Protocol`, `Auth-Login-Attempt`, `Client-IP`. `Auth-Status: OK` вместе с `Auth-Server` и `Auth-Port` открывает TCP и склеивает байты. Иной ответ — IMAP `NO`, POP3 `-ERR` или SMTP `535`, апстрим не открывается.
- `starttls off` по умолчанию: логин открытым текстом. `on` разрешает STARTTLS (IMAP, SMTP) или STLS (POP3). `only` отвергает логин до рукопожатия. `on` и `only` требуют сертификат и ключ. Только TLSv1.2 и TLSv1.3, через уже собранный rustls.
- `timeout` и `auth_http_timeout` по умолчанию 60 с. `proxy_timeout` здесь по умолчанию 600 с: сутки nginx не входят в потолок. Заданное значение от 1 до 600 с. Простой склейки её заканчивает. `max_errors` по умолчанию 5.
- Имена `auth_http_header`, `imap_auth`, `imap_capabilities`, `pop3_auth`, `pop3_capabilities`, `smtp_auth`, `smtp_capabilities`, `smtp_greeting_delay`, `xclient`, `resolver` и прочие незакрытые директивы почты, включая `ssl_*` кроме сертификата, ключа и `ssl_protocols`, — «ещё не принимается». `imap_client_buffer`, `smtp_client_buffer`, `proxy_buffer` и `ssl_conf_command` остаются неизвестными.

## Зависимости

Склейка — `tokio::io::copy_bidirectional`. STARTTLS — `tls::ring_provider` и rustls, своего стека TLS нет.

## Журнал

Пароль не пишется. Тело сессии и значение `Auth-Pass` в журнал не попадают.
