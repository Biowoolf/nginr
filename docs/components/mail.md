# Почта

**План:** [этап 16](../../plan.md)
**Тесты:** `src/mail/`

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

P2-04d mail implicit TLS (P2-04 remains open other mail capabilities/auth/realip/resolver/proxy_ssl + stream logs): mail server listen address:port [ssl] per-listener implicit TLS Door→Bound→Incoming; handshake before protocol greeting uses mail timeout+shutdown cancellation. SMTP/POP3/IMAP greetings/auth verified real TLS: SMTP EHLO omits STARTTLS AUTH LOGIN backend/auth; POP3 STLS refused after implicit TLS USER/PASS works; IMAP STARTTLS refused after implicit TLS LOGIN works. Plaintext implicit TLS port closes no greeting/backend; listener healthy. Mixed listeners one ssl one plain STARTTLS-only flow unchanged. Replaced old mail-local TLS builder with shared crate::tls::build(TlsRequest); mail/server SslDraft inheritance/per-directive override/same-level duplicate rejection. Supported ssl_*: certificate,key,protocols(TLS1.2/1.3),ciphers existing exact allowlist/DHE warn,prefer_server_ciphers,ecdh_curve,session_cache/timeout/tickets,verify_client off|on|optional,client_certificate,trusted_certificate,crl. Warnings propagate Config.warnings. STARTTLS same expanded profile builder existing wire flow. mTLS trusted succeeds absent/untrusted verify on rejects absent optional allowed; mandatory mTLS rustls handshake alert no greeting vs nginx protocol auth error line fail-closed. Rejected explicit optional_no_ca,verify_depth,dhparam,password_file,conf_command,session_ticket_key,certificate_compression; repeated ssl_certificate one chain per server only no multi RSA/ECDSA; listen ssl ssl duplicate; Unix mail listeners unsupported; other mail listen options rejected only ssl accepted; duplicate address:port across mail servers reject (existing nginx mail core) no SNI selection; mail no separate ssl_handshake_timeout uses mail timeout; ALPN empty; existing mail CAPA/CAPABILITY not added (prior absent,out scope); existing EHLO/STLS/STARTTLS surfaces preserved. +13 tests988→1001 lib (mail25): parser defaults/inheritance/override/missing cert key/dup options/directives/unsupported; real TLS SMTP/POP3/IMAP auth; plaintext rejection; TLS1.3-only; mTLS on/optional; mixed implicitTLS+STARTTLS listeners. Agent noted transient HTTP3 port conflicts one run isolated/full rerun passed; own final serial1001 passed. Last built image iter49.

## Зависимости

Склейка — `tokio::io::copy_bidirectional`. STARTTLS — `tls::ring_provider` и rustls, своего стека TLS нет.

## Журнал

Пароль не пишется. Тело сессии и значение `Auth-Pass` в журнал не попадают.
