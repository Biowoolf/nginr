# Почта

Руководство: [user.md](../user.md). Директивы: [directives/mail.md](../directives/mail.md). Пример: раздел «Пример: почта» в [user.md](../user.md).

## Назначение

Блок `mail` стоит отдельно от `http` и `stream`. Сервер принимает логин IMAP, POP3 или SMTP, проверяет его HTTP-запросом `auth_http` и склеивает байты с почтовым сервером.

## Поведение

Нет `protocol` или `auth_http` — процесс не стартует. `auth_http` принимает `http://` с адресом или именем и путём. `https://` и переменная в URL не принимаются. Пробел и управляющий символ в пути отвергаются. С `resolver` имя `auth_http` разрешается на каждую проверку.

`listen` — TCP или `unix:/путь`. `ssl` и `proxy_protocol` допустимы на TCP; `ssl` с unix не принимается. На Windows обращение к unix-сокету во время работы даёт ошибку.

Приветствие, затем логин. Строка команды длиннее 8 КиБ закрывает сессию. IMAP отвечает `* OK nginr`. POP3 отвечает `+OK nginr`. SMTP без `server_name` отвечает `220 nginr`, с `server_name` — `220 <имя> ESMTP ready`.

`smtp_auth`, `pop3_auth` и `imap_auth` задают методы: `plain`, `login`, `cram-md5`, `apop`, `external`, для SMTP ещё `none`. Реклама CAPABILITY и EHLO следует этой маске.

Один GET на `auth_http` без редиректа. Заголовки включают `Auth-Method`, `Auth-User`, `Auth-Pass`, `Auth-Protocol`, `Auth-Login-Attempt` и `Client-IP`. `Auth-Status: OK` вместе с `Auth-Server` и `Auth-Port` открывает TCP к ящику. Иной ответ — IMAP `NO`, POP3 `-ERR` или SMTP `535`.

`auth_http_header` добавляет свои заголовки. `auth_http_pass_client_cert on` передаёт клиентский сертификат в `Auth-SSL-Cert`.

`starttls off` оставляет логин открытым. `on` разрешает STARTTLS или STLS. `only` отвергает логин до рукопожатия. `listen ... ssl` включает implicit TLS до приветствия.

`proxy_ssl on` открывает TLS к почтовому серверу. По умолчанию сертификат проверяется. `proxy_protocol on` пишет исходящую строку PROXY v1 в ящик.

После успешной проверки сервер ведёт диалог с ящиком: для SMTP — EHLO, при `xclient on` — XCLIENT, затем склейка. Имя из PTR для `XCLIENT NAME` принимается только без пробелов и управляющих символов. `proxy_smtp_auth on` сам выполняет AUTH PLAIN к ящику.

`timeout` и `auth_http_timeout` по умолчанию 60 с. `proxy_timeout` по умолчанию 600 с. Простой склейки её заканчивает. `smtp_greeting_delay` задерживает первое SMTP-приветствие.

`set_real_ip_from` в `mail` подменяет адрес клиента по PROXY от доверенного соседа. `real_ip_header` в почте не принимается.

## Журнал

Тело почтового диалога в журнал не пишется.
