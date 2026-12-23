# Поток

Руководство: [user.md](../user.md). Директивы: [directives/stream.md](../directives/stream.md). Пример: раздел «Пример: поток TCP» в [user.md](../user.md).

## Назначение

Блок `stream` стоит отдельно от `http`. Сервер пересылает байты TCP или датаграммы UDP на `proxy_pass`. Запрос HTTP здесь не разбирается.

## Поведение

`listen` открывает TCP, `listen ... udp` — UDP, `listen ... ssl` — TLS на TCP. Имя `proxy_pass` ищется только в `upstream` этого блока `stream`. Переменная в статическом `proxy_pass` не подставляется. После `set` шаблон может раскрыться в литеральный адрес или `unix:/путь`.

TCP склеивается в обе стороны. На принятом TCP и на TCP к апстриму включён `TCP_NODELAY`. UDP обслуживает один адрес клиента и один апстрим. Датаграмма больше 64 КиБ отбрасывается. Один worker держит не больше 256 клиентских привязок. Если `proxy_requests` не задан или равен `0`, привязка закрывается после 256 датаграмм клиента. `proxy_timeout 0` на UDP не снимает срок простоя: привязка закрывается через 60 с.

`return` в `stream server` отвечает локальным текстом и к апстриму не ходит. `proxy_pass` и `return` вместе не принимаются.

`ssl_preread on` читает SNI из ClientHello и возвращает эти байты в поток без расшифровки. Совпавший `server_name` выбирает сервер. Нет SNI или нет совпадения — `default_server`.

`listen ... ssl` завершает TLS. Сертификат выбирается по SNI. `proxy_ssl on` открывает TLS к апстриму. По умолчанию сертификат апстрима проверяется.

`map`, `geo`, `set` и `split_clients` работают с переменными потока: `$remote_addr`, `$remote_port`, `$server_addr`, `$server_port`, `$server_name`, `$ssl_preread_server_name` и своими именами.

`proxy_connect_timeout` по умолчанию 60 с, `proxy_timeout` — 600 с. `proxy_bind`, `proxy_socket_keepalive`, `proxy_upload_rate`, `proxy_download_rate` и `proxy_half_close` принимаются в `stream` и `server`.

Следующий сервер берётся, только если соединение ещё не установлено и `proxy_next_upstream` не `off`. После первого байта в любую сторону повтора нет.

`listen ... proxy_protocol` принимает PROXY и подменяет адрес, если сосед указан в `set_real_ip_from`. `allow`, `deny` и `limit_conn` решаются до `proxy_pass`.

`access_log` в `stream` требует явный формат, если журнал не `off`. Встроенного `combined` у потока нет.

`geoip_country`, `geoip_city` и `geoip_org` читают локальный MMDB по `remote_addr`. `geoip_proxy` в `stream` есть в nginx, у нас пока нет.

`listen unix:` и `proxy_pass unix:` на Unix открывают сокет. На Windows конфигурация принимается, обращение во время работы даёт ошибку соединения.

## Журнал

Строка доступа потока содержит адреса, статус, байты и время сессии.
