# Поток

**План:** [этап 15](../../plan.md)
**Тесты:** `src/stream/`. Сокет `unix:` гоняет [scripts/test-linux.ps1](../../scripts/test-linux.ps1) в Docker, не прогон Windows-хоста.

## Назначение

Корень `stream` отдельно от `http`. Сервер пересылает байты TCP или одну UDP-ассоциацию на `proxy_pass`. Запрос HTTP здесь не разбирается.

## Контракты

- Вход: `stream { server { listen адрес; proxy_pass адрес | имя; } }`. Имя ищется только в `upstream` этого блока `stream`.
- STREAM-01: `return value;` только в `stream { server { ... } }`, один аргумент; дубль `return` или `return`+`proxy_pass` в любом порядке — ошибка; upstream не нужен, вне stream server — reject. Шаблон `src/stream/reply.rs`: только six vars `$remote_addr`/`$remote_port`/`$server_addr`/`$server_port`/`$server_name`/`$ssl_preread_server_name` (incl `${}`), primary `server_name`, unknown HTTP vars/`$1`/broken `$` config error, bytewise UTF-8 per connection. TCP pipeline PROXY→ssl_preread→SNI select→allow/deny/limit_conn→local reply без upstream socket; write then shutdown FIN; empty sends0 closes; drains incoming ≤200ms; write timeout5s. `ssl_preread on` waits ClientHello selects SNI, plaintext no TLS termination. UDP return: per-datagram `send_to(peer)`, vars per peer, access/limit, empty sends no datagram. Модель `Virt.pass Option<Pass>`, `Virt.reply Option<ReturnText>`. Limits: only six vars; remote_addr/port transport peer not realip; unix server_addr/port empty/synthetic `127.0.0.1:0`; UDP no session state. +9 tests.
- TCP склеивается в обе стороны. Сессия не складывается в буфер. На принятом TCP и на TCP к апстриму включён `TCP_NODELAY`.
- `listen … udp`: один адрес клиента и один апстрим. Датаграмма больше 64 КиБ отбрасывается, а не сохраняется. `proxy_responses` и `proxy_requests` — «ещё не принимается».
- `proxy_connect_timeout` по умолчанию 60 с, `proxy_timeout` — 600 с. Заданное значение от 1 до 600 с. `proxy_protocol_timeout` по умолчанию 30 с, тот же потолок.
- Следующий сервер берётся, только если соединение ещё не установлено и `proxy_next_upstream` не `off`. После первого байта в любую сторону повтора нет. Апстрим, который принял соединение и закрыл его, заканчивает сессию. Таймаут соединения тоже. Кода HTTP нет.
- `ssl_preread on` читает SNI из ClientHello и возвращает эти байты в поток без расшифровки и без ключа. Совпавший `server_name` выбирает сервер. Нет SNI или нет совпадения — `default_server`. `ssl_preread off` байты не смотрит.
- `listen … proxy_protocol` принимает PROXY только версии 1 и только от адреса из `set_real_ip_from`. Чужой сосед, битый заголовок или версия 2 закрывают соединение. Заявленный адрес тогда не используется.
- `allow` и `deny` решаются через `access::rules_allow`. `limit_conn` берёт слот карты зон, а не буфер указанного размера. Отказ закрывает клиента до `proxy_pass`.
- `listen unix:путь` и `proxy_pass unix:путь` компилируются в этом дереве. Сам сокет — `cfg(unix)`. Проверка сокета — `scripts/test-linux.ps1`.
- `$` в `proxy_pass` не подставляется. `proxy_ssl`, `proxy_ssl_*`, `proxy_bind` и остальные имена этапа, которые ещё не сделаны, останавливают запуск текстом «ещё не принимается». Имена буферов остаются неизвестными.

## Зависимости

`access::rules_allow`, `access::client_ip`, `access::acquire_conn`. Склейка — `tokio::io::copy_bidirectional`.

## Журнал

Байты сессии, датаграммы и ClientHello в журнал не пишутся.
