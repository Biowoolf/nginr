# nginr

Сервер на Rust с поведением открытого nginx. Это не перенос кода nginx. HTTP, TLS и HTTP/2 берутся из библиотек. Своими остаются конфиг, маршруты, прокси, лимиты и проверки путей.

Две части описания продукта. [Руководство](user.md) — как запустить и какой конфиг уже работает. [Техническое описание](architecture.md) — схемы запуска, запроса и разбора, модули и функции.

Контекст для следующего этапа и для субагента: [context.md](context.md). Его читают перед кодом и обновляют в конце этапа.

## Содержание

1. [Руководство](user.md) — запуск, конфиг, что уже отвечает
2. [Техническое описание](architecture.md) — схемы, модули, функции
3. [Модули](components/_index.md) — страница поведения каждого модуля
4. [Контекст работы](context.md) — что уже есть, какие правила, как проверить
5. [Карта вшивки](wiring.md) — куда добавлять соседнюю директиву
6. [Очередь этапов](../plan.md) — что сделано и что дальше, включая сравнение с nginx в Locust (этап 18)
7. [Каталог директив](../README.md) — снимок документации nginx, не описание сервера
8. [Входящие требования](changelog/incoming.md)

## Компоненты

Указатель: [components/_index.md](components/_index.md).

| Модуль | Страница |
|---|---|
| конфиг | [config.md](components/config.md) |
| приём соединений | [server.md](components/server.md) |
| запрос | [http.md](components/http.md) |
| дополнения | [extra.md](components/extra.md) |
| ответ клиенту | [reply.md](components/reply.md) |
| прокси | [proxy.md](components/proxy.md) |
| поток | [stream.md](components/stream.md) |
| почта | [mail.md](components/mail.md) |
| gRPC | [grpc.md](components/grpc.md) |
| приложения | [apps.md](components/apps.md) |
| TLS | [tls.md](components/tls.md) |
| ACME | [acme.md](components/acme.md) |
| доступ | [access.md](components/access.md) |
| переменные | [vars.md](components/vars.md) |
| запуск | [main.md](components/main.md) |

## Быстрый старт

Из каталога проекта `K:\PROJECTS\NGINR`:

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo run -- config.example.conf
```

`load()` читает только текст nginx. `config.example.toml` этим путём не запускается. В PowerShell нет `&&`: команды разделяют `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`.

## Ссылки

- Очередь и критерии готовности: [plan.md](../plan.md)
- Что не переносим: [dropped.md](../dropped.md)
- Модули nginx по разделам: [modules.md](../modules.md)
