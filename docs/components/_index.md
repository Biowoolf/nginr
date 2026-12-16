# Модули

Руководство: [user.md](../user.md). Схемы и функции: [architecture.md](../architecture.md). Контекст: [context.md](../context.md). Очередь: [plan.md](../../plan.md).

Страница пишется в том же изменении, что и модуль. Без страницы компонент не закрыт. Куда вшивать код, не читая длинные файлы: [wiring.md](../wiring.md).

| Модуль | Файл | Страница |
|---|---|---|
| конфиг | `src/config/`, `src/nginx_conf.rs` | [config.md](config.md) |
| приём | `src/server/` | [server.md](server.md) |
| запрос | `src/http.rs` | [http.md](http.md) |
| дополнения | `src/extra/` | [extra.md](extra.md) |
| ответ | `src/reply/` | [reply.md](reply.md) |
| прокси | `src/proxy/` | [proxy.md](proxy.md) |
| DNS | `src/dns/`, `src/proxy/upstream.rs` | [dns.md](dns.md) |
| поток | `src/stream/` | [stream.md](stream.md) |
| почта | `src/mail/` | [mail.md](mail.md) |
| gRPC | `src/grpc/` | [grpc.md](grpc.md) |
| приложения | `src/apps/` | [apps.md](apps.md) |
| TLS | `src/tls/` | [tls.md](tls.md) |
| ACME | `src/acme/` | [acme.md](acme.md) |
| доступ | `src/access.rs` | [access.md](access.md) |
| переменные | `src/vars/` | [vars.md](vars.md) |
| запуск | `src/main.rs` | [main.md](main.md) |
