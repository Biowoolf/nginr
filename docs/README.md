# Документация nginr

`nginr` — веб-сервер и обратный прокси на Rust. Конфигурация пишется текстом: директивы, блоки и `include`. Процесс читает файл конфигурации, слушает адреса из `listen` и обслуживает HTTP, поток TCP/UDP и почтовые протоколы.

Сборка и запуск на Linux, Windows и macOS описаны в [корневом README](../README.md). Здесь — руководство по конфигурации, техническое описание и страницы модулей. Читаемая версия открывается на [GitHub Pages](https://biowoolf.github.io/nginr/).

## Содержание

1. [Руководство](user.md) — запуск, примеры конфигурации и описание опций
2. [Справочник директив](directives/README.md) — синтаксис и параметры всех принимаемых директив
3. [Техническое описание](architecture.md) — схемы запуска, запроса и разбора конфигурации
4. [Модули](components/_index.md) — поведение каждого модуля
5. [Производительность](performance.md) — какие директивы влияют на скорость и какие значения ставить
6. [Сравнение с nginx](nginx-compat.md) — какие функции реализованы полностью, частично или не реализованы
7. [План оставшихся компонентов](remaining-components-plan.md) — закрытые волны и то, что в очередь не входит
8. [Сборка пакетов](../packaging/README.md) — deb, rpm, архивы и подпись
9. [OCI-образ](../packaging/oci/README.md) — сборка и запуск контейнера
10. [Архивы tar.gz и zip](../packaging/tar/README.md)
11. [Локальные apt и rpm репозитории](../packaging/repo/README.md)
12. [Политика выпуска](release-policy.md) — SemVer и теги
13. [Сборка и публикация на GitHub](github-release.md)
14. [Тесты](testing.md) — слои проверок, покрытие и внешний стенд
15. [Участие в разработке](../CONTRIBUTING.md)
16. [Политика безопасности](../SECURITY.md)
17. [История изменений](../CHANGELOG.md)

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
| DNS | [dns.md](components/dns.md) |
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

Соберите бинарник и запустите пример из корня репозитория:

```bash
cargo build --locked --release
./target/release/nginr --test config.example.conf
./target/release/nginr config.example.conf
```

Пример слушает `127.0.0.1:8080` и отдаёт каталог `public`. Команды для Windows, пакета и Docker — в [README](../README.md).

## Ссылки

- Описание продукта, сборка и запуск: [README.md](../README.md)
- Руководство: [user.md](user.md)
- Справочник директив: [directives/README.md](directives/README.md)
- Производительность: [performance.md](performance.md)
- Сравнение со стендом: [README.md](../README.md#производительность)
- История изменений: [CHANGELOG.md](../CHANGELOG.md)
- Как участвовать: [CONTRIBUTING.md](../CONTRIBUTING.md)
- Как сообщить об уязвимости: [SECURITY.md](../SECURITY.md)
