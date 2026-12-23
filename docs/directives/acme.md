# ACME

Справочник: [directives/README.md](README.md). Поведение: [components/acme.md](../components/acme.md).

Заказ описывается в `http`. `acme_issuer` и `acme_certificate` обязательны парой. `acme_certificate` требует `listen ssl`.

## `acme_issuer имя { ... }`

Имя — буквы, цифры, `_` и `-`.

| Директива | Параметры | Смысл |
|---|---|---|
| `uri` | URL | каталог ACME; `https://` или петлевой `http://` |
| `accept_terms_of_service` | нет аргументов | обязательно |
| `state_path` | путь или `off` | каталог состояния; по умолчанию `acme_<имя>` рядом с конфигом; `off` держит аккаунт и сертификат только в памяти |
| `challenge` | `http-01`/`http`, `tls-alpn-01`/`tls-alpn`, `dns-01`/`dns` | способ проверки; по умолчанию HTTP-01 |
| `contact` | `mailto:...` | контакт аккаунта |
| `account_key` | `ecdsa:256` или путь | ключ аккаунта; другие алгоритмы не принимаются |
| `ssl_verify` | только `on` | проверка сертификата сервера ACME; выключить нельзя |
| `common_name_in_csr` | только `off` | иное значение не принимается |

Есть в nginx, у нас пока нет: `external_account_key`, `profile`, `preferred_chain`, `ssl_trusted_certificate` внутри issuer.

## Остальные директивы

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `acme_certificate` | `server` | имя issuer, необязательные имена и `key=ecdsa:256` | заказ для этого сервера |
| `acme_shared_zone` | `http` | нет аргументов или `zone=...` | принимается; поведение заказов не меняет |
| `acme_dns_port` | `http` | порт, IP или `адрес:порт` | UDP DNS-01; по умолчанию `0.0.0.0:53`; порт `0` не принимается |
| `acme_dns_ttl` | `http` | секунды | TTL TXT; по умолчанию 1; не больше 2 147 483 647 |

HTTP-01 отвечает на `/.well-known/acme-challenge/<токен>`, пока заказ открыт. Для каталога не на петле нужен порт 80 и слушатель без TLS.

TLS-ALPN-01 отвечает на TCP `listen ssl` сертификатом проверки с ALPN `acme-tls/1`.

DNS-01 отвечает UDP TXT `_acme-challenge.<имя>`. API DNS-провайдеров нет. Имя с `*` принимается только при DNS-01.

После выпуска действуют те же правила `ssl_stapling`, что у сертификата из файла. На Unix закрытые ключи пишутся с правами только владельца.
