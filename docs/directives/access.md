# Доступ

Справочник: [directives/README.md](README.md). Поведение: [components/access.md](../components/access.md).

## Сеть и Basic

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `allow` | `http`, `server`, `location`, `limit_except`, `stream` | адрес, сеть или `all` | пустить |
| `deny` | те же | адрес, сеть или `all` | отказать 403 |
| `satisfy` | `http`, `server`, `location` | `all` \| `any` | как сочетать проверки |
| `auth_basic` | `http`, `server`, `location`, `limit_except` | строка или `off` | realm Basic |
| `auth_basic_user_file` | те же | путь | файл хэшей |
| `auth_request` | `http`, `server`, `location` | URI | подзапрос проверки |
| `auth_request_set` | те же | переменная и значение | записать поле ответа подзапроса |
| `limit_except` | `location` | методы и блок | отдельная политика для методов |

Первое совпадение `allow`/`deny` решает. Нет совпадения — пуск.

`auth_basic_user_file` принимает `{SHA}`, `{SSHA}`, `$apr1$` и bcrypt `$2a$`/`$2b$`/`$2y$`. `{PLAIN}` отвергается. Файл читается не дальше 1 МиБ.

Внутри `limit_except` допустимы только `allow`, `deny`, `auth_basic` и `auth_basic_user_file`. GET включает HEAD.

## Real IP и PROXY

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `set_real_ip_from` | `http`, `server`, `location`, `stream`, `mail` | адрес или сеть | доверенный сосед |
| `real_ip_header` | `http`, `server`, `location` | имя заголовка | источник адреса; по умолчанию `X-Real-IP` |
| `real_ip_recursive` | `http`, `server`, `location` | `on` \| `off` | пройти доверенные адреса в `X-Forwarded-For` |
| `proxy_protocol` | `http`, `server`, `location` | `on` \| `off` | взять адрес из PROXY |

`listen ... proxy_protocol` включает приём PROXY на сокете. В `mail` `real_ip_header` не принимается.

## Лимиты

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `limit_conn_zone` | `http`, `stream` | шаблон и `zone=имя:размер` | зона соединений |
| `limit_conn` | `http`, `server`, `location`, `stream` | имя зоны и число | потолок соединений ключа |
| `limit_conn_status` | `http`, `server`, `location` | код `400..599` | статус отказа |
| `limit_conn_dry_run` | `http`, `server`, `location` | `on` \| `off` | считать без отказа |
| `limit_conn_log_level` | `http`, `server`, `location` | `info` \| `notice` \| `warn` \| `error` | уровень журнала |
| `limit_req_zone` | `http` | шаблон, `zone=имя:размер` и `rate=...` | зона частоты |
| `limit_req` | `http`, `server`, `location` | `zone=имя`, необязательные `burst=`, `nodelay`, `delay=` | лимит частоты; `nodelay` и `delay=` вместе не принимаются |
| `limit_req_status` | `http`, `server`, `location` | код `400..599` | статус отказа |
| `limit_req_dry_run` | `http`, `server`, `location` | `on` \| `off` | считать без отказа |
| `limit_req_log_level` | `http`, `server`, `location` | `info` \| `notice` \| `warn` \| `error` | уровень журнала |

Пустой ключ пропускается. Разных ключей в зоне не больше 100 000. Несколько зон `limit_req` ждут максимум задержки, не сумму.
