# Переменные

Справочник: [directives/README.md](README.md). Поведение: [components/vars.md](../components/vars.md).

| Директива | Контекст | Параметры | Смысл |
|---|---|---|---|
| `set` | `http`, `server`, `location`, `if`, `stream` | `$имя` и значение | своя переменная |
| `map` | `http`, `stream` | источник, результат и блок | выбор по ключу |
| `geo` | `http`, `stream` | необязательный адрес, результат и блок | выбор по адресу |
| `split_clients` | `http`, `stream` | ключ, результат и блок долей | устойчивое деление |
| `if` | `server`, `location` | условие и блок | условные `set`, `rewrite`, `return`, `break` |
| `rewrite` | `server`, `location`, `if` | regex, замена и необязательный флаг | перепись URI |
| `break` | `server`, `location`, `if` | нет | остановить rewrite |
| `rewrite_log` | `http`, `server`, `location` | `on` \| `off` | писать перепись на уровне debug |

## `map`

В блоке: точный ключ, маска при `hostnames`, регулярное выражение `~` / `~*`, `default`, `include`, `volatile`. `hostnames` включает маски имён.

## `geo`

В блоке: адрес или сеть, `default`, `include`, `ranges`, `volatile`, `delete`. В `http` ещё `proxy` и `proxy_recursive`: если исходный адрес доверенный, клиент берётся из `X-Forwarded-For`. В `stream` `proxy` и `proxy_recursive` не принимаются. `delete` снимает ранее заданную сеть или диапазон; отсутствующая сеть — ошибка.

## `split_clients`

Строки вида `доля значение` и `* значение`. Сумма долей проверяется при разборе.

## `if`

Условия: `=`, `!=`, `~`, `~*`, `!~`, `!~*`, истинность переменной, `-f`, `-d`, `-e`, `-x`. Другие директивы в теле не принимаются. В условии доступны `$hostname` и `$pid`.

## `rewrite`

Флаги: `last`, `break`, `redirect`, `permanent`. `?` в замене задаёт новую строку запроса, завершающий `?` её удаляет. Внутренних переходов не больше 10.

## Шаблоны

В шаблонах доступны `$uri`, `$host`, `$remote_addr`, `$request`, `$status`, `$hostname`, `$pid`, `$uid_got`, `$uid_set` и другие переменные запроса. HTTP GeoIP отдаёт `$geoip_country_code`, `$geoip_country_code3`, `$geoip_country_name`, `$geoip_city`, `$geoip_org` и поля города. Неизвестное имя — ошибка запуска. `$` не подставляется в `root`, `alias`, пути сертификатов и статический `proxy_pass`.

В потоке доступны `$remote_addr`, `$remote_port`, `$server_addr`, `$server_port`, `$server_name`, `$ssl_preread_server_name`, `$hostname`, `$pid` и `$geoip_org`. HTTP-переменные в шаблонах потока не принимаются.
