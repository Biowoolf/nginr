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

В блоке: адрес или сеть, `default`, `include`, `ranges`, `volatile`. Параметры `proxy`, `proxy_recursive` и `delete` есть в nginx, у нас пока нет.

## `split_clients`

Строки вида `доля значение` и `* значение`. Сумма долей проверяется при разборе.

## `if`

Условия: `=`, `!=`, `~`, `~*`, `!~`, `!~*`, истинность переменной, `-f`, `-d`, `-e`, `-x`. Другие директивы в теле не принимаются. `$hostname` в условии есть в nginx, у нас пока нет.

## `rewrite`

Флаги: `last`, `break`, `redirect`, `permanent`. `?` в замене задаёт новую строку запроса, завершающий `?` её удаляет. Внутренних переходов не больше 10.

## Шаблоны

В шаблонах доступны `$uri`, `$host`, `$remote_addr`, `$request`, `$status` и другие переменные запроса. Неизвестное имя — ошибка запуска. `$` не подставляется в `root`, `alias`, пути сертификатов и статический `proxy_pass`.

В потоке доступны `$remote_addr`, `$remote_port`, `$server_addr`, `$server_port`, `$server_name` и `$ssl_preread_server_name`. HTTP-переменные в шаблонах потока не принимаются.
