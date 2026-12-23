# Переменные

Руководство: [user.md](../user.md). Директивы: [directives/vars.md](../directives/vars.md). Функции переменных: [architecture.md](../architecture.md).

## Назначение

Раскрывает `$имя` и `${имя}` в момент запроса. Результат — данные. Он не читается снова как конфигурация.

## Поведение

Неизвестное имя в директиве, которая раскрывает переменные, — ошибка запуска.

`set`, `map`, `geo`, `split_clients`, `rewrite`, `return` и `add_header` раскрывают разрешённые переменные. `$` не подставляется в `root`, `alias`, пути сертификатов и статический `proxy_pass`.

`rewrite` меняет URI. `?` в замене задаёт новую строку запроса, завершающий `?` её удаляет. `last` перезапускает поиск `location`, `break` остаётся в текущем. Внутренних переходов не больше 10.

`if` принимает `=`, `!=`, `~`, `~*`, `!~`, `!~*` , истинность и проверки `-f`, `-d`, `-e`, `-x`. В теле допустимы `set`, `rewrite`, `return` и `break`.

`map` выбирает значение по точному ключу, маске `hostnames` или регулярному выражению. `geo` выбирает по адресу. В HTTP `geo proxy` берёт клиента из `X-Forwarded-For`, если исходный адрес доверенный; `proxy_recursive` идёт по цепочке. `delete` снимает ранее заданную сеть. `split_clients` делит ключ по долям. `volatile` пересчитывает значение при каждом использовании.

В шаблонах доступны `$uri`, `$host`, `$remote_addr`, `$request`, `$status`, `$document_root`, `$request_filename`, `$hostname`, `$pid`, `$uid_got`, `$uid_set` и другие переменные запроса. `$http_*` читает заголовок; `-` и `_` в имени считаются одинаковыми. `$proxy_protocol_addr` и соседние переменные доступны, если разобран PROXY. HTTP GeoIP отдаёт код и имя страны, поля города и `$geoip_org`.

Для FastCGI есть `$fastcgi_script_name`, `$fastcgi_path_info`, `$query_string`, `$request_scheme`, `$server_protocol` и `$realpath_root`. `$nginx_version` равен версии `nginr`.

В потоке доступны `$remote_addr`, `$remote_port`, `$server_addr`, `$server_port`, `$server_name` и `$ssl_preread_server_name`. HTTP-переменные в шаблонах потока не принимаются.

`$otel_trace_id`, `$otel_span_id`, `$otel_parent_id` и `$otel_parent_sampled` появляются, когда включён контекст OpenTelemetry.

Поле JSON из тела запроса не читается.

## Журнал

`rewrite_log` пишет перепись URI на уровне debug.
