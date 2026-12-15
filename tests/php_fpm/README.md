# PHP-FPM smoke harness

Этот каталог — воспроизводимый тестовый стенд и набор конфигов для проверки реального PHP-FPM с `nginr`. Авторитетная сводка результатов, рабочие и проблемные stock-конфиги, **ROUTE-03 (исправлен на свежем образе)** и оставшиеся блокеры — в [docs/php-fpm-status.md](../../docs/php-fpm-status.md). Исходный срез аудита в docs относится к образам `iter33`/`php-route03`; P1-совместимость ниже проверена на свежем образе `nginr-bench:php-fpm-p1` (бинарник собран из рабочего дерева, без коммита).

Исправление ROUTE-03 в исходниках реализует `try_files`/`index` как внутренние redirect'ы: `index.php` в типовом `location /` больше не отдаётся статикой, а уходит в PHP-location. В smoke добавлены `static-index.conf`, `front-controller-plain.conf` и `front-controller-args.conf` (проверяются `PHP_OK`, отсутствие `<?php`, статика, query string и POST через fallback). Для проверки нужен образ, собранный из текущего дерева (`-NginrImage`); старый `nginr-bench:iter33` содержит прежний дефект. Результат реального прогона фиксируется в [docs/php-fpm-status.md](../../docs/php-fpm-status.md).

Запуск автоматического безопасного TCP-smoke из корня репозитория (Docker Desktop, Linux containers):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\php_fpm\smoke.ps1
```

Скрипт по умолчанию использует `nginr-bench:php-fpm-p1` и `php:8.3-fpm`, порт `18090`. Образ должен содержать бинарник из рабочего дерева: пересоберите `target/release/nginr` в Linux и положите его в `/src/target/release/nginr` поверх базы `nginr-bench:iter35` (или передайте другой свежий образ через `-NginrImage`). Переопределение образа PHP/порта — `-PhpImage`, `-Port`; `-Keep` оставляет контейнеры.

`--test` выполняется для 11 конфигов: `minimal-tcp.conf`, `safe-tcp.conf`, `split-path.conf`, `static-index.conf`, `front-controller-plain.conf`, `front-controller-args.conf`, `stock-params.conf`, `stock-params-extra.conf`, `debian-12/site.conf`, `direct-host.conf`, `unix-socket.conf`. Кроме безопасного `safe-tcp.conf` скрипт по очереди поднимает `static-index.conf`, `front-controller-plain.conf`, `front-controller-args.conf` и проверяет отсутствие исходника `<?php`, `PHP_OK`, статику, query string и POST через `try_files` fallback.

P1-совместимость (проверено с реальным PHP 8.3.37, не mock):

- `stock-params-extra.conf` подключает настоящий `nginx-stable/fastcgi_params` (`$query_string`, `$server_protocol`, `$nginx_version`, `$https ... if_not_empty`) и дополнительные `fastcgi_param ... if_not_empty`, `$realpath_root`, `$request_scheme`. Smoke проверяет `SERVER_PROTOCOL=HTTP/1.1`, `REQUEST_SCHEME=http`, `SERVER_SOFTWARE=nginx/<версия пакета nginr>` (сейчас `nginx/0.1.0`), отсутствие пустого `EMPTY_IF_NOT_EMPTY` при пустом `$http_x_conditional`, отправку непустого значения, сохранение двухаргументного пустого `STATIC_EMPTY`, `REAL_ROOT`, `ALT_SCHEME` и POST. `stock-params.conf` проверяется через `--test`.
- `debian-12/site.conf` подключает `snippets/fastcgi-php.conf`; строка `include fastcgi.conf;` внутри сниппета теперь ищется относительно каталога главного конфига (`conf/debian-12/fastcgi.conf`), как в nginx. Smoke проверяет `GET /index.php?x=snippet` и параметры из `fastcgi.conf`. Запрос `/` в этом упрощённом фикстуре без `location /` пока даёт 404 (не входит в P1 include-семантику); типовые `static-index.conf`/front-controller-конфиги с `location /` проверяют `/` отдельно.
- `direct-host.conf`: `fastcgi_pass php-fpm:9000;` без upstream; имя разрешается системным resolver при загрузке конфигурации во все A/AAAA peer'ы (IPv4 первыми), ошибка резолва — ошибка конфигурации. Smoke проверяет реальный запрос.
- `unix-socket.conf`: `fastcgi_pass unix:/run/php/php-fpm.sock;`; транспорт `UnixStream` (`cfg(unix)`), на Windows конфигурация принимается `--test`, но подключение возвращает 502. Smoke проверяет GET и POST через Unix-сокет реального PHP-FPM.

Ограничения P1-набора: `fastcgi_buffering`/`invalid_header` остаются P2; Unix-сокет поддерживается только для `fastcgi_pass` (не для scgi/uwsgi/memcached и не как `server` внутри upstream), пул keepalive для Unix не ведётся (каждое соединение закрывается после ответа; TCP-пул не изменён). Workaround-конфиги лежат в `tests/php_fpm/conf/`, описание — в [docs/php-fpm-status.md](../../docs/php-fpm-status.md).
