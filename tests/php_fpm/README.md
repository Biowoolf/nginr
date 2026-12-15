# PHP-FPM smoke harness

Этот каталог — воспроизводимый тестовый стенд и набор конфигов для проверки реального PHP-FPM с `nginr`. Авторитетная сводка результатов, рабочие и проблемные stock-конфиги, **ROUTE-03 (исправлен на свежем образе)** и оставшиеся блокеры — в [docs/php-fpm-status.md](../../docs/php-fpm-status.md).

Исправление ROUTE-03 в исходниках реализует `try_files`/`index` как внутренние redirect'ы: `index.php` в типовом `location /` больше не отдаётся статикой, а уходит в PHP-location. В smoke добавлены `static-index.conf`, `front-controller-plain.conf` и `front-controller-args.conf` (проверяются `PHP_OK`, отсутствие `<?php`, статика, query string и POST через fallback). Для проверки нужен образ, собранный из текущего дерева (`-NginrImage`); старый `nginr-bench:iter33` содержит прежний дефект. Результат реального прогона фиксируется в [docs/php-fpm-status.md](../../docs/php-fpm-status.md).

Запуск автоматического безопасного TCP-smoke из корня репозитория (Docker Desktop, Linux containers):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\php_fpm\smoke.ps1
```

Скрипт по умолчанию использует `nginr-bench:iter33` и `php:8.3-fpm`, порт `18090`; для ROUTE-03 передайте свежий образ: `-NginrImage nginr-bench:php-route03`. Переопределение образа PHP/порта — `-PhpImage`, `-Port`; `-Keep` оставляет контейнеры. Кроме безопасного `safe-tcp.conf` скрипт по очереди поднимает `static-index.conf`, `front-controller-plain.conf`, `front-controller-args.conf` и проверяет отсутствие исходника `<?php`, `PHP_OK`, статику, query string и POST через `try_files` fallback. Workaround-конфиги лежат в `tests/php_fpm/conf/`, описание — в [docs/php-fpm-status.md](../../docs/php-fpm-status.md).
