# PHP-FPM smoke harness

Этот каталог — воспроизводимый тестовый стенд и набор конфигов для проверки реального PHP-FPM с `nginr`. Авторитетная сводка результатов, рабочие и проблемные stock-конфиги, критичный raw-source дефект ROUTE-03 и безопасные обходы — в [docs/php-fpm-status.md](../../docs/php-fpm-status.md). **Типовой stock `index index.php` + `try_files` сейчас не считать рабочим: возможна отдача исходника PHP.**

Запуск автоматического безопасного TCP-smoke из корня репозитория (Docker Desktop, Linux containers):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\php_fpm\smoke.ps1
```

Скрипт по умолчанию использует `nginr-bench:iter33` и `php:8.3-fpm`, порт `18090`; переопределение — параметрами `-NginrImage`, `-PhpImage`, `-Port`; `-Keep` оставляет контейнеры. Он проверяет только заведомо рабочий путь. Проблемные stock-пробы и workaround-конфиги лежат в `tests/php_fpm/conf/`, описание — в [docs/php-fpm-status.md](../../docs/php-fpm-status.md).
