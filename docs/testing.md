# Тесты

Руководство по запуску: [user.md](user.md). Обязательные проверки перед отправкой: [CONTRIBUTING.md](../CONTRIBUTING.md).

## Слои

| Слой | Где | Когда |
|---|---|---|
| Модульные и интеграционные | `cargo test --locked` | каждый PR, `main`, ветка разработки |
| Совместимость конфигов | `cargo test --test compat` | вместе с `cargo test` |
| Покрытие строк | `.github/workflows/coverage.yml` | `main`, `external-tests`, PR, ручной запуск |
| Внешний стенд | `scripts/external_stand.py` | ветка `external-tests`, PR, ручной запуск и тег |
| PHP-FPM | `tests/php_fpm/smoke.py` | та же ветка, PR и ручной запуск |
| Установка пакета | `scripts/package_smoke.py` | та же ветка, PR и ручной запуск |
| GitHub Pages стенда | `.github/workflows/pages-stand.yml` | ветка `external-tests`, PR без публикации, ручной запуск в том числе на `main` |
| Ночной smoke | `.github/workflows/nightly-bench.yml` | расписание и ручной запуск |

Покрытие измеряет `cargo llvm-cov`. Порог пока не валит CI. Бейдж покрытия читает `https://biowoolf.github.io/nginr/coverage.json`, бейдж стенда — `https://biowoolf.github.io/nginr/stand.json`. Графики и страницы: [покрытие](https://biowoolf.github.io/nginr/coverage/) и [сравнение](https://biowoolf.github.io/nginr/bench/). Те же ссылки и графики стоят в корневом README.

## Внешний стенд

Стенд поднимает Docker-контейнеры и гоняет одинаковые запросы к участникам.

Участники:

- `nginr` из текущего дерева;
- nginx, образ из [`configs/compare/peers.json`](../configs/compare/peers.json);
- Caddy на сценариях `http`, `tls`, `proxy`, `lb`, `lb_iphash`, `lb_weight`, `lb_least`, `h2` и `h3`;
- HAProxy на сценариях `lb`, `lb_iphash`, `lb_weight`, `lb_least` и `stream`.

Linux-стенд гоняет тот же набор, что и `scripts/compare.ps1`: `http`, `reply`, `proxy`, `proxy_pooled`, `grpc`, `apps`, `tls`, `access`, `vars`, `extra`, `acme`, `stream`, `mail`. К нему добавлены `lb`, `lb_iphash`, `lb_weight`, `lb_least`, `reload`, `h2` и `h3`. На теге stream и mail дополнительно дают нагрузку.

Нагрузка `h2` и `h3` держит соединение на каждого пользователя и на одном соединении открывает несколько потоков. Проверка ответа по-прежнему делает один запрос на новом соединении.

Сценарий `lb` поднимает два именованных апстрима `a` и `b`. Проверка: оба узла получают трафик, после остановки `a` отвечает только `b`. Отдельно проверяются `ip_hash`, веса `1:3` и `least_conn`. Сценарий `reload` держит keep-alive, новое соединение видит новый конфиг, битый файл оставляет старую дверь.

На ветке `external-tests` workflow Pages stand заново измеряет покрытие, гоняет стенд с нагрузкой и выкладывает документацию, `coverage.json`, `stand.json`, `coverage/` и `bench/` рядом с apt/rpm. Тот же прогон можно запустить вручную на `main`. Pull request собирает то же дерево без публикации и без окна нагрузки. Каталоги apt/rpm скачиваются по `Release` и `repomd.xml`, потому что страница пакетов не ссылается на эти файлы. Корень сайта: [документация](https://biowoolf.github.io/nginr/). Пакеты: [packages](https://biowoolf.github.io/nginr/packages/). Живые бейджи и графики: [покрытие](https://biowoolf.github.io/nginr/coverage/) и [сравнение](https://biowoolf.github.io/nginr/bench/).

На ветке и pull request стенд по умолчанию проверяет корректность (`--mode probe`). На теге `v*` включается нагрузка: 50 пользователей, 30 секунд. Ручной запуск задаёт режим сам.

```bash
python scripts/external_stand.py --mode probe
python scripts/external_stand.py --mode all --users 50 --seconds 30
python tests/php_fpm/smoke.py
python scripts/package_smoke.py
```

PHP-FPM smoke поднимает настоящий PHP 8.3 и проверяет TCP и Unix-сокет. Установка пакета ставит собранные deb и rpm в контейнеры Ubuntu и Rocky Linux, затем читает страницу и `/healthz`.

Отчёт пишется в `tmp/external/report.json` и `tmp/external/report.md`. В репозиторий прогоны не коммитятся.

Полное локальное сравнение на Windows по-прежнему делает `scripts/compare.ps1`.

## Что стенд не публикует

Workflow внешнего стенда сам не создаёт релиз. Историю, графики и бейджи выкладывает Pages stand. Релиз забирает отчёт стенда того же тега и сохраняет `bench/`, `coverage/`, `coverage.json` и `stand.json`, чтобы каталоги apt/rpm их не затёрли: живые каталоги заменяются целиком. Каталоги apt и rpm на Pages появятся после публикации релиза.
