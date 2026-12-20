# nginr

Сервер на Rust с поведением открытого nginx. Это не перенос кода nginx. HTTP, TLS и HTTP/2 берутся из библиотек. Своими остаются конфиг, маршруты, прокси, лимиты и проверки путей. Открытый набор этапов 1–18 реализован; оптимизации итераций 1–8 и финальный release `nginr-bench:iter54` описаны в [журнале оптимизаций](optimization-log.md). Трассировка критичных операций TRACE-001 реализована; полное покрытие открытого nginx не заявлено — см. [NGINX gap plan](nginx-gap-plan.md).

Две части описания продукта. [Руководство](user.md) — как запустить и какой конфиг уже работает. [Техническое описание](architecture.md) — схемы запуска, запроса и разбора, модули и функции.

Контекст для следующего этапа и для субагента: [context.md](context.md). Его читают перед кодом и обновляют в конце этапа. [TRACE-001: трассировка критичных операций](tracing-task.md) реализована; там описаны env, фактические спаны и ограничения.

## Содержание

1. [Руководство](user.md) — запуск, конфиг, что уже отвечает
2. [Техническое описание](architecture.md) — схемы, модули, функции
3. [Модули](components/_index.md) — страница поведения каждого модуля
4. [Контекст работы](context.md) — что уже есть, какие правила, как проверить
5. [Карта вшивки](wiring.md) — куда добавлять соседнюю директиву
6. [Очередь этапов](../plan.md) — что сделано и что дальше; этап 18 выполнен, Plus не начат
7. [Журнал оптимизаций](optimization-log.md) — итерации 1–8 (и последующие): замеры, изменения, ограничения
8. [Трассировка критичных операций (TRACE-001)](tracing-task.md) — реализовано: env, спаны, OTLP/HTTP JSON/protobuf, OTLP/gRPC и ограничения
9. [Входящие требования](changelog/incoming.md)
10. [Участие в разработке](../CONTRIBUTING.md) и [политика безопасности](../SECURITY.md)
11. [Отчёт о проверках безопасности](security-report.md) — cargo audit, Semgrep, unsafe, ночной smoke
12. [Каталог директив](../README.md) — снимок документации nginx, не описание сервера
13. [NGINX gap plan](nginx-gap-plan.md) — что ещё не реализовано из открытого nginx, приоритеты и следующий спринт
14. [TLS compatibility ADR: P0-05/P0-06](nginx-tls-compat-plan.md) — P0-05 и P0-06 реализованы для поддержанных директив
15. [Карта кода src](code-layout.md) — фактическая раскладка модулей и каталогов, правила и кандидаты на декомпозицию
16. [Операционная доска backlog](completion-board.md) — 7 открытых пакетов, 81 закрытый, 10 `[!]`; срез 2026-12-20, волны, владельцы и DoD
17. [План распространения и упаковки](distribution-plan.md) — deb/rpm, архивы Linux, OCI, подписи и релизный CI; Windows и macOS отложены
17a. [Политика выпуска](release-policy.md) — SemVer, теги `vX.Y.Z` и `vX.Y.Z-rc.N`, ревизия пакета и security rebuild
18. [Справочные man-страницы](man/nginr.8) — `nginr(8)` CLI и `nginr(5)` формат конфигурации
19. [Сборка пакетов nginr (deb/rpm/tar.gz/zip)](../packaging/README.md) — шаблоны, tooling, SBOM/checksums, release verification, sign-скрипты, tar/zip tooling и границы D1/D3 (частично)
20. [OCI-образ nginr](../packaging/oci/README.md) — Dockerfile.release, compose, build-скрипты и границы D2 (частично)
21. [COMPAT-01: stock-конфиги и fail-closed gate](../tests/compat/README.md) — 6 принятых/12 отвергнутых шаблонов, 183 строки/102 имени
22. [Детерминированные архивы tar.gz/zip](../packaging/tar/README.md) — `scripts/build-archives.py`, раскладка, проверки и границы D1/D3
22a. [Локальные apt/rpm репозитории](../packaging/repo/README.md) — сборка, подпись внешним ключом и локальная проверка PKG-D4; D4 не принят
23. [PHP-FPM: фактическая проверка совместимости](php-fpm-status.md) — реальный PHP 8.3.37, **ROUTE-03 исправлен; P1-блокеры (stock `fastcgi_params`, include, Unix, direct hostname) исправлены — SMOKE OK 71 PASS**; типовой PHP работает TCP+Unix, остаются только P2/особые ограничения; [harness tests/php_fpm/README.md](../tests/php_fpm/README.md)
24. [TRACE-PERF-01: методология и отчёт](trace-perf-report.md) — тихий JSON и protobuf A/B 5×30 с, soak JSON/protobuf/queue256, heap-профиль, `malloc_trim` и ряд RSS каждые 30 с выполнены 2026-12-20; defaults не менялись; JSON бюджет p95 не доказан; задача open
25. [P2-04: оставшиеся mail-контракты — M1–M8](p2-04-remaining-contracts.md) — декомпозиция realip/XCLIENT/auth methods/backend-диалога; mail resolver P2-04i уже реализован отдельно, документ — планирование оставшегося объёма
26. [P2-06: остаточный контракт OTel (`ngx_otel_module`)](p2-06-otel-contract.md) — семь директив, `$otel_trace_id`/`$otel_span_id`/`$otel_parent_id`/`$otel_parent_sampled`, head sampling, OTLP/gRPC; `P2-06` закрыт
27. [P2/CACHE-04: контракт cache manager и loader](p2-cache04-manager-contract.md) — 7 параметров `proxy_cache_path`, фоновые loader/manager и `min_free` реализованы; CACHE-04 `[x]`, план и known non-goals сохранены
28. [Очередь оставшихся компонентов](remaining-components-plan.md) — волны после `split_clients` и SSI `&&`/`||`: что довести, что внедрять следом, что не брать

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

Из каталога проекта `K:\PROJECTS\NGINR`:

```
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo run -- config.example.conf
```

`load()` читает только текст nginx. `config.example.toml` этим путём не запускается. В PowerShell нет `&&`: команды разделяют `; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }`.

Python-тесты стенда запускаются без Docker и серверов: `python -m unittest scripts.test_compare_backends scripts.test_locust_common`. Trace-perf harness: `python -m unittest scripts.test_trace_perf` (18 tests, без нагрузки); release-tools — 28.

## Ссылки

- Очередь и критерии готовности: [plan.md](../plan.md)
- Итоги оптимизаций: [optimization-log.md](optimization-log.md)
- История изменений: [CHANGELOG.md](../CHANGELOG.md)
- Трассировка TRACE-001: [tracing-task.md](tracing-task.md)
- Как участвовать и обязательные проверки: [CONTRIBUTING.md](../CONTRIBUTING.md)
- Как сообщить об уязвимости: [SECURITY.md](../SECURITY.md)
- Что не переносим: [dropped.md](../dropped.md)
- Модули nginx по разделам: [modules.md](../modules.md)
