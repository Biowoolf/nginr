# Обратный прокси

**План:** [этап 4](../../plan.md), [этап 10](../../plan.md)
**Тесты:** `src/proxy/`, `cargo test`

## Назначение

Передаёт запрос на `proxy_pass`: один адрес или группа `upstream`. К обычному апстриму ходит HTTP/1. Выбор сервера, повтор, кэш, зеркало и нарезка — здесь.

## Контракты

- `https://` работает для direct и `upstream`-группы (логический host/TLS-имя сохраняются); `$` в `proxy_pass` по-прежнему отвергается. `proxy_ssl_verify` по умолчанию on; поддерживаемые `proxy_ssl_*` и ограничения — в [user.md](../user.md).
- PROXY-01: `src/proxy/rewrite.rs` до кэша переписывает `Location`/`Refresh` (`proxy_redirect`) и `Domain`/`Path`/флаги в `Set-Cookie` (`proxy_cookie_domain`/`path`/`flags`); правила наследуются/переопределяются, regex без capture-replacement, значения `Set-Cookie` не логируются.
- В группе один способ выбора. Липкая кука перекрывает его, пока её сервер жив. `sticky route` и `sticky learn` не принимаются.
- Повтор на другом сервере — для GET, HEAD и OPTIONS, плюс методы из `proxy_next_upstream`, если назван `non_idempotent`.
- Обрыв соединения — 502. Таймаут — 504.
- Сокет к апстриму с `TCP_NODELAY`. Без `keepalive` он закрывается после ответа. Повторное использование — только при `keepalive` в `upstream`.
- Служебные заголовки соединения снимаются в обе стороны. На ответе 101 `Upgrade` сохраняется.
- Кэш пишет файлы с именем-хэшем в свой каталог и не растёт выше `max_size`.
- CACHE-02: `proxy_cache_lock on|off` (default off), `proxy_cache_lock_timeout`/`_age` (default 5s) — http/server/location, inheritance/override, дубли ошибка. Lock только на cold miss и запросе с правом заполнения (min_uses); bypass skip read/lock/save, no_cache не skip read/lock, но не сохраняет и отпускает на заголовках; timeout → upstream без save (MISS), запись до timeout → HIT; после age возможен takeover; RAII до заголовков/StoreBody, ошибки/отмена/обрыв освобождают; slow streaming client держит lock дольше nginx-buffered. Детали — [user.md](../user.md#proxy_cache_lock).
- Зеркало не задерживает ответ клиенту. Свой `mirror` у цели копии не выполняется.
- `slice` режет только GET и пишет куски по мере прихода. Внутренний запрос диапазона снова не режется.

## Зависимости

hyper HTTP/1, `vars` для ключа кэша, группы из конфига.

## Журнал

Тело, ключ кэша и `Set-Cookie` не пишутся.
