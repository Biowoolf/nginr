# Конфиг

**План:** [этапы 1 и 3б](../../plan.md)
**Тесты:** `src/config/`, `src/nginx_conf.rs`, `cargo test`

## Назначение

Читает файл nginx и собирает `Config`. Незнакомая директива, битый файл, цикл `include` и значение вне потолка не дают процессу стартовать.

`load` принимает только текст nginx. `parse` оставлен для старых модульных проверок на TOML.

Каталог разбит на `mod`/`model`/`logs`/`legacy`/`tests`; прежние пути `crate::config::*` реэкспортированы. Nginx-парсер по-прежнему в `src/nginx_conf.rs` и подключается через `#[path = "../nginx_conf.rs"] mod nginx_conf` в `config/mod.rs`.

## Контракты

- Вход: путь к файлу. `include` режется относительно каталога этого файла.
- Выход: `Config` с адресами, лимитами, сайтами, TLS, заданиями ACME, зонами доступа, переменными и отдельными блоками `stream` и `mail`, если они есть.
- Ошибка: `ConfigError` на stderr у процесса, код выхода 1.

PROXY-04: модель `ProxyBuffers` (в `proxy/buffer.rs`) хранит buffering/request_buffering, buffer_size/buffers/buffer_unit_size, busy_buffers_size, max_temp_file_size/temp_file_write_size, temp_path/temp_levels; parser HTTP/сервер/location проверяет merge-инварианты (buffers≥2, temp_write≥size, max_temp 0 или ≥size, busy ≥size и ≤(n−1)*size).

Обязательные потолки, если директива задана: соединения до 1 048 576, заголовок от 1 КиБ до 1 МиБ, тело от 1 байта до 1 ГиБ, таймаут от 1 секунды до 10 минут. Нет директивы — берётся значение nginx, если оно внутри потолка.

HTTP-CORE-01: new HttpCore in Reply model with inheritance http→server→location, defaults, validation/duplicate errors: server_tokens on|off|build; etag on|off; if_modified_since off|exact|before; absolute_redirect/port_in_redirect/server_name_in_redirect; recursive_error_pages; disable_symlinks off|on|if_not_owner [from=literal] (Windows if_not_owner rejected); merge_slashes; underscores_in_headers; ignore_invalid_headers; chunked_transfer_encoding.

VARS-01 remainder: include generic in map/geo/split_clients bodies (prefix-first main config dir, fallback including-file dir; glob/nesting/depth/cycle checks with file:line); map/geo/split_clients model in vars/{eval,runtime}.rs; map duplicate keys/default and geo conflicting/paling ranges are config errors; hostnames/volatile parameters parsed with nginx semantics.

## Зависимости

Собирает типы из доступа, прокси, TLS, ACME, переменных, gRPC и протоколов приложений. Сам сеть не слушает.

## Журнал

Ошибки разбора возвращаются вызывающему. Секреты из файла в сообщение не копируются.
