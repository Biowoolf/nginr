//! Централизованная политика атрибутов спанов.
//!
//! Ключи атрибутов обязаны быть статическими низкокардинальными именами из
//! [`ALLOWED_ATTRIBUTE_KEYS`]. Всё остальное — неизвестные ключи, имена
//! заголовков/полей запроса (`authorization`, `cookie`, `set-cookie`, `token`,
//! `secret`, `password`, `api_key`, `query`, `args`, `userinfo`, ...) и любые
//! будущие имена — отбрасывается в [`Span`](super::Span) до записи в
//! `SpanData` и повторно фильтруется OTLP-кодировщиком. Динамических ключей
//! в инструментаторах нет; если они появятся, для них нужна отдельная явная
//! политика, а не пропуск произвольных строк.
//!
//! Строковые значения тоже не считаются автоматически безопасными: даже для
//! разрешённого ключа значение с управляющими символами, сырым query/fragment
//! (`?`/`#`), URL userinfo или очевидным Authorization/Cookie/credential
//! паттерном не экспортируется. Значения не логируются, не обрезаются и не
//! заменяются на «redacted»: небезопасный атрибут отбрасывается целиком.
//! Фильтр значений — defense-in-depth, а не классификатор произвольных
//! секретов: не передавайте секреты в path/имена хостов/зон и другие
//! разрешённые строковые атрибуты.
//!
//! Список ниже проверяется тестом `attribute_allowlist_covers_all_emitters`:
//! он сканирует литералы ключей в `src/**` (кроме тестовых файлов) и падает,
//! если новый инструментатор забыл добавить ключ в allowlist. Тесты должны
//! использовать только разрешённые ключи; произвольные имена проверяются
//! через публичный [`is_allowed_attribute`].

use super::model::{Attribute, AttributeValue};

/// Единственные допустимые ключи атрибутов спанов.
///
/// Список отсортирован лексикографически (для `binary_search`) и содержит
/// только фактические ключи инструментаторов. `request_id` добавляет
/// root-спан; `http.status_code` — историческое имя, которое по-прежнему
/// понимает tail-сэмплирование и OTLP status. Канонические `outcome` и
/// `duration_ms` добавляет только OTLP-кодировщик — через `Span::set_*` они не
/// принимаются.
pub const ALLOWED_ATTRIBUTE_KEYS: &[&str] = &[
    "access.satisfy",
    "acme.found",
    "acme.phase",
    "acquired",
    "allowed",
    "alpn",
    "app.connect_timeout_ms",
    "app.kind",
    "app.read_timeout_ms",
    "app.send_timeout_ms",
    "attempt",
    "background",
    "body_len",
    "body_len_in",
    "body_len_out",
    "buffered",
    "bytes",
    "bytes_in",
    "bytes_out",
    "bytes_read",
    "bytes_rx",
    "bytes_sent",
    "bytes_tx",
    "cache_zone",
    "client.addr",
    "client.address",
    "content.encoding",
    "datagram.count",
    "decision",
    "delayed",
    "directives",
    "domain",
    "domains",
    "error",
    "error.kind",
    "excess",
    "file.size",
    "found",
    "grpc.status",
    "gzip.body_wrapped",
    "gzip.bytes_in",
    "gzip.bytes_out",
    "gzip.choice",
    "gzip.enabled",
    "gzip.level",
    "gzip.original_len",
    "gzip.reason",
    "gzip.vary",
    "head",
    "http.request.method",
    "http.response.body.size",
    "http.response.status_code",
    "http.status_code",
    "in_bytes",
    "includes",
    "limit.active",
    "limit.burst",
    "limit.declared",
    "limit.dry_run",
    "limit.key_kind",
    "limit.max",
    "limit.max_body",
    "limit.max_field",
    "limit.max_header",
    "limit.nodelay",
    "limit.rate",
    "limit.reason",
    "limit.zones",
    "local.addr",
    "misses",
    "mtls",
    "network",
    "network.protocol.version",
    "occurrences",
    "once",
    "operation",
    "out_bytes",
    "params_count",
    "phase",
    "pool_generation",
    "protocol",
    "range.end",
    "range.start",
    "reason",
    "replacements",
    "request.bytes",
    "request_id",
    "response.bytes",
    "response.status_code",
    "reused_connection",
    "rewrite.effect",
    "rewrite.hop",
    "rewrite.rules",
    "rewrite.scope",
    "scan_ssi",
    "scan_sub",
    "server.address",
    "server_name",
    "side",
    "site.default",
    "site.found",
    "sni",
    "sni_found",
    "starttls",
    "static.found",
    "status",
    "streamed",
    "stylesheet_bytes",
    "tls",
    "upstream",
    "upstream.addrs_count",
    "upstream.peer",
    "upstream.peer.index",
    "url.path",
    "url.scheme",
    "verify",
    "version",
    "wait_ms",
    "want_add",
    "want_charset",
    "want_ssi",
    "want_sub",
];

/// Разрешён ли ключ атрибута к записи в спан и экспорту в OTLP.
///
/// Проверка точная и регистрозависимая для значения из allowlist; отдельно
/// отклоняются чувствительные имена в любом регистре и с `-`/`.`/`_` в
/// качестве разделителей. Это защищает от случайного добавления
/// `Authorization`/`Cookie`/`token`-подобного ключа в allowlist в будущем.
pub fn is_allowed_attribute(key: &str) -> bool {
    ALLOWED_ATTRIBUTE_KEYS.binary_search(&key).is_ok() && !is_sensitive_attribute_name(key)
}

/// Имя ключа похоже на заголовок/поле с учётными данными или сырым запросом.
///
/// Нужно только как дополнительная защита и для тестов: сам allowlist уже не
/// содержит таких имён. Нормализуем регистр и разделители, затем проверяем
/// смысловые токены; `limit.key_kind` не является ложным срабатыванием, потому
/// что голый `key` запрещённым токеном не считается.
pub(crate) fn is_sensitive_attribute_name(key: &str) -> bool {
    const SENSITIVE_TOKENS: &[&str] = &[
        "authorization",
        "auth",
        "cookie",
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "apikey",
        "accesskey",
        "privatekey",
        "credential",
        "userinfo",
        "query",
        "args",
        "jwt",
        "bearer",
        "session",
    ];
    let normalized: String = key
        .chars()
        .map(|ch| match ch {
            '.' | '-' => '_',
            other => other.to_ascii_lowercase(),
        })
        .collect();
    normalized
        .split('_')
        .filter(|token| !token.is_empty())
        .any(|token| {
            SENSITIVE_TOKENS
                .iter()
                .any(|sensitive| token.contains(sensitive))
        })
        || normalized.contains("api_key")
        || normalized.contains("access_key")
        || normalized.contains("private_key")
}

/// Безопасно ли строковое значение для экспорта в атрибуте.
///
/// Проверка консервативная и не пытается угадать произвольный секрет:
/// отклоняются управляющие символы (включая переводы строк), сырой query или
/// fragment, URL userinfo (`scheme://user:pass@host`, `//user@host`) и
/// очевидные дампы Authorization/Cookie/паролей. Обычные значения разрешённых
/// ключей (IP/порт, имена, статические коды, числовые строки) проходят.
pub(crate) fn string_value_is_safe(value: &str) -> bool {
    if value.chars().any(is_disallowed_value_char) {
        return false;
    }
    if value.contains('?') || value.contains('#') {
        return false;
    }
    if contains_url_userinfo(value) || contains_credential_marker(value) {
        return false;
    }
    true
}

fn is_disallowed_value_char(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')
}

fn contains_url_userinfo(value: &str) -> bool {
    let mut rest = value;
    while let Some(index) = rest.find("://") {
        let after_scheme = &rest[index + 3..];
        let end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        if after_scheme[..end].contains('@') {
            return true;
        }
        rest = &after_scheme[end..];
    }
    if let Some(after_slashes) = value.strip_prefix("//") {
        let end = after_slashes
            .find(['/', '?', '#'])
            .unwrap_or(after_slashes.len());
        if after_slashes[..end].contains('@') {
            return true;
        }
    }
    false
}

fn contains_credential_marker(value: &str) -> bool {
    const MARKERS: &[&str] = &[
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "set-cookie:",
        "bearer ",
        "basic ",
        "digest ",
        "token ",
        "password ",
        "secret ",
        "x-api-key:",
        "api_key=",
        "api-key=",
        "apikey=",
        "access_token=",
        "refresh_token=",
        "password=",
        "passwd=",
        "pwd=",
        "secret=",
        "token=",
        "client_secret=",
        "-----begin ",
    ];
    let lower = value.to_ascii_lowercase();
    MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Атрибут можно записать и экспортировать: ключ разрешён, значение (если
/// строковое) прошло проверку. Канонические поля OTLP сюда не входят.
pub(crate) fn is_exportable_attribute(attribute: &Attribute) -> bool {
    is_allowed_attribute(attribute.key)
        && match &attribute.value {
            AttributeValue::Str(text) => string_value_is_safe(text),
            AttributeValue::Int(_) | AttributeValue::Bool(_) => true,
        }
}

/// Централизованная точка создания строкового атрибута для `Span::set_str`.
pub(super) fn attr_str(key: &'static str, value: impl Into<String>) -> Option<Attribute> {
    if !is_allowed_attribute(key) {
        return None;
    }
    let value = value.into();
    string_value_is_safe(&value).then_some(Attribute {
        key,
        value: AttributeValue::Str(value),
    })
}

/// Централизованная точка создания целочисленного атрибута для `Span::set_i64`.
pub(super) fn attr_i64(key: &'static str, value: i64) -> Option<Attribute> {
    is_allowed_attribute(key).then_some(Attribute {
        key,
        value: AttributeValue::Int(value),
    })
}

/// Централизованная точка создания булева атрибута для `Span::set_bool`.
pub(super) fn attr_bool(key: &'static str, value: bool) -> Option<Attribute> {
    is_allowed_attribute(key).then_some(Attribute {
        key,
        value: AttributeValue::Bool(value),
    })
}
