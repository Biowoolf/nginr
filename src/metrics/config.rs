//! Переменные окружения метрик: интервал фонового снимка и настройки HTTP-эндпоинта.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Переменная окружения с интервалом снимка в миллисекундах.
pub(crate) const METRICS_INTERVAL_ENV: &str = "NGINR_METRICS_INTERVAL_MS";
/// Минимальный допустимый интервал снимка.
pub(crate) const MIN_METRICS_INTERVAL_MS: u64 = 1_000;
/// Максимальный допустимый интервал снимка.
pub(crate) const MAX_METRICS_INTERVAL_MS: u64 = 600_000;

/// Переменная окружения с адресом необязательного HTTP-эндпоинта метрик.
pub(crate) const METRICS_LISTEN_ENV: &str = "NGINR_METRICS_LISTEN";
/// Переменная окружения с необязательным bearer-токеном эндпоинта.
pub(crate) const METRICS_TOKEN_ENV: &str = "NGINR_METRICS_TOKEN";

/// Минимальная длина bearer-токена.
pub(super) const MIN_TOKEN_LEN: usize = 16;
/// Максимальная длина bearer-токена (заголовки запроса ограничены отдельно).
pub(super) const MAX_TOKEN_LEN: usize = 4096;

/// Значение `NGINR_METRICS_INTERVAL_MS` -> интервал.
///
/// `Ok(None)` означает «выключено»: переменная не задана, пустая или равна нулю.
/// Некорректное значение возвращается как ошибка; что с ней делать (записать в
/// журнал и выключить метрики), решает вызывающий.
pub(crate) fn parse_interval_ms(raw: Option<&str>) -> Result<Option<Duration>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let text = raw.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let ms = text.parse::<u64>().map_err(|_| {
        format!(
            "{METRICS_INTERVAL_ENV}={raw:?}: ожидается целое число миллисекунд в диапазоне {MIN_METRICS_INTERVAL_MS}..={MAX_METRICS_INTERVAL_MS} (0 — выключить)"
        )
    })?;
    if ms == 0 {
        return Ok(None);
    }
    if !(MIN_METRICS_INTERVAL_MS..=MAX_METRICS_INTERVAL_MS).contains(&ms) {
        return Err(format!(
            "{METRICS_INTERVAL_ENV}={ms}: интервал вне диапазона {MIN_METRICS_INTERVAL_MS}..={MAX_METRICS_INTERVAL_MS} мс (0 — выключить)"
        ));
    }
    Ok(Some(Duration::from_millis(ms)))
}

/// Читает интервал из окружения. `Ok(None)` — метрики выключены.
pub(crate) fn interval_from_env() -> Result<Option<Duration>, String> {
    match std::env::var(METRICS_INTERVAL_ENV) {
        Ok(raw) => parse_interval_ms(Some(&raw)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{METRICS_INTERVAL_ENV}: значение не является UTF-8"
        )),
    }
}

/// Проверенная конфигурация HTTP-эндпоинта метрик.
#[derive(Clone)]
pub(crate) struct EndpointConfig {
    pub(super) listen: SocketAddr,
    pub(super) token: Option<Arc<str>>,
}

impl std::fmt::Debug for EndpointConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EndpointConfig")
            .field("listen", &self.listen)
            .field("auth", &self.token.is_some())
            .finish()
    }
}

impl EndpointConfig {
    pub(crate) fn listen_addr(&self) -> SocketAddr {
        self.listen
    }

    pub(crate) fn has_token(&self) -> bool {
        self.token.is_some()
    }
}

/// Разбирает `NGINR_METRICS_LISTEN` / `NGINR_METRICS_TOKEN`.
///
/// `Ok(None)` — эндпоинт выключен (адрес не задан или пуст). Без токена
/// разрешён только loopback; не-loopback без токена — ошибка (эндпоинт не
/// стартует). Значение токена никогда не попадает в текст ошибки.
pub(crate) fn parse_endpoint(
    listen: Option<&str>,
    token: Option<&str>,
) -> Result<Option<EndpointConfig>, String> {
    let Some(listen) = listen else {
        return Ok(None);
    };
    let listen = listen.trim();
    if listen.is_empty() {
        return Ok(None);
    }
    let addr: SocketAddr = listen.parse().map_err(|_| {
        format!("{METRICS_LISTEN_ENV}={listen:?}: ожидается адрес вида 127.0.0.1:9100")
    })?;
    let token = token.map(str::trim).filter(|value| !value.is_empty());
    if let Some(token) = token {
        if token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "{METRICS_TOKEN_ENV}: токен короче {MIN_TOKEN_LEN} символов"
            ));
        }
        if token.len() > MAX_TOKEN_LEN {
            return Err(format!(
                "{METRICS_TOKEN_ENV}: токен длиннее {MAX_TOKEN_LEN} байт"
            ));
        }
        if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "{METRICS_TOKEN_ENV}: токен должен состоять из видимых ASCII-символов без пробелов"
            ));
        }
    }
    if !addr.ip().is_loopback() && token.is_none() {
        return Err(format!(
            "{METRICS_LISTEN_ENV}={addr}: без {METRICS_TOKEN_ENV} HTTP-эндпоинт метрик разрешён только на loopback-адресах"
        ));
    }
    Ok(Some(EndpointConfig {
        listen: addr,
        token: token.map(Arc::from),
    }))
}

/// Читает настройки HTTP-эндпоинта из окружения. `Ok(None)` — выключен.
pub(crate) fn endpoint_from_env() -> Result<Option<EndpointConfig>, String> {
    let listen = match std::env::var(METRICS_LISTEN_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{METRICS_LISTEN_ENV}: значение не является UTF-8"))
        }
    };
    if listen.trim().is_empty() {
        return Ok(None);
    }
    let token = match std::env::var(METRICS_TOKEN_ENV) {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(format!("{METRICS_TOKEN_ENV}: значение не является UTF-8"))
        }
    };
    parse_endpoint(Some(&listen), token.as_deref())
}
