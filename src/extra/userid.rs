//! Кука `userid` (`userid`, `userid_name`, `userid_path`, ...).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};

use super::secure_link::base64url;
use super::{Userid, UseridExpiry, UseridMode};

tokio::task_local! {
    static UID_SET: std::sync::Mutex<String>;
    static UID_COOKIE: std::sync::Mutex<Option<String>>;
}

/// Sequencer куки версии 1, как в nginx: старт 1, шаг `0x100`.
static SEQUENCER_V1: AtomicU32 = AtomicU32::new(1);
static START_VALUE: OnceLock<u32> = OnceLock::new();

/// Выполнить обработчик с пустым `$uid_set`.
pub async fn scope_uid<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    UID_COOKIE
        .scope(
            std::sync::Mutex::new(None),
            UID_SET.scope(std::sync::Mutex::new(String::new()), fut),
        )
        .await
}

pub fn uid_got(userid: &Userid, cookie_header: Option<&str>) -> String {
    cookie_pair(cookie_header, &userid.name).unwrap_or_default()
}

pub fn uid_set() -> String {
    UID_SET
        .try_with(|value| value.lock().unwrap_or_else(|err| err.into_inner()).clone())
        .unwrap_or_default()
}

fn note_uid_set(userid: &Userid, value: &str) {
    let _ = UID_SET.try_with(|slot| {
        *slot.lock().unwrap_or_else(|err| err.into_inner()) = format!("{}={value}", userid.name);
    });
}

/// `None` — куку не ставить: выключено, режим log или она уже пришла с нужной меткой.
pub fn userid_cookie(userid: &Userid, https: bool, cookie_header: Option<&str>) -> Option<String> {
    if let Some(ready) = UID_COOKIE
        .try_with(|slot| slot.lock().unwrap_or_else(|err| err.into_inner()).clone())
        .ok()
        .flatten()
    {
        return Some(ready);
    }
    if !matches!(userid.mode, UseridMode::On | UseridMode::V1) {
        return None;
    }
    let existing = cookie_value(cookie_header, &userid.name);
    let value = if let Some(current) = existing.as_deref() {
        if userid.mark.is_none() || marked(current, userid.mark) {
            return None;
        }
        remark(current, userid.mark)?
    } else if userid.mode == UseridMode::V1 {
        encode_v1(userid, userid.mark)
    } else {
        let mut bytes = [0u8; 16];
        if SystemRandom::new().fill(&mut bytes).is_err() {
            return None;
        }
        encode_uid(&bytes, userid.mark)
    };
    note_uid_set(userid, &value);
    let mut cookie = format!("{}={}; Path={}", userid.name, value, userid.path);
    // Пока `userid_flags` не задан, сохраняется прежнее поведение: всегда HttpOnly.
    let httponly = if userid.flags.specified {
        userid.flags.httponly
    } else {
        true
    };
    if httponly {
        cookie.push_str("; HttpOnly");
    }
    if let Some(domain) = &userid.domain {
        cookie.push_str("; Domain=");
        cookie.push_str(domain);
    }
    match userid.expires {
        UseridExpiry::Off => {}
        UseridExpiry::Max => {
            cookie.push_str("; Expires=Thu, 31 Dec 2037 23:55:55 GMT");
        }
        UseridExpiry::Seconds(seconds) => {
            cookie.push_str("; Max-Age=");
            cookie.push_str(&seconds.to_string());
        }
    }
    // Заданный `secure` в nginx не ограничен HTTPS; без директивы — только HTTPS.
    let secure = if userid.flags.specified {
        userid.flags.secure
    } else {
        https
    };
    if secure {
        cookie.push_str("; Secure");
    }
    let _ = UID_COOKIE.try_with(|slot| {
        *slot.lock().unwrap_or_else(|err| err.into_inner()) = Some(cookie.clone());
    });
    Some(cookie)
}

fn encode_uid(bytes: &[u8; 16], mark: Option<char>) -> String {
    let mut value = crate::access::base64_encode(bytes);
    if let Some(mark) = mark {
        if let Some(pos) = value.find('=') {
            value.replace_range(pos..pos + 1, &mark.to_string());
        }
    } else {
        value = base64url(bytes);
    }
    value
}

/// Кука версии 1: четыре native-endian `uint32` — service, время, start value, sequencer.
fn encode_v1(userid: &Userid, mark: Option<char>) -> String {
    let service = userid.service.unwrap_or(0) as u32;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as u32)
        .unwrap_or(0);
    let seq = SEQUENCER_V1.fetch_add(0x100, Ordering::Relaxed);
    let mut bytes = [0u8; 16];
    bytes[0..4].copy_from_slice(&service.to_ne_bytes());
    bytes[4..8].copy_from_slice(&now.to_ne_bytes());
    bytes[8..12].copy_from_slice(&start_value().to_ne_bytes());
    bytes[12..16].copy_from_slice(&seq.to_ne_bytes());
    let mut value = crate::access::base64_encode(&bytes);
    if let Some(mark) = mark {
        if let Some(pos) = value.find('=') {
            value.replace_range(pos..pos + 1, &mark.to_string());
        }
    }
    value
}

fn start_value() -> u32 {
    *START_VALUE.get_or_init(|| {
        let micros = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.subsec_micros())
            .unwrap_or(0);
        ((micros / 20) << 16) | std::process::id()
    })
}

fn marked(value: &str, mark: Option<char>) -> bool {
    let Some(mark) = mark else {
        return true;
    };
    value.contains(mark)
}

fn remark(value: &str, mark: Option<char>) -> Option<String> {
    let mark = mark?;
    let mut raw = value.replace(mark, "=");
    while raw.len() % 4 != 0 {
        raw.push('=');
    }
    let bytes = crate::access::base64_decode(&raw)
        .or_else(|| super::secure_link::base64url_decode(value))?;
    if bytes.len() != 16 {
        return None;
    }
    let mut array = [0u8; 16];
    array.copy_from_slice(&bytes);
    Some(encode_uid(&array, Some(mark)))
}

fn cookie_value(header: Option<&str>, name: &str) -> Option<String> {
    let header = header?;
    header.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key == name).then(|| value.to_string())
    })
}

fn cookie_pair(header: Option<&str>, name: &str) -> Option<String> {
    cookie_value(header, name).map(|value| format!("{name}={value}"))
}
