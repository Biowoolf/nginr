//! Кука `userid` (`userid`, `userid_name`, `userid_path`, ...).

use ring::rand::{SecureRandom, SystemRandom};

use super::secure_link::base64url;
use super::{Userid, UseridExpiry, UseridMode};

/// `None` — куку не ставить: выключено, режим log или она уже пришла.
pub fn userid_cookie(userid: &Userid, https: bool, cookie_header: Option<&str>) -> Option<String> {
    if userid.mode != UseridMode::On {
        return None;
    }
    if cookie_has(cookie_header, &userid.name) {
        return None;
    }
    let mut bytes = [0u8; 16];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return None;
    }
    let value = base64url(&bytes);
    let mut cookie = format!("{}={}; Path={}; HttpOnly", userid.name, value, userid.path);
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
    if https {
        cookie.push_str("; Secure");
    }
    Some(cookie)
}

fn cookie_has(header: Option<&str>, name: &str) -> bool {
    let Some(header) = header else {
        return false;
    };
    header.split(';').any(|part| {
        let (key, _) = part.trim().split_once('=').unwrap_or((part.trim(), ""));
        key == name
    })
}
