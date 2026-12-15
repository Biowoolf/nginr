//! `secure_link`/`secure_link_md5`: MD5-токен в base64url и разбор URI.

/// URI `/<base64url-md5>/<path>`. Путь в сумме — с ведущим слэшем, затем секрет.
pub fn unlock_uri(uri: &str, secret: &str) -> Result<String, ()> {
    let rest = uri.strip_prefix('/').ok_or(())?;
    let (hash, tail) = rest.split_once('/').ok_or(())?;
    if hash.is_empty() || tail.contains('\0') {
        return Err(());
    }
    let path = format!("/{tail}");
    if hash != link_token(&path, secret) {
        return Err(());
    }
    Ok(path)
}

pub(crate) fn link_token(path: &str, secret: &str) -> String {
    use md5::{Digest, Md5};
    // secure_link в nginx определён как MD5, это не хранение пароля.
    let mut hasher = Md5::new(); // nosemgrep: rust.lang.security.insecure-hashes.insecure-hashes
    hasher.update(path.as_bytes());
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    base64url(digest.as_slice())
}

pub(crate) fn md5_digest(data: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new(); // nosemgrep: rust.lang.security.insecure-hashes.insecure-hashes
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(digest.as_slice());
    out
}

/// MD5 в base64url без дополнения — формат `secure_link`.
#[cfg(test)]
pub(crate) fn md5_base64url(data: &[u8]) -> String {
    base64url(&md5_digest(data))
}

/// Строгий base64url: только `A-Z a-z 0-9 - _` и необязательный `=` в конце.
pub(crate) fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut end = bytes.len();
    let mut padding = 0usize;
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
        padding += 1;
    }
    if padding > 2 || bytes[..end].contains(&b'=') || end % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(end * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in &bytes[..end] {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
        buffer &= (1 << bits) - 1;
    }
    Some(out)
}

pub(crate) fn base64url(data: &[u8]) -> String {
    const TAB: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= data.len() {
        let n =
            ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8) | data[index + 2] as u32;
        out.push(TAB[((n >> 18) & 63) as usize] as char);
        out.push(TAB[((n >> 12) & 63) as usize] as char);
        out.push(TAB[((n >> 6) & 63) as usize] as char);
        out.push(TAB[(n & 63) as usize] as char);
        index += 3;
    }
    if index < data.len() {
        let left = data.len() - index;
        let mut n = (data[index] as u32) << 16;
        if left == 2 {
            n |= (data[index + 1] as u32) << 8;
        }
        out.push(TAB[((n >> 18) & 63) as usize] as char);
        out.push(TAB[((n >> 12) & 63) as usize] as char);
        if left == 2 {
            out.push(TAB[((n >> 6) & 63) as usize] as char);
        }
    }
    out
}
