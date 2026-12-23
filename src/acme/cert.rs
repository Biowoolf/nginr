use super::*;

pub(super) fn install(job: &Job, cert_pem: &str, key_pem: &str) -> Result<i64, String> {
    let mut certified = tls::certified_from_pem(cert_pem, key_pem)?;
    let der = certified
        .cert
        .first()
        .ok_or("сертификат пуст")?
        .as_ref()
        .to_vec();
    let not_after = not_after_unix(&der)?;
    let (cert_path, _) = cert_paths(job);
    certified.ocsp = tls::resolve_staple(
        &cert_path,
        job.stapling.as_deref(),
        job.stapling_enabled,
        job.stapling_verify,
        job.stapling_responder.as_deref(),
    );
    job.slots
        .install(&job.names, Arc::new(certified), job.default_server);
    Ok(not_after)
}

pub(super) fn not_after_unix(der: &[u8]) -> Result<i64, String> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| "сертификат не разобран")?;
    Ok(cert.validity().not_after.timestamp())
}

pub(super) fn read_issued(job: &Job) -> Option<Issued> {
    if job.memory_only() {
        let memory = job.lock_memory();
        return Some(Issued {
            cert: memory.cert_pem.clone()?,
            key: memory.key_pem.clone()?,
        });
    }
    let (cert_path, key_path) = cert_paths(job);
    let cert = read_to_string(&cert_path).ok()?;
    let key = read_to_string(&key_path).ok()?;
    Some(Issued { cert, key })
}

pub(super) fn write_issued(job: &Job, issued: &Issued) -> Result<(), String> {
    if job.memory_only() {
        let mut memory = job.lock_memory();
        memory.cert_pem = Some(issued.cert.clone());
        memory.key_pem = Some(issued.key.clone());
        return Ok(());
    }
    let (cert_path, key_path) = cert_paths(job);
    atomic_write(&cert_path, issued.cert.as_bytes())?;
    atomic_write_private(&key_path, issued.key.as_bytes())?;
    Ok(())
}

pub(crate) fn cert_paths(job: &Job) -> (PathBuf, PathBuf) {
    let mut stem = job.names.join("_");
    stem.retain(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-');
    if stem.is_empty() {
        stem = "cert".into();
    }
    if stem.len() > 80 {
        stem.truncate(80);
    }
    let dir = job
        .state
        .clone()
        .unwrap_or_else(|| PathBuf::from("acme-memory"))
        .join(stem);
    (dir.join("cert.pem"), dir.join("key.pem"))
}

pub(super) fn read_to_string(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|_| "не прочитан файл".to_string())
}

pub(super) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_inner(path, bytes, false)
}

pub(super) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    atomic_write_inner(path, bytes, true)
}

fn atomic_write_inner(path: &Path, bytes: &[u8], private: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "не записан каталог".to_string())?;
    }
    let tmp = path.with_extension("part");
    write_bytes(&tmp, bytes, private).map_err(|_| "не записан файл".to_string())?;
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(path);
        std::fs::rename(&tmp, path).map_err(|_| "не записан файл".to_string())?;
    }
    Ok(())
}

#[cfg(unix)]
fn write_bytes(path: &Path, bytes: &[u8], private: bool) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if !private {
        return std::fs::write(path, bytes);
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn write_bytes(path: &Path, bytes: &[u8], _private: bool) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

pub(super) fn pkcs8_pem(der: &[u8]) -> String {
    pem_block("PRIVATE KEY", der)
}

pub(super) fn pem_block(label: &str, der: &[u8]) -> String {
    let encoded = b64std(der);
    let mut body = String::new();
    for chunk in encoded.as_bytes().chunks(64) {
        body.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        body.push('\n');
    }
    format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n")
}

pub(super) fn b64url(bytes: &[u8]) -> String {
    b64_encode(bytes, true)
}

pub(super) fn b64std(bytes: &[u8]) -> String {
    b64_encode(bytes, false)
}

pub(super) fn b64_encode(bytes: &[u8], url: bool) -> String {
    const STD: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let table = if url { URL } else { STD };
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let n = ((bytes[index] as u32) << 16)
            | ((bytes[index + 1] as u32) << 8)
            | bytes[index + 2] as u32;
        out.push(table[((n >> 18) & 63) as usize] as char);
        out.push(table[((n >> 12) & 63) as usize] as char);
        out.push(table[((n >> 6) & 63) as usize] as char);
        out.push(table[(n & 63) as usize] as char);
        index += 3;
    }
    if index < bytes.len() {
        let left = bytes.len() - index;
        let mut n = (bytes[index] as u32) << 16;
        if left == 2 {
            n |= (bytes[index + 1] as u32) << 8;
        }
        out.push(table[((n >> 18) & 63) as usize] as char);
        out.push(table[((n >> 12) & 63) as usize] as char);
        if left == 2 {
            out.push(table[((n >> 6) & 63) as usize] as char);
            if !url {
                out.push('=');
            }
        } else if !url {
            out.push('=');
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
pub(super) fn b64url_decode(text: &str) -> Result<Vec<u8>, ()> {
    b64_decode(text, true)
}

#[cfg(test)]
pub(super) fn b64_decode(text: &str, url: bool) -> Result<Vec<u8>, ()> {
    let mut values = Vec::new();
    for ch in text.chars() {
        if ch.is_whitespace() || ch == '=' {
            continue;
        }
        let value = match ch {
            'A'..='Z' => ch as u8 - b'A',
            'a'..='z' => ch as u8 - b'a' + 26,
            '0'..='9' => ch as u8 - b'0' + 52,
            '-' if url => 62,
            '_' if url => 63,
            '+' if !url => 62,
            '/' if !url => 63,
            _ => return Err(()),
        };
        values.push(value);
    }
    let mut out = Vec::new();
    let mut index = 0;
    while index + 4 <= values.len() {
        let n = ((values[index] as u32) << 18)
            | ((values[index + 1] as u32) << 12)
            | ((values[index + 2] as u32) << 6)
            | values[index + 3] as u32;
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        index += 4;
    }
    if index < values.len() {
        let left = values.len() - index;
        if left == 1 {
            return Err(());
        }
        let mut n = (values[index] as u32) << 18;
        if left >= 2 {
            n |= (values[index + 1] as u32) << 12;
            out.push((n >> 16) as u8);
        }
        if left >= 3 {
            n |= (values[index + 2] as u32) << 6;
            out.push((n >> 8) as u8);
        }
    }
    Ok(out)
}

pub(super) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
