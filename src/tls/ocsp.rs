//! Сетевой OCSP для `ssl_stapling on`: AIA или `ssl_stapling_responder`, запрос,
//! HTTP POST и кэш процесса.
//!
//! `ssl_stapling_verify on` проверяет подпись, serial и `thisUpdate`/`nextUpdate`
//! до установки staple. Ошибка сети, пустой ответ, отсутствие издателя и провал
//! проверки оставляют staple пустым и не мешают рукопожатию.
//!
//! `ssl_ocsp` после принятой клиентской цепочки запрашивает OCSP и при любой
//! ошибке закрывает рукопожатие. `ssl_ocsp_responder` подменяет AIA URL.
//! `ssl_ocsp_cache shared` хранит уже проверенный клиентский ответ в зоне
//! процесса; это не разделяемая память ОС.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::Pem;
use x509_parser::prelude::FromDer;

const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STAPLE_BYTES: usize = 65536;
const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// Проверить staple: успешный OCSP, serial листа и подпись к издателю из цепочки.
pub(crate) fn staple_verified(cert_path: &Path, staple: &[u8]) -> bool {
    verify_staple(cert_path, staple).is_some()
}

/// Запросить OCSP для листового сертификата. Любая ошибка даёт `None`.
/// `responder` подменяет AIA URL; без него берётся `http://` из AIA листа.
pub(crate) fn network_staple(cert_path: &Path, responder: Option<&str>) -> Option<Vec<u8>> {
    let prepared = prepare(cert_path, responder)?;
    if let Some(cached) = cache_get(&prepared.cache_key) {
        return Some(cached);
    }
    let staple = fetch_http(&prepared.url, &prepared.request)?;
    cache_put(prepared.cache_key, staple.clone());
    Some(staple)
}

/// Повторный сетевой запрос без чтения кэша процесса. После успеха запись обновляется.
pub(crate) fn network_staple_fresh(cert_path: &Path, responder: Option<&str>) -> Option<Vec<u8>> {
    let prepared = prepare(cert_path, responder)?;
    let staple = fetch_http(&prepared.url, &prepared.request)?;
    cache_put(prepared.cache_key, staple.clone());
    Some(staple)
}

/// `nextUpdate` staple в unix-секундах, если поле есть и разбирается.
pub(crate) fn staple_next_unix(cert_path: &Path, staple: &[u8]) -> Option<u64> {
    let ders = read_cert_ders(cert_path)?;
    let leaf_der = ders.first()?;
    let (_, leaf) = X509Certificate::from_der(leaf_der).ok()?;
    let parsed = parse_ocsp_response(staple)?;
    let basic = parse_basic_ocsp(parsed.basic, leaf.raw_serial())?;
    basic.next_update.and_then(generalized_unix)
}

/// `true`, если у staple есть `nextUpdate` и он уже в прошлом.
pub(crate) fn staple_expired(cert_path: &Path, staple: &[u8]) -> bool {
    staple_next_unix(cert_path, staple).is_some_and(|next| next < unix_now())
}

struct Prepared {
    cache_key: Vec<u8>,
    url: String,
    request: Vec<u8>,
}

fn prepare(cert_path: &Path, responder: Option<&str>) -> Option<Prepared> {
    let ders = read_cert_ders(cert_path)?;
    let leaf_der = ders.first()?.clone();
    let (_, leaf) = X509Certificate::from_der(&leaf_der).ok()?;
    let url = match responder {
        Some(url) => url.to_string(),
        None => ocsp_http_uri(&leaf)?,
    };
    let issuer_der = find_issuer_der(&leaf, &ders[1..])?;
    let (_, issuer) = X509Certificate::from_der(&issuer_der).ok()?;
    let request = ocsp_request(&leaf, &issuer)?;
    let mut cache_key = leaf_der;
    cache_key.extend_from_slice(&issuer_der);
    cache_key.extend_from_slice(url.as_bytes());
    Some(Prepared {
        cache_key,
        url,
        request,
    })
}

fn read_cert_ders(path: &Path) -> Option<Vec<Vec<u8>>> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_PEM_BYTES {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let mut ders = Vec::new();
    for pem in Pem::iter_from_buffer(&bytes) {
        let pem = pem.ok()?;
        if pem.label == "CERTIFICATE" {
            ders.push(pem.contents);
        }
    }
    if ders.is_empty() {
        None
    } else {
        Some(ders)
    }
}

fn ocsp_http_uri(leaf: &X509Certificate<'_>) -> Option<String> {
    for ext in leaf.extensions() {
        let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() else {
            continue;
        };
        for desc in aia.iter() {
            if desc.access_method.to_id_string() != "1.3.6.1.5.5.7.48.1" {
                continue;
            }
            if let GeneralName::URI(uri) = desc.access_location {
                if uri.starts_with("http://") {
                    return Some(uri.to_string());
                }
            }
        }
    }
    None
}

/// Клиентский OCSP: только `http://`. `https://` и пустой host — отказ.
fn ocsp_client_http_uri(cert: &X509Certificate<'_>) -> Option<String> {
    let mut http = None;
    for ext in cert.extensions() {
        let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() else {
            continue;
        };
        for desc in aia.iter() {
            if desc.access_method.to_id_string() != "1.3.6.1.5.5.7.48.1" {
                continue;
            }
            if let GeneralName::URI(uri) = desc.access_location {
                if uri.starts_with("https://") {
                    return None;
                }
                if uri.starts_with("http://") && http.is_none() {
                    let parsed = parse_http_url(uri)?;
                    if parsed.host.is_empty() {
                        return None;
                    }
                    http = Some(uri.to_string());
                }
            }
        }
    }
    http
}

fn find_issuer_der(leaf: &X509Certificate<'_>, rest: &[Vec<u8>]) -> Option<Vec<u8>> {
    let issuer_name = leaf.issuer().as_raw();
    for der in rest {
        let Ok((_, candidate)) = X509Certificate::from_der(der) else {
            continue;
        };
        if candidate.subject().as_raw() != issuer_name {
            continue;
        }
        if !cert_signed_by(leaf, &candidate) || !issuer_chain_ok(der, rest) {
            continue;
        }
        return Some(der.clone());
    }
    None
}

fn issuer_chain_ok(candidate: &[u8], pool: &[Vec<u8>]) -> bool {
    let mut current = candidate.to_vec();
    let mut seen: Vec<Vec<u8>> = Vec::new();
    for _ in 0..16 {
        if seen.iter().any(|item| item == &current) {
            return false;
        }
        let Ok((_, cert)) = X509Certificate::from_der(&current) else {
            return false;
        };
        seen.push(current.clone());
        if cert.issuer().as_raw() == cert.subject().as_raw() && cert_signed_by(&cert, &cert) {
            return true;
        }
        let mut matched_name = false;
        let mut parent = None;
        for der in pool {
            if der == &current || seen.iter().any(|item| item == der) {
                continue;
            }
            let Ok((_, candidate)) = X509Certificate::from_der(der) else {
                continue;
            };
            if candidate.subject().as_raw() != cert.issuer().as_raw() {
                continue;
            }
            matched_name = true;
            if cert_signed_by(&cert, &candidate) {
                parent = Some(der.clone());
                break;
            }
        }
        match parent {
            Some(next) => current = next,
            None => return !matched_name,
        }
    }
    false
}

fn ocsp_request(leaf: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Option<Vec<u8>> {
    let issuer_name_hash = sha1(issuer.subject().as_raw());
    let issuer_key_hash = sha1(issuer.public_key().subject_public_key.data.as_ref());
    let serial = leaf.raw_serial();
    if serial.is_empty() {
        return None;
    }
    // AlgorithmIdentifier SHA-1 + NULL
    let alg = der_seq(&[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00]);
    let mut cert_id = Vec::new();
    cert_id.extend_from_slice(&alg);
    cert_id.extend_from_slice(&der_octet(&issuer_name_hash));
    cert_id.extend_from_slice(&der_octet(&issuer_key_hash));
    cert_id.extend_from_slice(&der_integer(serial));
    let request = der_seq(&der_seq(&cert_id));
    let request_list = der_seq(&request);
    let tbs = der_seq(&request_list);
    Some(der_seq(&tbs))
}

fn sha1(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data)
        .as_ref()
        .to_vec()
}

fn fetch_http(url: &str, body: &[u8]) -> Option<Vec<u8>> {
    let deadline = Instant::now() + FETCH_TIMEOUT;
    fetch_http_until(url, body, deadline)
}

fn fetch_http_until(url: &str, body: &[u8], deadline: Instant) -> Option<Vec<u8>> {
    let target = parse_http_url(url)?;
    let addr = resolve(&target.host, target.port, deadline)?;
    let remain = remaining(deadline)?;
    let mut stream = TcpStream::connect_timeout(&addr, remain).ok()?;
    apply_timeouts(&stream, deadline)?;
    let host_header = if target.port == 80 {
        target.host.clone()
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let mut request = Vec::new();
    request.extend_from_slice(b"POST ");
    request.extend_from_slice(target.path.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(host_header.as_bytes());
    request.extend_from_slice(b"\r\nContent-Type: application/ocsp-request\r\nContent-Length: ");
    request.extend_from_slice(body.len().to_string().as_bytes());
    request.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    request.extend_from_slice(body);
    stream.write_all(&request).ok()?;
    let _ = stream.flush();
    read_http_body(&mut stream, deadline)
}

struct HttpTarget {
    host: String,
    port: u16,
    path: String,
}

/// `true`, если URL — `http://` с непустым host, как требует клиентский OCSP.
pub(crate) fn responder_url_ok(url: &str) -> bool {
    parse_http_url(url).is_some()
}

fn parse_http_url(url: &str) -> Option<HttpTarget> {
    let rest = url.strip_prefix("http://")?;
    if rest.is_empty() || rest.contains('@') {
        return None;
    }
    let (hostport, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, "/".to_string()),
    };
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (host, after) = inner.split_once(']')?;
        let port = if after.is_empty() {
            80
        } else {
            after.strip_prefix(':')?.parse().ok()?
        };
        (host.to_string(), port)
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        if host.contains(':') {
            return None;
        }
        (host.to_string(), port.parse().ok()?)
    } else {
        (hostport.to_string(), 80)
    };
    if host.is_empty() {
        return None;
    }
    Some(HttpTarget { host, port, path })
}

struct ResolveJob {
    host: String,
    port: u16,
    reply: std::sync::mpsc::SyncSender<Option<SocketAddr>>,
}

const RESOLVER_WORKERS: usize = 4;

fn resolver_pool() -> &'static std::sync::mpsc::Sender<ResolveJob> {
    static POOL: OnceLock<std::sync::mpsc::Sender<ResolveJob>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<ResolveJob>();
        let rx = Arc::new(Mutex::new(rx));
        for index in 0..RESOLVER_WORKERS {
            let worker_rx = Arc::clone(&rx);
            let _ = std::thread::Builder::new()
                .name(format!("nginr-ocsp-dns-{index}"))
                .spawn(move || loop {
                    let job = {
                        let guard = worker_rx.lock().unwrap_or_else(|err| err.into_inner());
                        guard.recv()
                    };
                    let Ok(job) = job else {
                        break;
                    };
                    let result = (job.host.as_str(), job.port)
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut addrs| addrs.next());
                    let _ = job.reply.send(result);
                });
        }
        tx
    })
}

fn resolve(host: &str, port: u16, deadline: Instant) -> Option<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    let left = remaining(deadline)?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let job = ResolveJob {
        host: host.to_string(),
        port,
        reply: tx,
    };
    resolver_pool().send(job).ok()?;
    rx.recv_timeout(left).ok().flatten()
}

fn remaining(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
}

fn apply_timeouts(stream: &TcpStream, deadline: Instant) -> Option<()> {
    let left = remaining(deadline)?;
    stream.set_read_timeout(Some(left)).ok()?;
    stream.set_write_timeout(Some(left)).ok()?;
    Some(())
}

fn read_http_body(stream: &mut TcpStream, deadline: Instant) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        apply_timeouts(stream, deadline)?;
        if let Some(header_end) = find_headers_end(&buf) {
            let headers = std::str::from_utf8(&buf[..header_end]).ok()?;
            let mut lines = headers.split("\r\n");
            let status = lines.next()?;
            let code = status.split_whitespace().nth(1)?.parse::<u16>().ok()?;
            if code != 200 {
                return None;
            }
            let mut content_length = None;
            let mut chunked = false;
            for line in lines {
                let Some((name, value)) = line.split_once(':') else {
                    continue;
                };
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.trim().parse::<usize>().ok();
                }
                if name.eq_ignore_ascii_case("transfer-encoding")
                    && value.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
            }
            let mut body = buf[header_end + 4..].to_vec();
            if chunked {
                loop {
                    if let Some(decoded) = decode_chunked(&body) {
                        return nonempty_staple(decoded);
                    }
                    if body.len() > MAX_STAPLE_BYTES * 2 {
                        return None;
                    }
                    apply_timeouts(stream, deadline)?;
                    let n = stream.read(&mut tmp).ok()?;
                    if n == 0 {
                        return None;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
            }
            if let Some(len) = content_length {
                if len == 0 || len > MAX_STAPLE_BYTES {
                    return None;
                }
                while body.len() < len {
                    apply_timeouts(stream, deadline)?;
                    let n = stream.read(&mut tmp).ok()?;
                    if n == 0 {
                        return None;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                body.truncate(len);
                return nonempty_staple(body);
            }
            loop {
                if body.len() > MAX_STAPLE_BYTES {
                    return None;
                }
                apply_timeouts(stream, deadline)?;
                match stream.read(&mut tmp) {
                    Ok(0) => return nonempty_staple(body),
                    Ok(n) => body.extend_from_slice(&tmp[..n]),
                    Err(_) => return None,
                }
            }
        }
        if buf.len() > 8192 {
            return None;
        }
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn nonempty_staple(body: Vec<u8>) -> Option<Vec<u8>> {
    if body.is_empty() || body.len() > MAX_STAPLE_BYTES {
        None
    } else {
        Some(body)
    }
}

fn find_headers_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn decode_chunked(input: &[u8]) -> Option<Vec<u8>> {
    let mut rest = input;
    let mut out = Vec::new();
    loop {
        let line_end = rest.windows(2).position(|window| window == b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        let needed = size.checked_add(2)?;
        if rest.len() < needed {
            return None;
        }
        let total = out.len().checked_add(size)?;
        if total > MAX_STAPLE_BYTES {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        if &rest[size..needed] != b"\r\n" {
            return None;
        }
        rest = &rest[needed..];
    }
}

fn cache() -> &'static Mutex<HashMap<Vec<u8>, Vec<u8>>> {
    static CACHE: OnceLock<Mutex<HashMap<Vec<u8>, Vec<u8>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_get(key: &[u8]) -> Option<Vec<u8>> {
    cache()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .get(key)
        .cloned()
}

fn cache_put(key: Vec<u8>, value: Vec<u8>) {
    cache()
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .insert(key, value);
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_octet(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_integer(content: &[u8]) -> Vec<u8> {
    let mut bytes = content;
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() {
        return der_tlv(0x02, &[0]);
    }
    if bytes[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(bytes.len() + 1);
        padded.push(0);
        padded.extend_from_slice(bytes);
        return der_tlv(0x02, &padded);
    }
    der_tlv(0x02, bytes)
}

const OID_OCSP_BASIC: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];
const OID_RSA_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const OID_RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_RSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const OID_RSA_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

fn verify_staple(cert_path: &Path, staple: &[u8]) -> Option<()> {
    if staple.is_empty() || staple.len() > MAX_STAPLE_BYTES {
        return None;
    }
    let ders = read_cert_ders(cert_path)?;
    let leaf_der = ders.first()?;
    let (_, leaf) = X509Certificate::from_der(leaf_der).ok()?;
    let issuer_der = find_issuer_der(&leaf, &ders[1..])?;
    let (_, issuer) = X509Certificate::from_der(&issuer_der).ok()?;
    let parsed = parse_ocsp_response(staple)?;
    if parsed.status != 0 {
        return None;
    }
    if parsed.response_type != OID_OCSP_BASIC {
        return None;
    }
    let basic = parse_basic_ocsp(parsed.basic, leaf.raw_serial())?;
    if !serial_equal(basic.serial, leaf.raw_serial()) {
        return None;
    }
    if !cert_id_matches_issuer(&basic, &issuer) {
        return None;
    }
    if basic.cert_status != CertStatus::Good {
        return None;
    }
    if !ocsp_times_ok(basic.this_update, basic.next_update, unix_now()) {
        return None;
    }
    if !staple_signature_ok(&basic, &issuer, &ders) {
        return None;
    }
    Some(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

struct OcspResponse<'a> {
    status: u8,
    response_type: &'a [u8],
    basic: &'a [u8],
}

struct BasicOcsp<'a> {
    tbs: &'a [u8],
    signature: &'a [u8],
    sig_oid: &'a [u8],
    responder_name: Option<&'a [u8]>,
    responder_key: Option<&'a [u8]>,
    hash_oid: &'a [u8],
    issuer_name_hash: &'a [u8],
    issuer_key_hash: &'a [u8],
    serial: &'a [u8],
    cert_status: CertStatus,
    this_update: &'a [u8],
    next_update: Option<&'a [u8]>,
    extra_certs: Vec<&'a [u8]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CertStatus {
    Good,
    Other,
}

fn parse_ocsp_response(input: &[u8]) -> Option<OcspResponse<'_>> {
    let (tag, body, rest) = read_tlv(input)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (status_tag, status_body, rest) = read_tlv(body)?;
    if status_tag != 0x0a || status_body.len() != 1 {
        return None;
    }
    let (wrap_tag, wrap_body, rest) = read_tlv(rest)?;
    if wrap_tag != 0xa0 || !rest.is_empty() {
        return None;
    }
    let (seq_tag, seq_body, seq_rest) = read_tlv(wrap_body)?;
    if seq_tag != 0x30 || !seq_rest.is_empty() {
        return None;
    }
    let (oid_tag, oid, rest) = read_tlv(seq_body)?;
    if oid_tag != 0x06 {
        return None;
    }
    let (oct_tag, basic, rest) = read_tlv(rest)?;
    if oct_tag != 0x04 || !rest.is_empty() {
        return None;
    }
    Some(OcspResponse {
        status: status_body[0],
        response_type: oid,
        basic,
    })
}

fn parse_basic_ocsp<'a>(input: &'a [u8], leaf_serial: &[u8]) -> Option<BasicOcsp<'a>> {
    let (tag, body, rest) = read_tlv(input)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tbs_tag, _, after_tbs) = read_tlv(body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let tbs = &body[..body.len() - after_tbs.len()];
    let tbs_body = {
        let (_, content, _) = read_tlv(tbs)?;
        content
    };
    let (alg_tag, alg_body, after_alg) = read_tlv(after_tbs)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, sig_oid, _) = read_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return None;
    }
    let (sig_tag, sig_body, after_sig) = read_tlv(after_alg)?;
    if sig_tag != 0x03 || sig_body.is_empty() || sig_body[0] != 0 {
        return None;
    }
    let signature = &sig_body[1..];
    let mut extra_certs = Vec::new();
    if !after_sig.is_empty() {
        let (certs_tag, certs_wrap, rest) = read_tlv(after_sig)?;
        if certs_tag != 0xa0 || !rest.is_empty() {
            return None;
        }
        let (seq_tag, mut certs, seq_rest) = read_tlv(certs_wrap)?;
        if seq_tag != 0x30 || !seq_rest.is_empty() {
            return None;
        }
        while !certs.is_empty() {
            let (cert_tag, _, next) = read_tlv(certs)?;
            if cert_tag != 0x30 {
                return None;
            }
            extra_certs.push(&certs[..certs.len() - next.len()]);
            certs = next;
        }
    }
    let mut rest = tbs_body;
    if rest.first() == Some(&0xa0) {
        let (_, _, next) = read_tlv(rest)?;
        rest = next;
    }
    let (rid_tag, rid_body, next) = read_tlv(rest)?;
    let (responder_name, responder_key) = match rid_tag {
        0xa1 => (Some(rid_body), None),
        0xa2 => {
            let (oct_tag, key_hash, oct_rest) = read_tlv(rid_body)?;
            if oct_tag != 0x04 || !oct_rest.is_empty() {
                return None;
            }
            (None, Some(key_hash))
        }
        _ => return None,
    };
    rest = next;
    let (time_tag, _, next) = read_tlv(rest)?;
    if time_tag != 0x18 {
        return None;
    }
    rest = next;
    let (list_tag, mut list, _) = read_tlv(rest)?;
    if list_tag != 0x30 {
        return None;
    }
    while !list.is_empty() {
        let (single_tag, single, next_single) = read_tlv(list)?;
        if single_tag != 0x30 {
            return None;
        }
        list = next_single;
        let Some(parsed) = parse_single_response(single) else {
            continue;
        };
        if serial_equal(parsed.serial, leaf_serial) {
            return Some(BasicOcsp {
                tbs,
                signature,
                sig_oid,
                responder_name,
                responder_key,
                hash_oid: parsed.hash_oid,
                issuer_name_hash: parsed.issuer_name_hash,
                issuer_key_hash: parsed.issuer_key_hash,
                serial: parsed.serial,
                cert_status: parsed.cert_status,
                this_update: parsed.this_update,
                next_update: parsed.next_update,
                extra_certs,
            });
        }
    }
    None
}

struct SingleResponse<'a> {
    hash_oid: &'a [u8],
    issuer_name_hash: &'a [u8],
    issuer_key_hash: &'a [u8],
    serial: &'a [u8],
    cert_status: CertStatus,
    this_update: &'a [u8],
    next_update: Option<&'a [u8]>,
}

fn parse_single_response(single: &[u8]) -> Option<SingleResponse<'_>> {
    let (cid_tag, cid, after_cid) = read_tlv(single)?;
    if cid_tag != 0x30 {
        return None;
    }
    let (hash_alg_tag, hash_alg, after_hash_alg) = read_tlv(cid)?;
    if hash_alg_tag != 0x30 {
        return None;
    }
    let (hash_oid_tag, hash_oid, _) = read_tlv(hash_alg)?;
    if hash_oid_tag != 0x06 {
        return None;
    }
    let (name_tag, issuer_name_hash, after_name) = read_tlv(after_hash_alg)?;
    if name_tag != 0x04 {
        return None;
    }
    let (key_tag, issuer_key_hash, after_key) = read_tlv(after_name)?;
    if key_tag != 0x04 {
        return None;
    }
    let (serial_tag, serial, serial_rest) = read_tlv(after_key)?;
    if serial_tag != 0x02 || !serial_rest.is_empty() {
        return None;
    }
    let (status_tag, _, after_status) = read_tlv(after_cid)?;
    let cert_status = if status_tag == 0x80 {
        CertStatus::Good
    } else {
        CertStatus::Other
    };
    let (time_tag, this_update, after_this) = read_tlv(after_status)?;
    if time_tag != 0x18 {
        return None;
    }
    let mut next_update = None;
    if after_this.first() == Some(&0xa0) {
        let (_, wrap, _) = read_tlv(after_this)?;
        let (next_tag, next, next_rest) = read_tlv(wrap)?;
        if next_tag != 0x18 || !next_rest.is_empty() {
            return None;
        }
        next_update = Some(next);
    }
    Some(SingleResponse {
        hash_oid,
        issuer_name_hash,
        issuer_key_hash,
        serial,
        cert_status,
        this_update,
        next_update,
    })
}

fn cert_id_matches_issuer(basic: &BasicOcsp<'_>, issuer: &X509Certificate<'_>) -> bool {
    let Some(name_hash) = digest_oid(basic.hash_oid, issuer.subject().as_raw()) else {
        return false;
    };
    let Some(key_hash) = digest_oid(
        basic.hash_oid,
        issuer.public_key().subject_public_key.data.as_ref(),
    ) else {
        return false;
    };
    name_hash == basic.issuer_name_hash && key_hash == basic.issuer_key_hash
}

fn staple_signature_ok(
    basic: &BasicOcsp<'_>,
    issuer: &X509Certificate<'_>,
    chain: &[Vec<u8>],
) -> bool {
    if responder_is_issuer(basic, issuer) {
        return verify_signature(
            basic.sig_oid,
            issuer.public_key().subject_public_key.data.as_ref(),
            basic.tbs,
            basic.signature,
        );
    }
    for der in basic.extra_certs.iter().copied().chain(
        chain
            .iter()
            .skip(1)
            .map(|item| item.as_slice())
            .filter(|der| *der != issuer.as_raw()),
    ) {
        let Ok((_, cert)) = X509Certificate::from_der(der) else {
            continue;
        };
        if !responder_matches_cert(basic, &cert) {
            continue;
        }
        if cert.issuer().as_raw() != issuer.subject().as_raw() {
            continue;
        }
        if !cert_signed_by(&cert, issuer) {
            continue;
        }
        if !has_ocsp_signing_eku(&cert) {
            continue;
        }
        if verify_signature(
            basic.sig_oid,
            cert.public_key().subject_public_key.data.as_ref(),
            basic.tbs,
            basic.signature,
        ) {
            return true;
        }
    }
    false
}

fn responder_is_issuer(basic: &BasicOcsp<'_>, issuer: &X509Certificate<'_>) -> bool {
    if let Some(name) = basic.responder_name {
        return name == issuer.subject().as_raw();
    }
    if let Some(key_hash) = basic.responder_key {
        return sha1(issuer.public_key().subject_public_key.data.as_ref()) == key_hash;
    }
    false
}

fn responder_matches_cert(basic: &BasicOcsp<'_>, cert: &X509Certificate<'_>) -> bool {
    if let Some(name) = basic.responder_name {
        return name == cert.subject().as_raw();
    }
    if let Some(key_hash) = basic.responder_key {
        return sha1(cert.public_key().subject_public_key.data.as_ref()) == key_hash;
    }
    false
}

fn cert_signed_by(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    verify_signature(
        cert.signature_algorithm.algorithm.as_bytes(),
        issuer.public_key().subject_public_key.data.as_ref(),
        cert.tbs_certificate.as_ref(),
        cert.signature_value.data.as_ref(),
    )
}

fn has_ocsp_signing_eku(cert: &X509Certificate<'_>) -> bool {
    for ext in cert.extensions() {
        let ParsedExtension::ExtendedKeyUsage(eku) = ext.parsed_extension() else {
            continue;
        };
        return eku.ocsp_signing;
    }
    false
}

fn verify_signature(alg_oid: &[u8], public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let algorithm: &dyn ring::signature::VerificationAlgorithm = if alg_oid == OID_RSA_SHA256 {
        &ring::signature::RSA_PKCS1_2048_8192_SHA256
    } else if alg_oid == OID_RSA_SHA384 {
        &ring::signature::RSA_PKCS1_2048_8192_SHA384
    } else if alg_oid == OID_RSA_SHA512 {
        &ring::signature::RSA_PKCS1_2048_8192_SHA512
    } else if alg_oid == OID_RSA_SHA1 {
        &ring::signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY
    } else if alg_oid == OID_ECDSA_SHA256 {
        &ring::signature::ECDSA_P256_SHA256_ASN1
    } else if alg_oid == OID_ECDSA_SHA384 {
        &ring::signature::ECDSA_P384_SHA384_ASN1
    } else {
        return false;
    };
    ring::signature::UnparsedPublicKey::new(algorithm, public_key)
        .verify(message, signature)
        .is_ok()
}

fn digest_oid(oid: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let alg = if oid == OID_SHA1 {
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY
    } else if oid == OID_SHA256 {
        &ring::digest::SHA256
    } else if oid == OID_SHA384 {
        &ring::digest::SHA384
    } else if oid == OID_SHA512 {
        &ring::digest::SHA512
    } else {
        return None;
    };
    Some(ring::digest::digest(alg, data).as_ref().to_vec())
}

fn serial_equal(left: &[u8], right: &[u8]) -> bool {
    strip_serial(left) == strip_serial(right)
}

fn strip_serial(bytes: &[u8]) -> &[u8] {
    let mut bytes = bytes;
    while bytes.len() > 1 && bytes[0] == 0 {
        bytes = &bytes[1..];
    }
    bytes
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let (len, header) = read_len(&input[1..])?;
    let start = 1 + header;
    let end = start.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, &input[start..end], &input[end..]))
}

fn read_len(input: &[u8]) -> Option<(usize, usize)> {
    let first = *input.first()?;
    if first < 128 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 3 || input.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for byte in &input[1..1 + count] {
        len = (len << 8) | usize::from(*byte);
    }
    Some((len, 1 + count))
}

const THIS_UPDATE_SLACK: u64 = 300;

/// Проверить OCSP клиентской цепочки. `leaf` смотрит только лист, `on` —
/// все сертификаты кроме последнего, если последний является корнем.
pub(crate) async fn client_ocsp_ok(
    mode: super::ClientOcsp,
    end_entity: &[u8],
    intermediates: &[Vec<u8>],
    trust: &[Vec<u8>],
    now_unix: u64,
    responder: Option<&str>,
    cache: &super::OcspCache,
) -> bool {
    if mode == super::ClientOcsp::Off {
        return true;
    }
    let end_entity = end_entity.to_vec();
    let intermediates = intermediates.to_vec();
    let trust = trust.to_vec();
    let responder = responder.map(str::to_string);
    let cache = cache.clone();
    let deadline = Instant::now() + FETCH_TIMEOUT;
    let task = tokio::task::spawn_blocking(move || {
        client_ocsp_ok_blocking(
            mode,
            &end_entity,
            &intermediates,
            &trust,
            now_unix,
            responder.as_deref(),
            &cache,
            deadline,
        )
    });
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), task)
        .await
        .ok()
        .and_then(|result| result.ok())
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn client_ocsp_ok_blocking(
    mode: super::ClientOcsp,
    end_entity: &[u8],
    intermediates: &[Vec<u8>],
    trust: &[Vec<u8>],
    now_unix: u64,
    responder: Option<&str>,
    cache: &super::OcspCache,
    deadline: Instant,
) -> bool {
    if mode == super::ClientOcsp::Off {
        return true;
    }
    let Some(chain) = validated_client_chain(end_entity, intermediates, trust) else {
        return false;
    };
    let check_len = match mode {
        super::ClientOcsp::Leaf => 1,
        super::ClientOcsp::On => {
            if chain.len() > 1 && cert_is_root(chain.last().unwrap(), trust) {
                chain.len() - 1
            } else {
                chain.len()
            }
        }
        super::ClientOcsp::Off => return true,
    };
    for index in 0..check_len {
        if !client_cert_ocsp_ok(
            &chain[index],
            &chain[index + 1..],
            trust,
            now_unix,
            responder,
            cache,
            deadline,
        ) {
            return false;
        }
    }
    true
}

fn validated_client_chain(
    end_entity: &[u8],
    intermediates: &[Vec<u8>],
    trust: &[Vec<u8>],
) -> Option<Vec<Vec<u8>>> {
    let mut chain = Vec::new();
    build_client_chain(end_entity, intermediates, trust, &mut chain).then_some(chain)
}

fn build_client_chain(
    der: &[u8],
    intermediates: &[Vec<u8>],
    trust: &[Vec<u8>],
    chain: &mut Vec<Vec<u8>>,
) -> bool {
    if chain.len() >= 16 || chain.iter().any(|used| used.as_slice() == der) {
        return false;
    }
    chain.push(der.to_vec());
    if trust.iter().any(|item| item.as_slice() == der) {
        return true;
    }
    let Ok((_, current)) = X509Certificate::from_der(der) else {
        chain.pop();
        return false;
    };
    for candidate in intermediates.iter().chain(trust.iter()) {
        if chain
            .iter()
            .any(|used| used.as_slice() == candidate.as_slice())
        {
            continue;
        }
        let Ok((_, issuer)) = X509Certificate::from_der(candidate) else {
            continue;
        };
        if issuer.subject().as_raw() != current.issuer().as_raw() {
            continue;
        }
        if !cert_signed_by(&current, &issuer) {
            continue;
        }
        if build_client_chain(candidate, intermediates, trust, chain) {
            return true;
        }
    }
    chain.pop();
    false
}

fn cert_is_root(der: &[u8], trust: &[Vec<u8>]) -> bool {
    if trust.iter().any(|item| item.as_slice() == der) {
        return true;
    }
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    cert.issuer().as_raw() == cert.subject().as_raw() && cert_signed_by(&cert, &cert)
}

fn client_cert_ocsp_ok(
    der: &[u8],
    rest: &[Vec<u8>],
    trust: &[Vec<u8>],
    now_unix: u64,
    responder: Option<&str>,
    cache: &super::OcspCache,
    deadline: Instant,
) -> bool {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return false;
    };
    let url = if let Some(url) = responder {
        url.to_string()
    } else {
        let Some(url) = ocsp_client_http_uri(&cert) else {
            return false;
        };
        url
    };
    let Some(issuer_der) = find_issuer_der(&cert, rest).or_else(|| find_issuer_der(&cert, trust))
    else {
        return false;
    };
    let Ok((_, issuer)) = X509Certificate::from_der(&issuer_der) else {
        return false;
    };
    let Some(request) = ocsp_request(&cert, &issuer) else {
        return false;
    };
    let mut cache_key = der.to_vec();
    cache_key.extend_from_slice(&issuer_der);
    cache_key.extend_from_slice(url.as_bytes());
    if let super::OcspCache::Shared { name, bytes } = cache {
        if let Ok(zone) = client_ocsp_zone(name, *bytes) {
            if let Some(staple) = zone.get(&cache_key, now_unix) {
                if client_staple_ok(der, &issuer_der, rest, trust, &staple, now_unix) {
                    return true;
                }
            }
        }
    }
    let Some(staple) = fetch_http_until(&url, &request, deadline) else {
        return false;
    };
    if !client_staple_ok(der, &issuer_der, rest, trust, &staple, now_unix) {
        return false;
    }
    if let super::OcspCache::Shared { name, bytes } = cache {
        if let Ok(zone) = client_ocsp_zone(name, *bytes) {
            let expires = client_ocsp_cache_expiry(&staple, der, now_unix);
            zone.put(cache_key, staple, expires, now_unix);
        }
    }
    true
}

const CLIENT_OCSP_CACHE_TTL: u64 = 300;

fn client_ocsp_cache_expiry(staple: &[u8], leaf_der: &[u8], now_unix: u64) -> u64 {
    let fallback = now_unix.saturating_add(CLIENT_OCSP_CACHE_TTL);
    let Ok((_, leaf)) = X509Certificate::from_der(leaf_der) else {
        return fallback;
    };
    let Some(parsed) = parse_ocsp_response(staple) else {
        return fallback;
    };
    let Some(basic) = parse_basic_ocsp(parsed.basic, leaf.raw_serial()) else {
        return fallback;
    };
    match basic.next_update.and_then(generalized_unix) {
        Some(next) => next.saturating_add(1),
        None => fallback,
    }
}

struct ClientOcspEntry {
    value: Vec<u8>,
    expires: u64,
    order: u64,
}

struct ClientOcspZone {
    bytes: usize,
    inner: Mutex<ClientOcspStore>,
}

#[derive(Default)]
struct ClientOcspStore {
    entries: HashMap<Vec<u8>, ClientOcspEntry>,
    order: BTreeMap<u64, Vec<u8>>,
    used: usize,
    next_order: u64,
}

impl ClientOcspZone {
    fn new(bytes: usize) -> Self {
        Self {
            bytes,
            inner: Mutex::new(ClientOcspStore::default()),
        }
    }

    fn remove(store: &mut ClientOcspStore, key: &[u8]) {
        let Some(entry) = store.entries.remove(key) else {
            return;
        };
        store.order.remove(&entry.order);
        store.used = store
            .used
            .saturating_sub(key.len().saturating_add(entry.value.len()));
    }

    fn purge_expired(store: &mut ClientOcspStore, now_unix: u64) {
        let expired: Vec<Vec<u8>> = store
            .entries
            .iter()
            .filter(|(_, entry)| now_unix >= entry.expires)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            Self::remove(store, &key);
        }
    }

    fn get(&self, key: &[u8], now_unix: u64) -> Option<Vec<u8>> {
        let mut store = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        if store
            .entries
            .get(key)
            .is_some_and(|entry| now_unix >= entry.expires)
        {
            Self::remove(&mut store, key);
            return None;
        }
        store.entries.get(key).map(|entry| entry.value.clone())
    }

    fn put(&self, key: Vec<u8>, value: Vec<u8>, expires: u64, now_unix: u64) {
        let size = key.len().saturating_add(value.len());
        if size > self.bytes {
            return;
        }
        let mut store = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        Self::purge_expired(&mut store, now_unix);
        Self::remove(&mut store, &key);
        while store.used.saturating_add(size) > self.bytes {
            let Some((_, oldest)) = store.order.pop_first() else {
                break;
            };
            if let Some(entry) = store.entries.remove(&oldest) {
                store.used = store
                    .used
                    .saturating_sub(oldest.len().saturating_add(entry.value.len()));
            }
        }
        if store.used.saturating_add(size) > self.bytes {
            return;
        }
        let order = store.next_order;
        store.next_order = store.next_order.saturating_add(1);
        store.used = store.used.saturating_add(size);
        store.order.insert(order, key.clone());
        store.entries.insert(
            key,
            ClientOcspEntry {
                value,
                expires,
                order,
            },
        );
    }
}

type ClientOcspZones = Mutex<HashMap<String, (usize, Arc<ClientOcspZone>)>>;

fn client_ocsp_zones() -> &'static ClientOcspZones {
    static ZONES: OnceLock<ClientOcspZones> = OnceLock::new();
    ZONES.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn ensure_client_ocsp_cache(name: &str, bytes: usize) -> Result<(), String> {
    client_ocsp_zone(name, bytes).map(|_| ())
}

fn client_ocsp_zone(name: &str, bytes: usize) -> Result<Arc<ClientOcspZone>, String> {
    let mut zones = client_ocsp_zones()
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    if let Some((previous, zone)) = zones.get(name) {
        if *previous != bytes {
            return Err(format!(
                "ssl_ocsp_cache shared:{name}: имя уже используется с другим размером"
            ));
        }
        return Ok(Arc::clone(zone));
    }
    let zone = Arc::new(ClientOcspZone::new(bytes));
    zones.insert(name.to_string(), (bytes, Arc::clone(&zone)));
    Ok(zone)
}

fn client_staple_ok(
    leaf_der: &[u8],
    issuer_der: &[u8],
    rest: &[Vec<u8>],
    trust: &[Vec<u8>],
    staple: &[u8],
    now_unix: u64,
) -> bool {
    if staple.is_empty() || staple.len() > MAX_STAPLE_BYTES {
        return false;
    }
    let Ok((_, leaf)) = X509Certificate::from_der(leaf_der) else {
        return false;
    };
    let Ok((_, issuer)) = X509Certificate::from_der(issuer_der) else {
        return false;
    };
    let Some(parsed) = parse_ocsp_response(staple) else {
        return false;
    };
    if parsed.status != 0 || parsed.response_type != OID_OCSP_BASIC {
        return false;
    }
    let Some(basic) = parse_basic_ocsp(parsed.basic, leaf.raw_serial()) else {
        return false;
    };
    if !serial_equal(basic.serial, leaf.raw_serial()) {
        return false;
    }
    if !cert_id_matches_issuer(&basic, &issuer) {
        return false;
    }
    if basic.cert_status != CertStatus::Good {
        return false;
    }
    if !ocsp_times_ok(basic.this_update, basic.next_update, now_unix) {
        return false;
    }
    let mut chain = Vec::new();
    chain.push(leaf_der.to_vec());
    chain.push(issuer_der.to_vec());
    chain.extend(rest.iter().cloned());
    chain.extend(trust.iter().cloned());
    staple_signature_ok(&basic, &issuer, &chain)
}

fn ocsp_times_ok(this_update: &[u8], next_update: Option<&[u8]>, now_unix: u64) -> bool {
    let Some(this) = generalized_unix(this_update) else {
        return false;
    };
    if this > now_unix.saturating_add(THIS_UPDATE_SLACK) {
        return false;
    }
    if let Some(next) = next_update {
        let Some(next) = generalized_unix(next) else {
            return false;
        };
        if next < now_unix {
            return false;
        }
    }
    true
}

fn generalized_unix(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 15 || bytes[14] != b'Z' {
        return None;
    }
    let digit = |index: usize| -> Option<u32> {
        let value = bytes[index];
        if value.is_ascii_digit() {
            Some(u32::from(value - b'0'))
        } else {
            None
        }
    };
    let year = digit(0)? * 1000 + digit(1)? * 100 + digit(2)? * 10 + digit(3)?;
    let month = digit(4)? * 10 + digit(5)?;
    let day = digit(6)? * 10 + digit(7)?;
    let hour = digit(8)? * 10 + digit(9)?;
    let minute = digit(10)? * 10 + digit(11)?;
    let second = digit(12)? * 10 + digit(13)?;
    if month == 0 || month > 12 || day == 0 || day > 31 || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(i32::try_from(year).ok()?, month, day)?;
    let secs = days
        .checked_mul(86400)?
        .checked_add(i64::from(hour) * 3600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?;
    u64::try_from(secs).ok()
}

fn days_from_civil(year: i32, month: u32, day: u32) -> Option<i64> {
    let mut year = year;
    let month = month as i32;
    year -= i32::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = (year - era * 400) as u32;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u32;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(i64::from(era) * 146097 + i64::from(doe) - 719468)
}

#[cfg(test)]
mod tests {
    use super::decode_chunked;

    #[test]
    fn chunked_rejects_overflowing_chunk_length() {
        let input = format!("1\r\na\r\n{:x}\r\n", usize::MAX);
        assert!(decode_chunked(input.as_bytes()).is_none());
    }
}
