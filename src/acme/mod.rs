use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{header, Method, Request, Uri};
use hyper_util::rt::TokioIo;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use rustls::client::ClientConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{RootCertStore, SupportedProtocolVersion};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::tls::{self, CertSlots};
use crate::trace::{self, SpanKind};

mod account;
mod alpn;
mod cert;
mod dns;
mod http;
mod order;
#[cfg(test)]
mod tests;

use self::account::*;
use self::alpn::*;
use self::cert::*;
use self::dns::*;
use self::http::*;
use self::order::*;

pub(crate) use self::dns::{parse_listen, serve as serve_dns};

const RENEW_WITHIN: i64 = 30 * 24 * 60 * 60;

/// Тип ошибки только из контролируемых строк модуля. Текст ошибки, ответ CA,
/// URL, ключи и токены в атрибуты не попадают.
fn error_kind(message: &str) -> &'static str {
    if message == "остановлен" {
        "cancel"
    } else if message.contains("таймаут") {
        "timeout"
    } else if message.contains("tls") {
        "tls"
    } else if message.contains("соединение") || message.contains("connect") {
        "connect"
    } else if message.contains("сертификат") || message.contains("csr") {
        "certificate"
    } else if message.contains("ключ") || message.contains("подпис") {
        "account"
    } else if message.contains("проверка") || message.contains("заказ") {
        "acme_rejected"
    } else if message.contains("адрес")
        || message.contains("каталог")
        || message.contains("ответ")
        || message.contains("не разобран")
        || message.contains("authorization")
        || message.contains("финализац")
    {
        "protocol"
    } else {
        "acme"
    }
}

fn set_domains(span: &mut trace::Span, names: &[String]) {
    if !span.is_recording() {
        return;
    }
    if names.len() == 1 {
        span.set_str("domain", names[0].clone());
    } else {
        span.set_str("domains", names.join(","));
    }
}

fn finish_acme_result<T>(mut span: trace::Span, result: &Result<T, String>) {
    match result {
        Ok(_) => span.finish_with("complete"),
        Err(message) if message == "остановлен" => {
            if span.is_recording() {
                span.set_str("error.kind", "cancel");
            }
            span.finish_with("aborted");
        }
        Err(message) => {
            if span.is_recording() {
                span.record_error(error_kind(message));
            }
            span.finish_with("error");
        }
    }
}

#[derive(Clone)]
pub struct ChallengeBoard {
    inner: Arc<Mutex<HashMap<String, String>>>,
    dns: Arc<Mutex<HashMap<String, Vec<String>>>>,
    dns_listen: Arc<Mutex<Option<SocketAddr>>>,
    dns_ttl: Arc<AtomicU32>,
}

impl std::fmt::Debug for ChallengeBoard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("проверки")
    }
}

impl ChallengeBoard {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            dns: Arc::new(Mutex::new(HashMap::new())),
            dns_listen: Arc::new(Mutex::new(None)),
            dns_ttl: Arc::new(AtomicU32::new(1)),
        }
    }

    fn insert(&self, token: &str, key_auth: String) {
        let mut board = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        board.insert(token.to_string(), key_auth);
    }

    fn remove(&self, token: &str) {
        let mut board = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        board.remove(token);
    }

    fn get(&self, token: &str) -> Option<String> {
        let board = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        board.get(token).cloned()
    }
}

pub(crate) fn challenge(board: &ChallengeBoard, method: &Method, path: &str) -> Option<String> {
    let token = path.strip_prefix("/.well-known/acme-challenge/")?;
    if token.is_empty()
        || token.contains('/')
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return None;
    }
    if *method != Method::GET && *method != Method::HEAD {
        return None;
    }
    board.get(token)
}

struct Posted {
    board: ChallengeBoard,
    token: String,
}

impl Drop for Posted {
    fn drop(&mut self) {
        self.board.remove(&self.token);
    }
}

struct AlpnPosted {
    slots: Arc<CertSlots>,
    name: String,
}

impl Drop for AlpnPosted {
    fn drop(&mut self) {
        self.slots.clear_challenge(&self.name);
    }
}

enum PostedChallenge {
    Http(Posted),
    Alpn(AlpnPosted),
    Dns(DnsPosted),
}

struct DnsPosted {
    board: ChallengeBoard,
    name: String,
    txt: String,
}

impl Drop for DnsPosted {
    fn drop(&mut self) {
        self.board.dns_remove(&self.name, &self.txt);
    }
}

/// Тип ACME-проверки у `acme_issuer`. По умолчанию HTTP-01.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChallengeKind {
    Http01,
    TlsAlpn01,
    Dns01,
}

impl ChallengeKind {
    pub(crate) fn acme_type(self) -> &'static str {
        match self {
            Self::Http01 => "http-01",
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::Dns01 => "dns-01",
        }
    }

    pub(crate) fn missing(self) -> &'static str {
        match self {
            Self::Http01 => "нет http-01",
            Self::TlsAlpn01 => "нет tls-alpn-01",
            Self::Dns01 => "нет dns-01",
        }
    }
}

#[derive(Clone)]
pub struct Job {
    pub(crate) directory: String,
    pub(crate) state: Option<PathBuf>,
    /// Память при `state_path off`. На диске ничего не пишется.
    pub(crate) memory: std::sync::Arc<std::sync::Mutex<AcmeMemory>>,
    pub(crate) contact: Option<String>,
    pub(crate) account_key: Option<PathBuf>,
    pub(crate) challenge: ChallengeKind,
    pub(crate) names: Vec<String>,
    pub(crate) slots: Arc<CertSlots>,
    pub(crate) default_server: bool,
    /// Байты `ssl_stapling_file`. `None` — файла нет.
    pub(crate) stapling: Option<Vec<u8>>,
    /// `ssl_stapling on`.
    pub(crate) stapling_enabled: bool,
    /// `ssl_stapling_verify on`.
    pub(crate) stapling_verify: bool,
    /// `ssl_stapling_responder` URL.
    pub(crate) stapling_responder: Option<String>,
}

/// Состояние ACME без диска: ключ аккаунта, URL и выпущенные сертификаты.
#[derive(Default)]
pub(crate) struct AcmeMemory {
    pub(crate) account_pem: Option<Vec<u8>>,
    pub(crate) account_url: Option<String>,
    pub(crate) cert_pem: Option<String>,
    pub(crate) key_pem: Option<String>,
}

impl Job {
    pub(super) fn memory_only(&self) -> bool {
        self.state.is_none()
    }

    pub(super) fn lock_memory(&self) -> std::sync::MutexGuard<'_, AcmeMemory> {
        self.memory.lock().unwrap_or_else(|err| err.into_inner())
    }
}

impl std::fmt::Debug for Job {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Job")
            .field("directory", &self.directory)
            .field("names", &self.names)
            .finish()
    }
}

/// `true`, если ACME-сертификат обновляет сетевой staple: `ssl_stapling on` без файла.
pub(crate) fn job_refreshes_staple(job: &Job) -> bool {
    job.stapling_enabled && job.stapling.is_none()
}

/// Один проход обновления staple уже установленного ACME-сертификата.
pub(crate) fn refresh_staple(job: &Job) {
    if !job_refreshes_staple(job) {
        return;
    }
    let (cert_path, _) = cert_paths(job);
    tls::refresh_live_staple(
        &job.slots,
        &job.names,
        job.default_server,
        &cert_path,
        job.stapling_verify,
        job.stapling_responder.as_deref(),
    );
}

/// Фоновый цикл обновления staple ACME-сертификата после выпуска.
pub(crate) async fn maintain_staple(job: Job, stop: CancellationToken) {
    if !job_refreshes_staple(&job) {
        return;
    }
    loop {
        if stop.is_cancelled() {
            return;
        }
        let (cert_path, _) = cert_paths(&job);
        if job.slots.current_key(&job.names).is_none() || !cert_path.exists() {
            tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
            continue;
        }
        let current = job.slots.current_ocsp(&job.names);
        let wait = tls::staple_refresh_wait(&cert_path, current.as_deref());
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        if stop.is_cancelled() {
            return;
        }
        let job_refresh = job.clone();
        let _ = tokio::task::spawn_blocking(move || refresh_staple(&job_refresh)).await;
    }
}

pub(crate) fn loopback_directory(uri: &str) -> bool {
    let Ok(url) = uri.parse::<Uri>() else {
        return false;
    };
    if url.scheme_str() != Some("http") {
        return false;
    }
    matches!(
        url.host(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    )
}

pub(crate) fn due(not_after: i64, now: i64) -> bool {
    not_after.saturating_sub(now) < RENEW_WITHIN
}

pub async fn maintain(job: Job, board: ChallengeBoard, stop: CancellationToken) {
    loop {
        if stop.is_cancelled() {
            return;
        }
        match ensure(&job, &board, &stop).await {
            Ok(not_after) => {
                let wait = renew_wait(not_after, unix_now());
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(wait) => {}
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, names = ?job.names, "acme");
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
        }
    }
}

fn renew_wait(not_after: i64, now: i64) -> Duration {
    if due(not_after, now) {
        return Duration::from_secs(3600);
    }
    let secs = (not_after - now - RENEW_WITHIN).max(60) as u64;
    Duration::from_secs(secs.min(24 * 60 * 60))
}

async fn ensure(
    job: &Job,
    board: &ChallengeBoard,
    stop: &CancellationToken,
) -> Result<i64, String> {
    let mut span = trace::start_root("acme.renew", 0);
    if span.is_recording() {
        span.set_bool("background", true);
        set_domains(&mut span, &job.names);
    }
    let context = span.context();
    let result = trace::in_context(context, ensure_inner(job, board, stop)).await;
    finish_acme_result(span, &result);
    result
}

async fn ensure_inner(
    job: &Job,
    board: &ChallengeBoard,
    stop: &CancellationToken,
) -> Result<i64, String> {
    if job.names.iter().any(|name| {
        name.is_empty()
            || (name.contains('*')
                && (job.challenge != ChallengeKind::Dns01 || !name.starts_with("*.")))
    }) {
        return Err("acme_certificate: имя".into());
    }
    let material = account_material(job)?;
    let mut account_url = if job.memory_only() {
        job.lock_memory().account_url.clone()
    } else {
        read_to_string(&job.state.as_ref().expect("state_path").join("account.url")).ok()
    };
    let mut renewed_short = false;
    loop {
        if stop.is_cancelled() {
            return Err("остановлен".into());
        }
        if let Some(issued) = read_issued(job) {
            let not_after = install(job, &issued.cert, &issued.key)?;
            if !due(not_after, unix_now()) || renewed_short {
                return Ok(not_after);
            }
            renewed_short = true;
        }
        let issued = place_order(job, board, &material, &mut account_url, stop).await?;
        write_issued(job, &issued)?;
    }
}
