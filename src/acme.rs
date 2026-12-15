use std::collections::HashMap;
use std::path::{Path, PathBuf};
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

#[derive(Clone)]
pub struct Job {
    pub(crate) directory: String,
    pub(crate) state: PathBuf,
    pub(crate) contact: Option<String>,
    pub(crate) account_key: Option<PathBuf>,
    pub(crate) names: Vec<String>,
    pub(crate) slots: Arc<CertSlots>,
    pub(crate) default_server: bool,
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
    if job
        .names
        .iter()
        .any(|name| name.contains('*') || name.is_empty())
    {
        return Err("acme_certificate: имя".into());
    }
    let material = account_material(job)?;
    let mut account_url = read_to_string(&job.state.join("account.url")).ok();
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

struct Issued {
    cert: String,
    key: String,
}

struct AccountMaterial {
    pkcs8: Vec<u8>,
    x: String,
    y: String,
    thumb: String,
}

fn account_material(job: &Job) -> Result<AccountMaterial, String> {
    let path = job
        .account_key
        .clone()
        .unwrap_or_else(|| job.state.join("account.pem"));
    let pkcs8 = if path.is_file() {
        load_pkcs8(&path)?
    } else if job.account_key.is_some() {
        return Err("не прочитан ключ аккаунта".into());
    } else {
        let pkcs8 = generate_pkcs8()?;
        atomic_write(&path, pkcs8_pem(&pkcs8).as_bytes())?;
        pkcs8
    };
    material_from_pkcs8(pkcs8)
}

fn generate_pkcs8() -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "ключ аккаунта".to_string())?;
    Ok(doc.as_ref().to_vec())
}

fn load_pkcs8(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|_| "не прочитан ключ аккаунта".to_string())?;
    let key = PrivatePkcs8KeyDer::from_pem_slice(&bytes)
        .map_err(|_| "ключ аккаунта не PKCS8".to_string())?;
    Ok(key.secret_pkcs8_der().to_vec())
}

fn material_from_pkcs8(pkcs8: Vec<u8>) -> Result<AccountMaterial, String> {
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
        .map_err(|_| "ключ аккаунта не P-256".to_string())?;
    let public = key.public_key().as_ref();
    let (x_bytes, y_bytes) = if public.len() == 65 && public[0] == 4 {
        (&public[1..33], &public[33..65])
    } else if public.len() == 64 {
        (&public[..32], &public[32..])
    } else {
        return Err("ключ аккаунта не P-256".into());
    };
    let x = b64url(x_bytes);
    let y = b64url(y_bytes);
    let thumb = jwk_thumbprint(&x, &y);
    Ok(AccountMaterial { pkcs8, x, y, thumb })
}

fn jwk_thumbprint(x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
    b64url(digest.as_ref())
}

struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

async fn place_order(
    job: &Job,
    board: &ChallengeBoard,
    material: &AccountMaterial,
    account_url: &mut Option<String>,
    stop: &CancellationToken,
) -> Result<Issued, String> {
    let mut span = trace::start_child("acme.order", SpanKind::Internal);
    if span.is_recording() {
        set_domains(&mut span, &job.names);
    }
    let context = span.context();
    let result = trace::in_context(
        context,
        place_order_inner(job, board, material, account_url, stop),
    )
    .await;
    if result.is_ok() && span.is_recording() {
        span.set_str("status", "valid");
    }
    finish_acme_result(span, &result);
    result
}

async fn place_order_inner(
    job: &Job,
    board: &ChallengeBoard,
    material: &AccountMaterial,
    account_url: &mut Option<String>,
    stop: &CancellationToken,
) -> Result<Issued, String> {
    if stop.is_cancelled() {
        return Err("остановлен".into());
    }
    let directory = fetch_directory(&job.directory).await?;
    let mut nonce = fresh_nonce(&directory.new_nonce).await?;
    if account_url.is_none() {
        let url = register(
            material,
            &directory.new_account,
            job.contact.as_deref(),
            &mut nonce,
        )
        .await?;
        atomic_write(&job.state.join("account.url"), url.as_bytes())?;
        *account_url = Some(url);
    }
    let kid = account_url.clone().ok_or("нет аккаунта")?;
    let identifiers: Vec<Value> = job
        .names
        .iter()
        .map(|name| json!({"type": "dns", "value": name}))
        .collect();
    let order = signed_json(
        material,
        &directory.new_order,
        Some(&kid),
        &json!({"identifiers": identifiers}).to_string().into_bytes(),
        &mut nonce,
        "order",
    )
    .await?;
    let authorizations = order
        .get("authorizations")
        .and_then(Value::as_array)
        .ok_or("заказ без authorization")?;
    let mut posted = Vec::new();
    for auth_url in authorizations {
        let auth_url = auth_url.as_str().ok_or("authorization")?;
        let auth = signed_json(
            material,
            auth_url,
            Some(&kid),
            b"",
            &mut nonce,
            "authorization",
        )
        .await?;
        let challenge = auth
            .get("challenges")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item.get("type").and_then(Value::as_str) == Some("http-01"))
            })
            .ok_or("нет http-01")?;
        let token = challenge
            .get("token")
            .and_then(Value::as_str)
            .ok_or("нет токена")?;
        let challenge_url = challenge
            .get("url")
            .and_then(Value::as_str)
            .ok_or("нет проверки")?;
        let key_auth = format!("{token}.{}", material.thumb);
        board.insert(token, key_auth);
        posted.push(Posted {
            board: board.clone(),
            token: token.to_string(),
        });
        let _ = signed_json(
            material,
            challenge_url,
            Some(&kid),
            b"{}",
            &mut nonce,
            "challenge_submit",
        )
        .await?;
        wait_status(material, auth_url, Some(&kid), &mut nonce, "valid").await?;
    }
    let finalize = order
        .get("finalize")
        .and_then(Value::as_str)
        .ok_or("нет finalize")?;
    let (csr, key_pem) = certificate_request(&job.names)?;
    let mut finished = signed_json(
        material,
        finalize,
        Some(&kid),
        &json!({"csr": csr}).to_string().into_bytes(),
        &mut nonce,
        "finalize",
    )
    .await?;
    let order_url = finished
        .get("url")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| order.get("url").and_then(Value::as_str).map(str::to_string));
    if finished
        .get("certificate")
        .and_then(Value::as_str)
        .is_none()
    {
        let poll = order_url.ok_or("заказ без адреса")?;
        finished = wait_certificate(material, &poll, Some(&kid), &mut nonce).await?;
    }
    let cert_url = finished
        .get("certificate")
        .and_then(Value::as_str)
        .ok_or("нет сертификата")?;
    let cert = signed_body(
        material,
        cert_url,
        Some(&kid),
        b"",
        &mut nonce,
        "certificate",
    )
    .await?;
    let cert = String::from_utf8(cert).map_err(|_| "сертификат не разобран".to_string())?;
    drop(posted);
    Ok(Issued { cert, key: key_pem })
}

fn certificate_request(names: &[String]) -> Result<(String, String), String> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|_| "ключ сертификата".to_string())?;
    let mut params = rcgen::CertificateParams::new(names).map_err(|_| "csr".to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, names[0].as_str());
    params
        .key_usages
        .push(rcgen::KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let csr = params
        .serialize_request(&key)
        .map_err(|_| "csr".to_string())?;
    Ok((b64url(csr.der().as_ref()), key.serialize_pem()))
}

async fn wait_status(
    material: &AccountMaterial,
    url: &str,
    kid: Option<&str>,
    nonce: &mut String,
    wanted: &str,
) -> Result<(), String> {
    for _ in 0..8 {
        let value = signed_json(material, url, kid, b"", nonce, "challenge_poll").await?;
        match value.get("status").and_then(Value::as_str) {
            Some(status) if status == wanted || status == "ready" => return Ok(()),
            Some("invalid") => return Err("проверка отклонена".into()),
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    Err("проверка не завершилась".into())
}

async fn wait_certificate(
    material: &AccountMaterial,
    url: &str,
    kid: Option<&str>,
    nonce: &mut String,
) -> Result<Value, String> {
    for _ in 0..8 {
        let value = signed_json(material, url, kid, b"", nonce, "certificate_poll").await?;
        if value.get("certificate").and_then(Value::as_str).is_some() {
            return Ok(value);
        }
        if value.get("status").and_then(Value::as_str) == Some("invalid") {
            return Err("заказ отклонён".into());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err("сертификат не выдан".into())
}

async fn fetch_directory(url: &str) -> Result<Directory, String> {
    let reply = http_exchange("GET", url, None, None, "directory").await?;
    if reply.status != 200 {
        return Err("каталог acme".into());
    }
    let value: Value =
        serde_json::from_slice(&reply.body).map_err(|_| "каталог acme".to_string())?;
    Ok(Directory {
        new_nonce: value
            .get("newNonce")
            .and_then(Value::as_str)
            .ok_or("каталог acme")?
            .to_string(),
        new_account: value
            .get("newAccount")
            .and_then(Value::as_str)
            .ok_or("каталог acme")?
            .to_string(),
        new_order: value
            .get("newOrder")
            .and_then(Value::as_str)
            .ok_or("каталог acme")?
            .to_string(),
    })
}

async fn fresh_nonce(url: &str) -> Result<String, String> {
    let reply = http_exchange("GET", url, None, None, "nonce").await?;
    reply.nonce.ok_or("nonce".to_string())
}

async fn register(
    material: &AccountMaterial,
    url: &str,
    contact: Option<&str>,
    nonce: &mut String,
) -> Result<String, String> {
    let mut payload = serde_json::Map::new();
    payload.insert("termsOfServiceAgreed".into(), json!(true));
    if let Some(contact) = contact {
        payload.insert("contact".into(), json!([contact]));
    }
    let reply = signed_post(
        material,
        url,
        None,
        &Value::Object(payload).to_string().into_bytes(),
        nonce,
        "register",
    )
    .await?;
    reply.location.ok_or("аккаунт без адреса".to_string())
}

async fn signed_json(
    material: &AccountMaterial,
    url: &str,
    kid: Option<&str>,
    payload: &[u8],
    nonce: &mut String,
    phase: &'static str,
) -> Result<Value, String> {
    let body = signed_body(material, url, kid, payload, nonce, phase).await?;
    if body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&body).map_err(|_| "ответ acme".to_string())
}

async fn signed_body(
    material: &AccountMaterial,
    url: &str,
    kid: Option<&str>,
    payload: &[u8],
    nonce: &mut String,
    phase: &'static str,
) -> Result<Vec<u8>, String> {
    let reply = signed_post(material, url, kid, payload, nonce, phase).await?;
    Ok(reply.body)
}

async fn signed_post(
    material: &AccountMaterial,
    url: &str,
    kid: Option<&str>,
    payload: &[u8],
    nonce: &mut String,
    phase: &'static str,
) -> Result<HttpReply, String> {
    let mut reply = signed_post_once(material, url, kid, payload, nonce, phase).await?;
    if bad_nonce(&reply) {
        if let Some(next) = reply.nonce.clone() {
            *nonce = next;
        }
        reply = signed_post_once(material, url, kid, payload, nonce, phase).await?;
    }
    if let Some(next) = reply.nonce.clone() {
        *nonce = next;
    }
    if reply.status != 200 && reply.status != 201 {
        return Err(problem(&reply.body));
    }
    Ok(reply)
}

fn bad_nonce(reply: &HttpReply) -> bool {
    reply.status == 400 && problem(&reply.body).contains("badNonce")
}

fn problem(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("type")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "ошибка acme".into())
}

async fn signed_post_once(
    material: &AccountMaterial,
    url: &str,
    kid: Option<&str>,
    payload: &[u8],
    nonce: &str,
    phase: &'static str,
) -> Result<HttpReply, String> {
    let mut protected = serde_json::Map::new();
    protected.insert("alg".into(), json!("ES256"));
    protected.insert("nonce".into(), json!(nonce));
    protected.insert("url".into(), json!(url));
    if let Some(kid) = kid {
        protected.insert("kid".into(), json!(kid));
    } else {
        protected.insert(
            "jwk".into(),
            json!({"crv": "P-256", "kty": "EC", "x": material.x, "y": material.y}),
        );
    }
    let protected_b64 = b64url(&Value::Object(protected).to_string().into_bytes());
    let payload_b64 = b64url(payload);
    let signing = format!("{protected_b64}.{payload_b64}");
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &material.pkcs8, &rng)
        .map_err(|_| "ключ аккаунта".to_string())?;
    let signature = key
        .sign(&rng, signing.as_bytes())
        .map_err(|_| "подпись".to_string())?;
    let body = json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": b64url(signature.as_ref()),
    })
    .to_string()
    .into_bytes();
    http_exchange(
        "POST",
        url,
        Some(body),
        Some("application/jose+json"),
        phase,
    )
    .await
}

struct HttpReply {
    status: u16,
    body: Vec<u8>,
    nonce: Option<String>,
    location: Option<String>,
}

async fn http_exchange(
    method: &str,
    url: &str,
    body: Option<Vec<u8>>,
    content_type: Option<&str>,
    phase: &'static str,
) -> Result<HttpReply, String> {
    let mut span = trace::start_child("acme.http", SpanKind::Client);
    if span.is_recording() {
        span.set_str("http.request.method", method);
        span.set_str("acme.phase", phase);
    }
    let target = match parse_target(url) {
        Ok(target) => target,
        Err(message) => {
            if span.is_recording() {
                span.record_error(error_kind(&message));
            }
            span.finish_with("error");
            return Err(message);
        }
    };
    let result = match tokio::time::timeout(
        Duration::from_secs(10),
        exchange_inner(method, &target, body, content_type),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err("таймаут acme".into()),
    };
    if span.is_recording() {
        if let Ok(reply) = &result {
            span.set_i64("http.response.status_code", i64::from(reply.status));
        }
    }
    finish_acme_result(span, &result);
    result
}

struct Target {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_target(url: &str) -> Result<Target, String> {
    let uri: Uri = url.parse().map_err(|_| "адрес acme".to_string())?;
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err("адрес acme".into()),
    };
    let host = uri.host().ok_or("адрес acme")?.to_string();
    let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
    let path = match uri.path_and_query() {
        Some(value) if !value.as_str().is_empty() => value.as_str().to_string(),
        _ => "/".into(),
    };
    Ok(Target {
        https,
        host,
        port,
        path,
    })
}

async fn exchange_inner(
    method: &str,
    target: &Target,
    body: Option<Vec<u8>>,
    content_type: Option<&str>,
) -> Result<HttpReply, String> {
    let stream = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|_| "соединение acme".to_string())?;
    if target.https {
        let mut span = trace::start_child("tls.handshake", SpanKind::Client);
        if span.is_recording() {
            span.set_bool("mtls", false);
        }
        let name = match ServerName::try_from(target.host.clone()) {
            Ok(name) => name,
            Err(_) => {
                if span.is_recording() {
                    span.record_error("bad_request");
                }
                span.finish_with("error");
                return Err("адрес acme".to_string());
            }
        };
        let tls = match TlsConnector::from(https_config())
            .connect(name, stream)
            .await
        {
            Ok(tls) => {
                if span.is_recording() {
                    let connection = tls.get_ref().1;
                    span.set_str("version", tls::version_name(connection.protocol_version()));
                    span.set_str("alpn", tls::alpn_name(connection.alpn_protocol()));
                }
                span.finish_with("complete");
                tls
            }
            Err(_) => {
                if span.is_recording() {
                    span.record_error("tls");
                }
                span.finish_with("error");
                return Err("tls acme".to_string());
            }
        };
        send_request(TokioIo::new(tls), method, target, body, content_type).await
    } else {
        send_request(TokioIo::new(stream), method, target, body, content_type).await
    }
}

fn https_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let versions: &[&SupportedProtocolVersion] =
            &[&rustls::version::TLS12, &rustls::version::TLS13];
        let config = ClientConfig::builder_with_provider(tls::ring_provider())
            .with_protocol_versions(versions)
            .expect("версии tls")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }))
}

async fn send_request<IO>(
    io: TokioIo<IO>,
    method: &str,
    target: &Target,
    body: Option<Vec<u8>>,
    content_type: Option<&str>,
) -> Result<HttpReply, String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::Builder::new()
        .handshake(io)
        .await
        .map_err(|_| "соединение acme".to_string())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let method = method
        .parse::<Method>()
        .map_err(|_| "запрос acme".to_string())?;
    let mut request = Request::builder()
        .method(method)
        .uri(&target.path)
        .header(header::HOST, &target.host);
    if let Some(content_type) = content_type {
        request = request.header(header::CONTENT_TYPE, content_type);
    }
    let payload = body.unwrap_or_default();
    let request = request
        .body(Full::new(Bytes::from(payload)))
        .map_err(|_| "запрос acme".to_string())?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| "ответ acme".to_string())?;
    let status = response.status().as_u16();
    let nonce = response
        .headers()
        .get("replay-nonce")
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|_| "ответ acme".to_string())?
        .to_bytes();
    Ok(HttpReply {
        status,
        body: bytes.to_vec(),
        nonce,
        location,
    })
}

fn install(job: &Job, cert_pem: &str, key_pem: &str) -> Result<i64, String> {
    let certified = tls::certified_from_pem(cert_pem, key_pem)?;
    let der = certified
        .cert
        .first()
        .ok_or("сертификат пуст")?
        .as_ref()
        .to_vec();
    let not_after = not_after_unix(&der)?;
    job.slots
        .install(&job.names, Arc::new(certified), job.default_server);
    Ok(not_after)
}

fn not_after_unix(der: &[u8]) -> Result<i64, String> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| "сертификат не разобран")?;
    Ok(cert.validity().not_after.timestamp())
}

fn read_issued(job: &Job) -> Option<Issued> {
    let (cert_path, key_path) = cert_paths(job);
    let cert = read_to_string(&cert_path).ok()?;
    let key = read_to_string(&key_path).ok()?;
    Some(Issued { cert, key })
}

fn write_issued(job: &Job, issued: &Issued) -> Result<(), String> {
    let (cert_path, key_path) = cert_paths(job);
    atomic_write(&cert_path, issued.cert.as_bytes())?;
    atomic_write(&key_path, issued.key.as_bytes())?;
    Ok(())
}

fn cert_paths(job: &Job) -> (PathBuf, PathBuf) {
    let mut stem = job.names.join("_");
    stem.retain(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-');
    if stem.is_empty() {
        stem = "cert".into();
    }
    if stem.len() > 80 {
        stem.truncate(80);
    }
    let dir = job.state.join(stem);
    (dir.join("cert.pem"), dir.join("key.pem"))
}

fn read_to_string(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|_| "не прочитан файл".to_string())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|_| "не записан каталог".to_string())?;
    }
    let tmp = path.with_extension("part");
    std::fs::write(&tmp, bytes).map_err(|_| "не записан файл".to_string())?;
    if std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(path);
        std::fs::rename(&tmp, path).map_err(|_| "не записан файл".to_string())?;
    }
    Ok(())
}

fn pkcs8_pem(der: &[u8]) -> String {
    pem_block("PRIVATE KEY", der)
}

fn pem_block(label: &str, der: &[u8]) -> String {
    let encoded = b64std(der);
    let mut body = String::new();
    for chunk in encoded.as_bytes().chunks(64) {
        body.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        body.push('\n');
    }
    format!("-----BEGIN {label}-----\n{body}-----END {label}-----\n")
}

fn b64url(bytes: &[u8]) -> String {
    b64_encode(bytes, true)
}

fn b64std(bytes: &[u8]) -> String {
    b64_encode(bytes, false)
}

fn b64_encode(bytes: &[u8], url: bool) -> String {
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
fn b64url_decode(text: &str) -> Result<Vec<u8>, ()> {
    b64_decode(text, true)
}

#[cfg(test)]
fn b64_decode(text: &str, url: bool) -> Result<Vec<u8>, ()> {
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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};

    use hyper::body::Incoming;
    use hyper::server::conn::http1 as server_http;
    use hyper::service::service_fn;
    use hyper::{Response, StatusCode};
    use ring::rand::SecureRandom;
    use rustls::pki_types::CertificateDer;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn renews_inside_thirty_days() {
        let now = 1_700_000_000;
        assert!(due(now + 29 * 24 * 60 * 60, now));
        assert!(!due(now + 31 * 24 * 60 * 60, now));
    }

    #[test]
    fn foreign_token_is_not_the_key() {
        let board = ChallengeBoard::new();
        board.insert("real-token", "real-token.thumb".into());
        assert!(challenge(&board, &Method::GET, "/.well-known/acme-challenge/other").is_none());
        assert_eq!(
            challenge(
                &board,
                &Method::GET,
                "/.well-known/acme-challenge/real-token"
            )
            .as_deref(),
            Some("real-token.thumb")
        );
        board.remove("real-token");
        assert!(challenge(
            &board,
            &Method::GET,
            "/.well-known/acme-challenge/real-token"
        )
        .is_none());
    }

    #[tokio::test]
    async fn missing_terms_and_dns_challenge_do_not_start() {
        let terms = sample_config("http://127.0.0.1:9/directory", "state", false, "http-01");
        let err = load_text(&terms).unwrap_err().to_string();
        assert!(err.contains("accept_terms_of_service"), "{err}");
        let dns = sample_config("http://127.0.0.1:9/directory", "state", true, "dns");
        let err = load_text(&dns).unwrap_err().to_string();
        assert!(err.contains("ещё не принимается"), "{err}");
        let http = sample_config("http://example.test/directory", "state", true, "http-01");
        let err = load_text(&http).unwrap_err().to_string();
        assert!(err.contains("https"), "{err}");
    }

    #[tokio::test]
    async fn issues_and_reuses_the_account() {
        let ca = FakeCa::start(false).await;
        let dir = tempfile::tempdir().unwrap();
        let running = boot_server(&ca, dir.path()).await;
        ca.set_plain(running.addrs[0].port());
        let (body, _) = wait_https(&ca, running.addrs[1]).await;
        assert_eq!(body, "файл\n");
        assert_eq!(ca.accounts(), 1);
        let foreign = plain_get(
            running.addrs[0],
            "/.well-known/acme-challenge/not-a-real-token",
        )
        .await;
        assert_eq!(foreign.0, 404);
        assert_eq!(foreign.1, "не найдено\n");
        let page = plain_get(running.addrs[0], "/").await;
        assert_eq!(page.1, "файл\n");
        running.stop().await;
        let running = boot_server(&ca, dir.path()).await;
        ca.set_plain(running.addrs[0].port());
        let (body, _) = wait_https(&ca, running.addrs[1]).await;
        assert_eq!(body, "файл\n");
        assert_eq!(ca.accounts(), 1);
        running.stop().await;
    }

    #[tokio::test]
    async fn replaces_a_certificate_inside_thirty_days() {
        let ca = FakeCa::start(true).await;
        let dir = tempfile::tempdir().unwrap();
        let running = boot_server(&ca, dir.path()).await;
        ca.set_plain(running.addrs[0].port());
        let now = unix_now();
        let (body, not_after) = wait_long(&ca, running.addrs[1], now).await;
        assert_eq!(body, "файл\n");
        assert!(not_after > now + 40 * 24 * 60 * 60, "{not_after}");
        assert_eq!(ca.accounts(), 1);
        assert_eq!(ca.orders(), 2);
        running.stop().await;
    }

    fn sample_config(uri: &str, state: &str, terms: bool, challenge: &str) -> String {
        let terms = if terms {
            "accept_terms_of_service;"
        } else {
            ""
        };
        format!(
            "events {{ worker_connections 64; }}
http {{
    acme_issuer test {{
        uri {uri};
        state_path {state};
        {terms}
        challenge {challenge};
    }}
    server {{
        listen 127.0.0.1:9 ssl;
        server_name localhost;
        acme_certificate test;
        root public;
        index index.html;
    }}
    server {{
        listen 127.0.0.1:80;
        server_name localhost;
        root public;
        index index.html;
    }}
}}
"
        )
    }

    fn load_text(text: &str) -> Result<crate::config::Config, crate::config::ConfigError> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(&path)
    }

    struct Running {
        addrs: Vec<SocketAddr>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    async fn boot_server(ca: &FakeCa, dir: &Path) -> Running {
        let public = dir.join("public");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::write(public.join("index.html"), "файл\n").unwrap();
        let state = dir.join("state");
        let text = format!(
            "events {{ worker_connections 64; }}
http {{
    acme_issuer test {{
        uri {};
        state_path \"{}\";
        accept_terms_of_service;
        challenge http-01;
    }}
    server {{
        listen 127.0.0.1:0;
        server_name localhost;
        root \"{}\";
        index index.html;
    }}
    server {{
        listen 127.0.0.2:0 ssl default_server;
        server_name localhost;
        acme_certificate test;
        root \"{}\";
        index index.html;
    }}
}}
",
            ca.directory,
            conf_path(&state),
            conf_path(&public),
            conf_path(&public),
        );
        let path = dir.join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addrs = server.local_addrs();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        Running {
            addrs,
            shutdown,
            task,
        }
    }

    fn conf_path(path: &Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    async fn wait_https(ca: &FakeCa, addr: SocketAddr) -> (String, i64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        let mut last = String::from("нет сертификата");
        while std::time::Instant::now() < deadline {
            match https_get(&ca.ca_der, addr).await {
                Ok(value) => return value,
                Err(err) => last = err,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{last}");
    }

    async fn wait_long(ca: &FakeCa, addr: SocketAddr, now: i64) -> (String, i64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        let mut last = String::from("сертификат не сменился");
        while std::time::Instant::now() < deadline {
            match https_get(&ca.ca_der, addr).await {
                Ok((body, not_after)) if not_after > now + 40 * 24 * 60 * 60 => {
                    return (body, not_after)
                }
                Ok((_, not_after)) => last = format!("короткий {not_after}"),
                Err(err) => last = err,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{last}; заказы {}", ca.orders());
    }

    async fn https_get(ca_der: &[u8], addr: SocketAddr) -> Result<(String, i64), String> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .map_err(|_| "корень".to_string())?;
        let versions: &[&SupportedProtocolVersion] =
            &[&rustls::version::TLS12, &rustls::version::TLS13];
        let config = ClientConfig::builder_with_provider(tls::ring_provider())
            .with_protocol_versions(versions)
            .map_err(|_| "tls".to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|err| err.to_string())?;
        let name = ServerName::try_from("localhost").map_err(|_| "имя".to_string())?;
        let stream = connector
            .connect(name, tcp)
            .await
            .map_err(|err| err.to_string())?;
        let der = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .ok_or("нет сертификата")?
            .as_ref()
            .to_vec();
        let not_after = not_after_unix(&der)?;
        let io = TokioIo::new(stream);
        let (mut sender, connection) = http1::Builder::new()
            .handshake(io)
            .await
            .map_err(|err| err.to_string())?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = Request::builder()
            .uri("/")
            .header(header::HOST, "localhost")
            .body(Full::new(Bytes::new()))
            .map_err(|err| err.to_string())?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|err| err.to_string())?;
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|err| err.to_string())?
            .to_bytes();
        let body = String::from_utf8(bytes.to_vec()).map_err(|_| "тело".to_string())?;
        Ok((body, not_after))
    }

    async fn plain_get(addr: SocketAddr, path: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        let status = text
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        (status, body)
    }

    struct FakeCa {
        directory: String,
        ca_der: Vec<u8>,
        plain: Arc<AtomicU16>,
        accounts: Arc<AtomicU32>,
        orders: Arc<AtomicU32>,
        task: tokio::task::JoinHandle<()>,
    }

    impl FakeCa {
        async fn start(short_first: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let directory = format!("http://127.0.0.1:{port}/directory");
            let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut ca_params = rcgen::CertificateParams::new(vec!["Test CA".to_string()]).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            ca_params.distinguished_name = rcgen::DistinguishedName::new();
            ca_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Test CA");
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let ca_der = ca_cert.der().as_ref().to_vec();
            let plain = Arc::new(AtomicU16::new(0));
            let accounts = Arc::new(AtomicU32::new(0));
            let orders = Arc::new(AtomicU32::new(0));
            let state = Arc::new(CaState {
                base: format!("http://127.0.0.1:{port}"),
                short_first,
                ca_params,
                ca_key,
                ca_pem: ca_cert.pem(),
                nonce: Mutex::new(String::new()),
                accounts: Mutex::new(HashMap::new()),
                orders: Mutex::new(HashMap::new()),
                account_count: Arc::clone(&accounts),
                order_count: Arc::clone(&orders),
                plain: Arc::clone(&plain),
            });
            let task = tokio::spawn(async move {
                loop {
                    let Ok((socket, _)) = listener.accept().await else {
                        break;
                    };
                    let state = Arc::clone(&state);
                    tokio::spawn(async move {
                        let io = TokioIo::new(socket);
                        let service = service_fn(move |request| {
                            let state = Arc::clone(&state);
                            async move { Ok::<_, Infallible>(handle_ca(request, state).await) }
                        });
                        let _ = server_http::Builder::new()
                            .serve_connection(io, service)
                            .await;
                    });
                }
            });
            Self {
                directory,
                ca_der,
                plain,
                accounts,
                orders,
                task,
            }
        }

        fn set_plain(&self, port: u16) {
            self.plain.store(port, Ordering::Relaxed);
        }

        fn accounts(&self) -> u32 {
            self.accounts.load(Ordering::Relaxed)
        }

        fn orders(&self) -> u32 {
            self.orders.load(Ordering::Relaxed)
        }
    }

    impl Drop for FakeCa {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    struct CaState {
        base: String,
        short_first: bool,
        ca_params: rcgen::CertificateParams,
        ca_key: rcgen::KeyPair,
        ca_pem: String,
        nonce: Mutex<String>,
        accounts: Mutex<HashMap<String, CaAccount>>,
        orders: Mutex<HashMap<String, CaOrder>>,
        account_count: Arc<AtomicU32>,
        order_count: Arc<AtomicU32>,
        plain: Arc<AtomicU16>,
    }

    struct CaAccount {
        url: String,
        x: String,
        y: String,
    }

    struct CaOrder {
        token: String,
        thumb: String,
        names: Vec<String>,
        status: String,
        cert_pem: Option<String>,
    }

    async fn handle_ca(request: Request<Incoming>, state: Arc<CaState>) -> Response<Full<Bytes>> {
        let path = request.uri().path().to_string();
        let method = request.method().clone();
        let body = request
            .into_body()
            .collect()
            .await
            .map(|collected| collected.to_bytes().to_vec())
            .unwrap_or_default();
        let nonce = next_nonce(&state);
        if path == "/directory" && method == Method::GET {
            let value = json!({
                "newNonce": format!("{}/new-nonce", state.base),
                "newAccount": format!("{}/new-account", state.base),
                "newOrder": format!("{}/new-order", state.base),
            });
            return ca_json(&state, StatusCode::OK, None, value.to_string());
        }
        if path == "/new-nonce" {
            return ca_json(&state, StatusCode::NO_CONTENT, None, String::new());
        }
        let opened = match open_jws(&body) {
            Ok(opened) => opened,
            Err(_) => return ca_problem(&state, "urn:ietf:params:acme:error:malformed"),
        };
        if opened.protected.get("nonce").and_then(Value::as_str) != Some(nonce.as_str())
            && !nonce.is_empty()
        {
            return ca_problem(&state, "urn:ietf:params:acme:error:badNonce");
        }
        let protected_url = opened
            .protected
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !protected_url.ends_with(&path) {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        }
        let (x, y) = if let Some(jwk) = opened.protected.get("jwk") {
            let x = jwk
                .get("x")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let y = jwk
                .get("y")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            (x, y)
        } else if let Some(kid) = opened.protected.get("kid").and_then(Value::as_str) {
            let accounts = state.accounts.lock().unwrap_or_else(|err| err.into_inner());
            let Some(account) = accounts.values().find(|account| account.url == kid) else {
                return ca_problem(&state, "urn:ietf:params:acme:error:accountDoesNotExist");
            };
            (account.x.clone(), account.y.clone())
        } else {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        };
        if verify_es256(&x, &y, &opened).is_err() {
            return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
        }
        if path == "/new-account" && method == Method::POST {
            return new_account(&state, &x, &y);
        }
        if path == "/new-order" && method == Method::POST {
            return new_order(&state, &opened.payload, &x, &y);
        }
        if let Some(id) = path.strip_prefix("/authz/") {
            if method != Method::POST {
                return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
            }
            return authz_json(&state, id);
        }
        if let Some(id) = path.strip_prefix("/chall/") {
            if method != Method::POST {
                return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
            }
            return accept_challenge(&state, id).await;
        }
        if let Some(id) = path.strip_prefix("/order/") {
            if method != Method::POST {
                return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
            }
            return order_json(&state, id);
        }
        if let Some(id) = path.strip_prefix("/finalize/") {
            if method != Method::POST {
                return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
            }
            return finalize_order(&state, id, &opened.payload);
        }
        if let Some(id) = path.strip_prefix("/cert/") {
            let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
            let Some(order) = orders.get(id) else {
                return ca_problem(&state, "urn:ietf:params:acme:error:malformed");
            };
            let Some(pem) = order.cert_pem.clone() else {
                return ca_problem(&state, "urn:ietf:params:acme:error:orderNotReady");
            };
            return ca_text(
                &state,
                StatusCode::OK,
                "application/pem-certificate-chain",
                pem,
            );
        }
        ca_problem(&state, "urn:ietf:params:acme:error:malformed")
    }

    fn new_account(state: &CaState, x: &str, y: &str) -> Response<Full<Bytes>> {
        let thumb = jwk_thumbprint(x, y);
        let mut accounts = state.accounts.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(account) = accounts.get(&thumb) {
            return ca_json(
                state,
                StatusCode::OK,
                Some(account.url.clone()),
                r#"{"status":"valid"}"#.into(),
            );
        }
        let id = state.account_count.fetch_add(1, Ordering::Relaxed) + 1;
        let url = format!("{}/acct/{id}", state.base);
        accounts.insert(
            thumb,
            CaAccount {
                url: url.clone(),
                x: x.to_string(),
                y: y.to_string(),
            },
        );
        ca_json(
            state,
            StatusCode::CREATED,
            Some(url),
            r#"{"status":"valid"}"#.into(),
        )
    }

    fn new_order(state: &CaState, payload: &[u8], x: &str, y: &str) -> Response<Full<Bytes>> {
        let thumb = jwk_thumbprint(x, y);
        let accounts = state.accounts.lock().unwrap_or_else(|err| err.into_inner());
        if !accounts.contains_key(&thumb) {
            return ca_problem(state, "urn:ietf:params:acme:error:accountDoesNotExist");
        }
        drop(accounts);
        let value: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
        let names: Vec<String> = value
            .get("identifiers")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.get("value")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let id = state.order_count.fetch_add(1, Ordering::Relaxed) + 1;
        let id = id.to_string();
        let token = random_b64(16);
        state
            .orders
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .insert(
                id.clone(),
                CaOrder {
                    token,
                    thumb,
                    names,
                    status: "pending".into(),
                    cert_pem: None,
                },
            );
        let body = json!({
            "status": "pending",
            "authorizations": [format!("{}/authz/{id}", state.base)],
            "finalize": format!("{}/finalize/{id}", state.base),
            "url": format!("{}/order/{id}", state.base),
        });
        ca_json(
            state,
            StatusCode::CREATED,
            Some(format!("{}/order/{id}", state.base)),
            body.to_string(),
        )
    }

    fn authz_json(state: &CaState, id: &str) -> Response<Full<Bytes>> {
        let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
        let Some(order) = orders.get(id) else {
            return ca_problem(state, "urn:ietf:params:acme:error:malformed");
        };
        let name = order.names.first().cloned().unwrap_or_default();
        let status = if order.status == "pending" {
            "pending"
        } else {
            "valid"
        };
        let body = json!({
            "status": status,
            "identifier": {"type": "dns", "value": name},
            "challenges": [{
                "type": "http-01",
                "url": format!("{}/chall/{id}", state.base),
                "token": order.token,
                "status": status,
            }],
        });
        ca_json(state, StatusCode::OK, None, body.to_string())
    }

    async fn accept_challenge(state: &Arc<CaState>, id: &str) -> Response<Full<Bytes>> {
        let (token, thumb, name) = {
            let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
            let Some(order) = orders.get(id) else {
                return ca_problem(state, "urn:ietf:params:acme:error:malformed");
            };
            (
                order.token.clone(),
                order.thumb.clone(),
                order
                    .names
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "localhost".into()),
            )
        };
        let expected = format!("{token}.{thumb}");
        let mut seen = String::new();
        for _ in 0..30 {
            let port = state.plain.load(Ordering::Relaxed);
            if port != 0 {
                if let Ok(body) = fetch_challenge(port, &token, &name).await {
                    seen = body;
                    if seen == expected {
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if seen != expected {
            return ca_problem(state, "urn:ietf:params:acme:error:unauthorized");
        }
        if let Some(order) = state
            .orders
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get_mut(id)
        {
            order.status = "ready".into();
        }
        authz_json(state, id)
    }

    async fn fetch_challenge(port: u16, token: &str, host: &str) -> Result<String, ()> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|_| ())?;
        let request = format!(
            "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.map_err(|_| ())?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.map_err(|_| ())?;
        let text = String::from_utf8_lossy(&buf).to_string();
        if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
            return Err(());
        }
        Ok(text
            .split("\r\n\r\n")
            .nth(1)
            .unwrap_or("")
            .trim()
            .to_string())
    }

    fn order_json(state: &CaState, id: &str) -> Response<Full<Bytes>> {
        let orders = state.orders.lock().unwrap_or_else(|err| err.into_inner());
        let Some(order) = orders.get(id) else {
            return ca_problem(state, "urn:ietf:params:acme:error:malformed");
        };
        let mut body = json!({
            "status": order.status,
            "url": format!("{}/order/{id}", state.base),
            "finalize": format!("{}/finalize/{id}", state.base),
        });
        if order.cert_pem.is_some() {
            body["certificate"] = json!(format!("{}/cert/{id}", state.base));
            body["status"] = json!("valid");
        }
        ca_json(state, StatusCode::OK, None, body.to_string())
    }

    fn finalize_order(state: &CaState, id: &str, payload: &[u8]) -> Response<Full<Bytes>> {
        let value: Value = serde_json::from_slice(payload).unwrap_or(Value::Null);
        let csr_b64 = value.get("csr").and_then(Value::as_str).unwrap_or("");
        let csr_der = b64url_decode(csr_b64).unwrap_or_default();
        let csr = rustls::pki_types::CertificateSigningRequestDer::from(csr_der);
        let mut parsed = match rcgen::CertificateSigningRequestParams::from_der(&csr) {
            Ok(parsed) => parsed,
            Err(_) => return ca_problem(state, "urn:ietf:params:acme:error:badCSR"),
        };
        let now = unix_now();
        let issued = state.order_count.load(Ordering::Relaxed);
        let short = state.short_first && issued <= 1;
        let when = if short {
            now + 10 * 24 * 60 * 60
        } else {
            now + 90 * 24 * 60 * 60
        };
        parsed.params.not_before = time::OffsetDateTime::from_unix_timestamp(now - 3600).unwrap();
        parsed.params.not_after = time::OffsetDateTime::from_unix_timestamp(when).unwrap();
        let issuer = rcgen::Issuer::from_params(&state.ca_params, &state.ca_key);
        let cert = match parsed.signed_by(&issuer) {
            Ok(cert) => cert,
            Err(_) => return ca_problem(state, "urn:ietf:params:acme:error:badCSR"),
        };
        let pem = format!("{}{}", cert.pem(), state.ca_pem);
        if let Some(order) = state
            .orders
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get_mut(id)
        {
            order.status = "valid".into();
            order.cert_pem = Some(pem);
        }
        order_json(state, id)
    }

    struct Opened {
        protected: Value,
        protected_b64: String,
        payload_b64: String,
        payload: Vec<u8>,
        signature: Vec<u8>,
    }

    fn open_jws(body: &[u8]) -> Result<Opened, ()> {
        let value: Value = serde_json::from_slice(body).map_err(|_| ())?;
        let protected_b64 = value
            .get("protected")
            .and_then(Value::as_str)
            .ok_or(())?
            .to_string();
        let payload_b64 = value
            .get("payload")
            .and_then(Value::as_str)
            .ok_or(())?
            .to_string();
        let signature = b64url_decode(value.get("signature").and_then(Value::as_str).ok_or(())?)?;
        let protected = serde_json::from_slice(&b64url_decode(&protected_b64)?).map_err(|_| ())?;
        let payload = b64url_decode(&payload_b64)?;
        Ok(Opened {
            protected,
            protected_b64,
            payload_b64,
            payload,
            signature,
        })
    }

    fn verify_es256(x: &str, y: &str, opened: &Opened) -> Result<(), ()> {
        let x = b64url_decode(x)?;
        let y = b64url_decode(y)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(());
        }
        let mut public = vec![0x04];
        public.extend(x);
        public.extend(y);
        let key = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            public,
        );
        let message = format!("{}.{}", opened.protected_b64, opened.payload_b64);
        key.verify(message.as_bytes(), &opened.signature)
            .map_err(|_| ())
    }

    fn next_nonce(state: &CaState) -> String {
        let mut nonce = state.nonce.lock().unwrap_or_else(|err| err.into_inner());
        let current = nonce.clone();
        *nonce = random_b64(16);
        current
    }

    fn random_b64(size: usize) -> String {
        let mut bytes = vec![0u8; size];
        let rng = SystemRandom::new();
        rng.fill(&mut bytes).expect("rng");
        b64url(&bytes)
    }

    fn ca_problem(state: &CaState, kind: &str) -> Response<Full<Bytes>> {
        ca_json(
            state,
            StatusCode::BAD_REQUEST,
            None,
            json!({"type": kind}).to_string(),
        )
    }

    fn ca_json(
        state: &CaState,
        status: StatusCode,
        location: Option<String>,
        body: String,
    ) -> Response<Full<Bytes>> {
        ca_text(state, status, "application/json", body).tap_location(location)
    }

    fn ca_text(
        state: &CaState,
        status: StatusCode,
        content_type: &str,
        body: String,
    ) -> Response<Full<Bytes>> {
        let nonce = state
            .nonce
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let mut response = Response::new(Full::new(Bytes::from(body)));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_str(content_type)
                .unwrap_or(header::HeaderValue::from_static("application/json")),
        );
        if let Ok(value) = header::HeaderValue::from_str(&nonce) {
            response.headers_mut().insert("replay-nonce", value);
        }
        response
    }

    trait TapLocation {
        fn tap_location(self, location: Option<String>) -> Self;
    }

    impl TapLocation for Response<Full<Bytes>> {
        fn tap_location(mut self, location: Option<String>) -> Self {
            if let Some(location) = location {
                if let Ok(value) = header::HeaderValue::from_str(&location) {
                    self.headers_mut().insert(header::LOCATION, value);
                }
            }
            self
        }
    }

    #[tokio::test]
    async fn trace_order_http_hierarchy_is_safe() {
        let state = tempfile::tempdir().unwrap();
        let setup = crate::tls::build_waiting(true, true, None, false).unwrap();
        let job = Job {
            directory: "not-a-url?token=ACME-CANARY-TOKEN".into(),
            state: state.path().to_path_buf(),
            contact: None,
            account_key: None,
            names: vec!["trace.example".into()],
            slots: setup.slots,
            default_server: true,
        };
        let board = ChallengeBoard::new();
        let stop = CancellationToken::new();
        let (mut root, capture) = crate::trace::build_test_root("acme.renew", 0, None, true, 0, 64);
        root.set_bool("background", true);
        set_domains(&mut root, &job.names);
        let root_span_id = root.context().span_id;
        let context = root.context();
        let result = crate::trace::in_context(context, ensure(&job, &board, &stop)).await;
        let message = result
            .as_ref()
            .expect_err("невалидный directory должен упасть");
        assert!(!message.contains("ACME-CANARY"));
        finish_acme_result(root, &result);

        let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
        let spans = &batches[0].spans;
        let renew = spans
            .iter()
            .find(|span| span.name == "acme.renew")
            .expect("нет acme.renew");
        let order = spans
            .iter()
            .find(|span| span.name == "acme.order")
            .expect("нет acme.order");
        let http = spans
            .iter()
            .find(|span| span.name == "acme.http")
            .expect("нет acme.http");
        assert_eq!(renew.span_id, root_span_id);
        assert_eq!(order.parent_span_id, Some(root_span_id));
        assert_eq!(http.parent_span_id, Some(order.span_id));
        assert_eq!(renew.outcome, "error");
        assert_eq!(order.outcome, "error");
        assert_eq!(http.outcome, "error");
        for span in spans {
            for attribute in &span.attributes {
                let rendered = format!("{:?}", attribute.value);
                assert!(!rendered.contains("ACME-CANARY"), "{attribute:?}");
                assert!(!rendered.contains("not-a-url"), "{attribute:?}");
            }
        }
        assert!(order.attributes.iter().any(|attribute| {
            attribute.key == "error.kind"
                && attribute.value == crate::trace::AttributeValue::Str("protocol".into())
        }));
        assert!(http.attributes.iter().any(|attribute| {
            attribute.key == "http.request.method"
                && attribute.value == crate::trace::AttributeValue::Str("GET".into())
        }));
        assert!(http.attributes.iter().any(|attribute| {
            attribute.key == "acme.phase"
                && attribute.value == crate::trace::AttributeValue::Str("directory".into())
        }));
    }
}
