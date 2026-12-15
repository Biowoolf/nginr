//! `otel`/`otel_exporter`: JSON-спан HTTP-запроса и POST на OTLP endpoint.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{header, Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::vars::OtelUrl;

pub(super) fn trace_len(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Поля одного span. Тело, Authorization, Cookie и Set-Cookie сюда не входят.
pub struct SpanNote {
    pub service: String,
    pub name: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub attributes: Vec<(String, String)>,
    pub resource: Vec<(String, String)>,
    pub endpoint: Option<OtelUrl>,
}

/// Запись после ответа. POST уходит отдельной задачей и не держит клиента.
pub fn emit_span(note: SpanNote) {
    tracing::info!(
        target: "otel",
        service = %note.service,
        name = %note.name,
        method = %note.method,
        path = %note.path,
        status = note.status,
        duration_ms = note.duration_ms,
        "span"
    );
    let Some(endpoint) = note.endpoint.clone() else {
        return;
    };
    let body = span_json(&note);
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(1), post_span(endpoint, body)).await;
    });
}

fn span_json(note: &SpanNote) -> Vec<u8> {
    let value = serde_json::json!({
        "service": note.service,
        "name": note.name,
        "method": note.method,
        "path": note.path,
        "status": note.status,
        "duration_ms": note.duration_ms,
        "attributes": pair_map(&note.attributes),
        "resource": pair_map(&note.resource),
    });
    serde_json::to_vec(&value).unwrap_or_default()
}

fn pair_map(pairs: &[(String, String)]) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    for (key, value) in pairs {
        map.insert(key.clone(), serde_json::Value::String(value.clone()));
    }
    map
}

async fn post_span(url: OtelUrl, body: Vec<u8>) -> Result<(), ()> {
    let addr = tokio::net::lookup_host((url.host.as_str(), url.port))
        .await
        .map_err(|_| ())?
        .next()
        .ok_or(())?;
    let tcp = TcpStream::connect(addr).await.map_err(|_| ())?;
    if url.https {
        let name = ServerName::try_from(url.host.clone()).map_err(|_| ())?;
        let tls = TlsConnector::from(https_client())
            .connect(name, tcp)
            .await
            .map_err(|_| ())?;
        send_post(TokioIo::new(tls), &url, body).await
    } else {
        send_post(TokioIo::new(tcp), &url, body).await
    }
}

fn https_client() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let versions: &[&SupportedProtocolVersion] =
            &[&rustls::version::TLS12, &rustls::version::TLS13];
        let config = ClientConfig::builder_with_provider(crate::tls::ring_provider())
            .with_protocol_versions(versions)
            .expect("версии tls")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }))
}

async fn send_post<IO>(io: TokioIo<IO>, url: &OtelUrl, body: Vec<u8>) -> Result<(), ()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::Builder::new().handshake(io).await.map_err(|_| ())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let host = host_header(url);
    let request = Request::builder()
        .method(Method::POST)
        .uri(&url.path)
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| ())?;
    let response = sender.send_request(request).await.map_err(|_| ())?;
    let _ = response.status();
    let _ = response.into_body().collect().await;
    Ok(())
}

fn host_header(url: &OtelUrl) -> String {
    let plain = (!url.https && url.port == 80) || (url.https && url.port == 443);
    if plain {
        return url.host.clone();
    }
    if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        format!("{}:{}", url.host, url.port)
    }
}
