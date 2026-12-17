//! Транспорт OTLP: TCP/TLS, OTLP/HTTP поверх HTTP/1.1 и OTLP/gRPC поверх HTTP/2.

use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{header, Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use super::config::{TraceCa, TraceEndpoint};

/// Классификация ошибки одной попытки экспорта. Повторяются только
/// `Transient`; `Permanent` завершает батч сразу.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ExportFailureKind {
    /// Сеть, TLS/HTTP-рукопожатие, обрыв, таймаут, HTTP 5xx/429,
    /// gRPC UNAVAILABLE(14) или DEADLINE_EXCEEDED(4).
    Transient,
    /// HTTP 4xx (кроме 429), прочие gRPC-статусы, ответ без grpc-status,
    /// неверный запрос/слишком большое сообщение.
    Permanent,
}

/// Санитизированная ошибка экспорта: без тел ответов, URL-путей и payload.
#[derive(Debug)]
pub(super) struct ExportFailure {
    kind: ExportFailureKind,
    reason: String,
}

impl ExportFailure {
    pub(super) fn transient(reason: impl Into<String>) -> Self {
        Self {
            kind: ExportFailureKind::Transient,
            reason: reason.into(),
        }
    }

    pub(super) fn permanent(reason: impl Into<String>) -> Self {
        Self {
            kind: ExportFailureKind::Permanent,
            reason: reason.into(),
        }
    }

    pub(super) fn is_transient(&self) -> bool {
        self.kind == ExportFailureKind::Transient
    }

    pub(super) fn reason(&self) -> &str {
        &self.reason
    }
}

#[allow(deprecated)] // ring без post-quantum: как в crate::tls
fn tls_client_config(alpn: &[&[u8]], custom_ca: Option<&TraceCa>) -> Arc<ClientConfig> {
    // Пользовательский CA заменяет встроенные webpki-roots: доверяем только
    // явно переданным корням, без неявного добавления системных/публичных CA.
    let roots = match custom_ca {
        Some(ca) => ca.roots().clone(),
        None => {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            roots
        }
    };
    let versions: &[&SupportedProtocolVersion] =
        &[&rustls::version::TLS12, &rustls::version::TLS13];
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("ring поддерживает TLS 1.2 и TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

/// TLS-конфиг для OTLP/HTTP: без ALPN, чтобы не форсировать h2 для HTTP/1.1.
/// Без пользовательского CA используется общий кэшированный набор webpki-roots.
fn otlp_tls_client(custom_ca: Option<&TraceCa>) -> Arc<ClientConfig> {
    match custom_ca {
        None => {
            static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
            Arc::clone(CONFIG.get_or_init(|| tls_client_config(&[], None)))
        }
        Some(ca) => tls_client_config(&[], Some(ca)),
    }
}

/// TLS-конфиг для OTLP/gRPC: ALPN только h2 (gRPC требует HTTP/2).
/// Пользовательский CA применяется и к gRPC TLS, сохраняя ALPN h2.
fn grpc_tls_client(custom_ca: Option<&TraceCa>) -> Arc<ClientConfig> {
    match custom_ca {
        None => {
            static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
            Arc::clone(CONFIG.get_or_init(|| tls_client_config(&[b"h2"], None)))
        }
        Some(ca) => tls_client_config(&[b"h2"], Some(ca)),
    }
}

/// TCP-соединение с коллектором (DNS + перебор адресов).
async fn otlp_tcp(endpoint: &TraceEndpoint) -> Result<TcpStream, String> {
    let addresses: Vec<_> = tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|_| "DNS: не удалось разрешить хост коллектора".to_string())?
        .collect();
    if addresses.is_empty() {
        return Err("DNS: у коллектора нет адресов".to_string());
    }
    let mut stream = None;
    for address in addresses {
        if let Ok(tcp) = TcpStream::connect(address).await {
            let _ = tcp.set_nodelay(true);
            stream = Some(tcp);
            break;
        }
    }
    stream.ok_or_else(|| "TCP: соединение с коллектором не установлено".to_string())
}

async fn otlp_tls(
    endpoint: &TraceEndpoint,
    tcp: TcpStream,
    config: Arc<ClientConfig>,
) -> Result<TlsStream<TcpStream>, ExportFailure> {
    let name = ServerName::try_from(endpoint.host.clone())
        .map_err(|_| ExportFailure::permanent("TLS: некорректное имя сервера"))?;
    TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|_| ExportFailure::transient("TLS: рукопожатие с коллектором не удалось"))
}

fn http_status_is_transient(status: hyper::StatusCode) -> bool {
    status.is_server_error() || status.as_u16() == 429
}

fn grpc_status_is_transient(code: u32) -> bool {
    // 4 = DEADLINE_EXCEEDED, 14 = UNAVAILABLE (opentelemetry-proto / gRPC).
    matches!(code, 4 | 14)
}

/// Один OTLP POST; ошибки санитизированы (без тел ответов и URL-путей).
/// `custom_ca` заменяет webpki-roots для HTTPS; для HTTP не используется.
pub(super) async fn post_otlp(
    endpoint: &TraceEndpoint,
    content_type: &'static str,
    body: Vec<u8>,
    custom_ca: Option<&TraceCa>,
) -> Result<(), ExportFailure> {
    let tcp = otlp_tcp(endpoint).await.map_err(ExportFailure::transient)?;
    if endpoint.https {
        let tls = otlp_tls(endpoint, tcp, otlp_tls_client(custom_ca)).await?;
        post_http(TokioIo::new(tls), endpoint, content_type, body).await
    } else {
        post_http(TokioIo::new(tcp), endpoint, content_type, body).await
    }
}

async fn post_http<IO>(
    io: TokioIo<IO>,
    endpoint: &TraceEndpoint,
    content_type: &'static str,
    body: Vec<u8>,
) -> Result<(), ExportFailure>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::Builder::new()
        .handshake(io)
        .await
        .map_err(|_| ExportFailure::transient("HTTP: рукопожатие с коллектором не удалось"))?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri(endpoint.path.as_str())
        .header(header::HOST, endpoint.host_header())
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| ExportFailure::permanent("HTTP: некорректный запрос к коллектору"))?;
    let result = match sender.send_request(request).await {
        Ok(response) => {
            let status = response.status();
            // Тело ответа OTLP/HTTP не используется; его обрыв не меняет
            // классификацию уже полученного HTTP-статуса.
            let _ = response.into_body().collect().await;
            if status.is_success() {
                Ok(())
            } else {
                let message = format!("HTTP: коллектор ответил {status}");
                if http_status_is_transient(status) {
                    Err(ExportFailure::transient(message))
                } else {
                    Err(ExportFailure::permanent(message))
                }
            }
        }
        Err(_) => Err(ExportFailure::transient(
            "HTTP: запрос к коллектору не выполнен",
        )),
    };
    connection_task.abort();
    result
}

const GRPC_TRACE_EXPORT_PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

/// OTLP/gRPC `TraceService/Export` поверх HTTP/2. `message` — уже
/// сериализованный protobuf `ExportTraceServiceRequest`; на провод уходит
/// gRPC-фрейм `[compressed=0][u32 BE length][message]`. Одно соединение на
/// POST. Успех — только HTTP 200 и `grpc-status: 0` (trailers или
/// trailers-only initial headers). Ошибки/статусы санитизированы, тело ответа
/// и payload не логируются. `custom_ca` заменяет webpki-roots для HTTPS и
/// сохраняет ALPN h2.
pub(super) async fn post_grpc(
    endpoint: &TraceEndpoint,
    message: Vec<u8>,
    custom_ca: Option<&TraceCa>,
) -> Result<(), ExportFailure> {
    post_grpc_metadata(endpoint, message, custom_ca, &[]).await
}

async fn post_grpc_metadata(
    endpoint: &TraceEndpoint,
    message: Vec<u8>,
    custom_ca: Option<&TraceCa>,
    metadata: &[(String, String)],
) -> Result<(), ExportFailure> {
    let tcp = otlp_tcp(endpoint).await.map_err(ExportFailure::transient)?;
    if endpoint.https {
        let tls = otlp_tls(endpoint, tcp, grpc_tls_client(custom_ca)).await?;
        grpc_rpc(TokioIo::new(tls), endpoint, message, metadata).await
    } else {
        grpc_rpc(TokioIo::new(tcp), endpoint, message, metadata).await
    }
}

/// OTLP/gRPC для nginx-профиля: тот же транспорт, что у TRACE-001, плюс
/// проверенные metadata заголовки. Ошибка намеренно не раскрывает payload,
/// URL или значения metadata.
pub(crate) async fn post_grpc_export(
    endpoint: &TraceEndpoint,
    message: Vec<u8>,
    custom_ca: Option<&TraceCa>,
    metadata: &[(String, String)],
) -> Result<(), ()> {
    post_grpc_metadata(endpoint, message, custom_ca, metadata)
        .await
        .map_err(|_| ())
}

async fn grpc_rpc<IO>(
    io: TokioIo<IO>,
    endpoint: &TraceEndpoint,
    message: Vec<u8>,
    metadata: &[(String, String)],
) -> Result<(), ExportFailure>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let len = u32::try_from(message.len())
        .map_err(|_| ExportFailure::permanent("gRPC: сообщение слишком велико"))?;
    let mut framed = Vec::with_capacity(5 + message.len());
    framed.push(0); // gRPC compressed flag: identity (без сжатия)
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&message);

    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    let (mut sender, connection) = builder.handshake(io).await.map_err(|_| {
        ExportFailure::transient("gRPC: HTTP/2 рукопожатие с коллектором не удалось")
    })?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let scheme = if endpoint.https { "https" } else { "http" };
    // Путь gRPC-сервиса фиксирован; endpoint.path для gRPC игнорируется.
    let uri = format!(
        "{scheme}://{}{GRPC_TRACE_EXPORT_PATH}",
        endpoint.host_header()
    );
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .header("grpc-encoding", "identity")
        .header(
            header::USER_AGENT,
            concat!("nginr/", env!("CARGO_PKG_VERSION")),
        )
        .body(Full::new(Bytes::from(framed)))
        .map_err(|_| ExportFailure::permanent("gRPC: некорректный запрос к коллектору"))?;
    for (name, value) in metadata {
        let Ok(name) = hyper::header::HeaderName::from_bytes(name.as_bytes()) else {
            return Err(ExportFailure::permanent("gRPC: некорректное имя metadata"));
        };
        let Ok(value) = hyper::header::HeaderValue::from_str(value) else {
            return Err(ExportFailure::permanent(
                "gRPC: некорректное значение metadata",
            ));
        };
        request.headers_mut().insert(name, value);
    }
    let result = match sender.send_request(request).await {
        Ok(response) => {
            let status = response.status();
            let (parts, body) = response.into_parts();
            match body.collect().await {
                Err(_) => Err(ExportFailure::transient("gRPC: обрыв ответа коллектора")),
                Ok(_) if status != hyper::StatusCode::OK => {
                    let message = format!("gRPC: коллектор ответил HTTP {status}");
                    if http_status_is_transient(status) {
                        Err(ExportFailure::transient(message))
                    } else {
                        Err(ExportFailure::permanent(message))
                    }
                }
                Ok(collected) => {
                    // grpc-status приходит в trailers обычного ответа или в
                    // initial headers trailers-only ответа.
                    let code = collected
                        .trailers()
                        .and_then(|trailers| trailers.get("grpc-status"))
                        .or_else(|| parts.headers.get("grpc-status"))
                        .and_then(|value| value.to_str().ok())
                        .and_then(|text| text.trim().parse::<u32>().ok());
                    match code {
                        Some(0) => Ok(()),
                        Some(code) if grpc_status_is_transient(code) => {
                            Err(ExportFailure::transient(format!(
                                "gRPC: коллектор вернул grpc-status {code}"
                            )))
                        }
                        Some(code) => Err(ExportFailure::permanent(format!(
                            "gRPC: коллектор вернул grpc-status {code}"
                        ))),
                        None => Err(ExportFailure::permanent(
                            "gRPC: ответ коллектора без grpc-status",
                        )),
                    }
                }
            }
        }
        Err(_) => Err(ExportFailure::transient(
            "gRPC: запрос к коллектору не выполнен",
        )),
    };
    connection_task.abort();
    result
}
