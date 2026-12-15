use super::*;

pub(super) struct HttpReply {
    pub(super) status: u16,
    pub(super) body: Vec<u8>,
    pub(super) nonce: Option<String>,
    pub(super) location: Option<String>,
}

pub(super) async fn http_exchange(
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

pub(super) struct Target {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

pub(super) fn parse_target(url: &str) -> Result<Target, String> {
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

pub(super) async fn exchange_inner(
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

pub(super) fn https_config() -> Arc<ClientConfig> {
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

pub(super) async fn send_request<IO>(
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
