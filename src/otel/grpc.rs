//! OTLP/gRPC: фиксированный путь TraceService/Export, HTTP/2 + TLS(ALPN h2)
//! и metadata. Низкоуровневый транспорт общий с TRACE-001.

use crate::trace::{post_grpc_export, TraceCa, TraceEndpoint};

pub async fn export(
    endpoint: &TraceEndpoint,
    ca: Option<&TraceCa>,
    headers: &[(String, String)],
    message: Vec<u8>,
) -> Result<(), ()> {
    post_grpc_export(endpoint, message, ca, headers).await
}
