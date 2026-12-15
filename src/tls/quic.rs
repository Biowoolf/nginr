//! QUIC/HTTP3: rustls `ServerConfig` только TLSv1.3 и ALPN `h3` поверх того же серверного профиля.

use super::*;

/// rustls только с TLSv1.3 и ALPN `h3`. Тот же набор сертификатов, что у TCP.
pub(crate) fn quic_rustls(setup: &TlsSetup) -> Result<ServerConfig, String> {
    let builder = ServerConfig::builder_with_provider(Arc::clone(&setup.provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| "HTTP/3 требует TLSv1.3".to_string())?;
    let builder = match &setup.client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(Arc::clone(verifier)),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(NamedCerts {
        slots: Arc::clone(&setup.slots),
    }));
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.max_early_data_size = 0;
    config.ignore_client_order = setup.ignore_client_order;
    config.session_storage = Arc::clone(&setup.session_storage);
    config.ticketer = Arc::clone(&setup.ticketer);
    config.send_tls13_tickets = setup.send_tls13_tickets;
    Ok(config)
}
