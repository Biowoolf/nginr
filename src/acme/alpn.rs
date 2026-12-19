use super::*;

/// Самоподписанный сертификат TLS-ALPN-01 (RFC 8737) для одного идентификатора.
pub(super) fn challenge_certificate(
    name: &str,
    key_auth: &str,
) -> Result<rustls::sign::CertifiedKey, String> {
    let digest = ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes());
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|_| "ключ сертификата".to_string())?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()])
        .map_err(|_| "сертификат".to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .key_usages
        .push(rcgen::KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest.as_ref()));
    let cert = params
        .self_signed(&key)
        .map_err(|_| "сертификат".to_string())?;
    tls::certified_from_pem(&cert.pem(), &key.serialize_pem())
}
