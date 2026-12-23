use super::*;

pub(super) fn ssl_cipher_suite(name: &str) -> Option<rustls::CipherSuite> {
    Some(match name {
        "ECDHE-ECDSA-AES128-GCM-SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "ECDHE-ECDSA-AES256-GCM-SHA384" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "ECDHE-ECDSA-CHACHA20-POLY1305" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "ECDHE-RSA-AES128-GCM-SHA256" => rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        "ECDHE-RSA-AES256-GCM-SHA384" => rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        "ECDHE-RSA-CHACHA20-POLY1305" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    })
}

pub(super) fn parse_ssl_ciphers(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::CipherPolicy, ConfigError> {
    parse_tls12_ciphers("ssl_ciphers", args, placed)
}

pub(super) fn parse_tls12_ciphers(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::CipherPolicy, ConfigError> {
    let [text] = args else {
        return Err(placed.invalid(format!(
            "{name}: одно двоеточийное значение (OpenSSL-выражения не принимаются)"
        )));
    };
    if text.is_empty() {
        return Err(placed.invalid(format!(
            "{name} пуст; допустимы только точные TLS1.2-имена: {SSL_CIPHER_ALLOWLIST}; DHE-имена {SSL_DHE_SHIM:?} только SHIM+WARN"
        )));
    }
    let mut suites = Vec::new();
    let mut skipped_dhe = Vec::new();
    for token in text.split(':') {
        if token.is_empty() {
            return Err(placed.invalid(format!(
                "{name}: пустой токен; допустимы только точные TLS1.2-имена: {SSL_CIPHER_ALLOWLIST}"
            )));
        }
        if let Some(suite) = ssl_cipher_suite(token) {
            if !suites.contains(&suite) {
                suites.push(suite);
            }
            continue;
        }
        if let Some(name) = SSL_DHE_SHIM.iter().find(|name| **name == token) {
            if !skipped_dhe.contains(name) {
                skipped_dhe.push(*name);
            }
            continue;
        }
        return Err(placed.invalid(format!(
            "{name}: неизвестный или неподдерживаемый набор {token}; допустимы только точные TLS1.2-имена: {SSL_CIPHER_ALLOWLIST}; селекторы HIGH/DEFAULT/ALL, !/@/+/- и CBC/RC4/3DES не принимаются"
        )));
    }
    if suites.is_empty() {
        return Err(placed.invalid(format!(
            "{name}: не осталось ни одного поддерживаемого TLS1.2-набора (DHE отсутствует в ring); допустимы: {SSL_CIPHER_ALLOWLIST}"
        )));
    }
    Ok(crate::tls::CipherPolicy {
        suites,
        skipped_dhe,
    })
}

pub(super) fn parse_ecdh_curve(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::CurveChoice, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(
            "ssl_ecdh_curve: нужна группа или список; допустимы X25519, prime256v1/P-256, secp384r1/P-384, auto",
        ));
    }
    let joined = args.join(":");
    if joined == "auto" {
        return Ok(crate::tls::CurveChoice::Auto);
    }
    let mut curves = Vec::new();
    for token in joined.split(':') {
        let curve = match token {
            "X25519" => crate::tls::Curve::X25519,
            "prime256v1" | "secp256r1" | "P-256" => crate::tls::Curve::P256,
            "secp384r1" | "P-384" => crate::tls::Curve::P384,
            "auto" => {
                return Err(
                    placed.invalid("ssl_ecdh_curve: auto нельзя смешивать с явными группами")
                );
            }
            other => {
                return Err(placed.invalid(format!(
                    "ssl_ecdh_curve: неизвестная или неподдерживаемая группа {other}; допустимы X25519, prime256v1/P-256, secp384r1/P-384, auto"
                )));
            }
        };
        if !curves.contains(&curve) {
            curves.push(curve);
        }
    }
    if curves.is_empty() {
        return Err(placed.invalid("ssl_ecdh_curve: пустой список групп"));
    }
    Ok(crate::tls::CurveChoice::Selected(curves))
}

pub(super) fn parse_ocsp_cache(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::OcspCache, ConfigError> {
    let [text] = args else {
        return Err(placed.invalid("ssl_ocsp_cache: одна форма off|shared:name:size"));
    };
    if text == "off" {
        return Ok(crate::tls::OcspCache::Off);
    }
    if let Some(rest) = text.strip_prefix("shared:") {
        let Some((name, size)) = rest.rsplit_once(':') else {
            return Err(placed.invalid("ssl_ocsp_cache: форма shared:name:size"));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(placed.invalid("ssl_ocsp_cache: имя зоны — [A-Za-z0-9_.-]+"));
        }
        let bytes = parse_size(size).map_err(|_| {
            placed.invalid(format!(
                "ssl_ocsp_cache: shared:name:size — не размер ({size})"
            ))
        })?;
        if bytes == 0 {
            return Err(placed.invalid("ssl_ocsp_cache: shared:name:size должен быть > 0"));
        }
        let bytes = usize::try_from(bytes)
            .map_err(|_| placed.invalid("ssl_ocsp_cache: shared:name:size слишком велик"))?;
        return Ok(crate::tls::OcspCache::Shared {
            name: name.to_string(),
            bytes,
        });
    }
    Err(placed.invalid(format!(
        "ssl_ocsp_cache: неизвестная форма {text}; допустимо off|shared:name:size"
    )))
}

pub(super) fn check_ocsp_cache_zones<'a>(
    servers: impl IntoIterator<Item = &'a BuiltServer>,
) -> Result<(), ConfigError> {
    check_ocsp_cache_zone_sizes(
        servers
            .into_iter()
            .map(|server| &server.ssl_draft.ocsp_cache),
    )
}

pub(super) fn check_ocsp_cache_zone_sizes<'a>(
    caches: impl IntoIterator<Item = &'a Option<crate::tls::OcspCache>>,
) -> Result<(), ConfigError> {
    let mut sizes = std::collections::BTreeMap::new();
    for cache in caches {
        let Some(crate::tls::OcspCache::Shared { name, bytes }) = cache else {
            continue;
        };
        match sizes.get(name) {
            Some(previous) if previous != bytes => {
                return Err(ConfigError::Invalid(
                    "ssl_ocsp_cache: одно имя зоны с разным размером".into(),
                ));
            }
            None => {
                sizes.insert(name.clone(), *bytes);
            }
            _ => {}
        }
    }
    Ok(())
}

pub(super) fn parse_session_cache(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::SessionCacheConfig, ConfigError> {
    let [text] = args else {
        return Err(placed.invalid(
            "ssl_session_cache: одна форма off|none|builtin[:N]|shared:name:size (builtin и shared не смешиваются)",
        ));
    };
    match text.as_str() {
        "off" => return Ok(crate::tls::SessionCacheConfig::Off),
        "none" => return Ok(crate::tls::SessionCacheConfig::None),
        "builtin" => return Ok(crate::tls::SessionCacheConfig::Builtin(20480)),
        _ => {}
    }
    if let Some(rest) = text.strip_prefix("builtin:") {
        let max: u64 = rest.parse().map_err(|_| {
            placed.invalid(format!(
                "ssl_session_cache: builtin:N — N положительное число ({text})"
            ))
        })?;
        if max == 0 {
            return Err(placed.invalid("ssl_session_cache: builtin:N должен быть > 0"));
        }
        let max = usize::try_from(max)
            .map_err(|_| placed.invalid("ssl_session_cache: builtin:N слишком велико"))?;
        return Ok(crate::tls::SessionCacheConfig::Builtin(max));
    }
    if let Some(rest) = text.strip_prefix("shared:") {
        let Some((name, size)) = rest.rsplit_once(':') else {
            return Err(placed.invalid("ssl_session_cache: форма shared:name:size"));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(placed.invalid("ssl_session_cache: имя зоны — [A-Za-z0-9_.-]+"));
        }
        let bytes = parse_size(size).map_err(|_| {
            placed.invalid(format!(
                "ssl_session_cache: shared:name:size — не размер ({size})"
            ))
        })?;
        if bytes == 0 {
            return Err(placed.invalid("ssl_session_cache: shared:name:size должен быть > 0"));
        }
        let bytes = usize::try_from(bytes)
            .map_err(|_| placed.invalid("ssl_session_cache: shared:name:size слишком велик"))?;
        return Ok(crate::tls::SessionCacheConfig::Shared {
            name: name.to_string(),
            bytes,
        });
    }
    Err(placed.invalid(format!(
        "ssl_session_cache: неизвестная форма {text}; допустимо off|none|builtin[:N]|shared:name:size"
    )))
}

pub(super) fn parse_session_timeout(
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value = parse_time(&text)
        .map_err(|_| placed.invalid(format!("ssl_session_timeout: не время ({text})")))?;
    if value < Duration::from_secs(1) || value > Duration::from_secs(30 * 24 * 3600) {
        return Err(placed.invalid(
            "ssl_session_timeout должен быть от 1s до 30d (отдельный диапазон, без 600-секундного предела)",
        ));
    }
    Ok(value)
}

pub(super) fn is_ssl_directive(name: &str) -> bool {
    matches!(
        name,
        "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_protocols"
            | "ssl_client_certificate"
            | "ssl_trusted_certificate"
            | "ssl_verify_client"
            | "ssl_crl"
            | "ssl_ciphers"
            | "ssl_prefer_server_ciphers"
            | "ssl_ecdh_curve"
            | "ssl_session_cache"
            | "ssl_session_timeout"
            | "ssl_session_tickets"
            | "ssl_session_ticket_key"
            | "ssl_dhparam"
            | "ssl_verify_depth"
            | "ssl_stapling"
            | "ssl_stapling_file"
            | "ssl_stapling_verify"
            | "ssl_stapling_responder"
            | "ssl_ocsp"
            | "ssl_ocsp_cache"
            | "ssl_ocsp_responder"
            | "ssl_conf_command"
            | "ssl_password_file"
    )
}

/// Файл имеет приоритет над сетью. Сеть включается только при `ssl_stapling on`.
/// При `ssl_stapling_verify on` непроверенный staple не устанавливается.
/// `ssl_stapling_responder` подменяет AIA, если файла нет.
pub(super) fn http_stapling(ssl: &SslDraft, cert: &Path) -> Option<Vec<u8>> {
    crate::tls::resolve_staple(
        cert,
        ssl.stapling.as_deref(),
        ssl.stapling_enabled.unwrap_or(false),
        ssl.stapling_verify.unwrap_or(false),
        ssl.stapling_responder.as_deref(),
    )
}

/// Сетевое обновление только при `ssl_stapling on` и без `ssl_stapling_file`.
pub(super) fn network_staple_refresh(
    ssl: &SslDraft,
    cert: &Path,
    names: &[String],
    default: bool,
) -> Option<crate::tls::NetworkStaple> {
    if ssl.stapling.is_some() || !ssl.stapling_enabled.unwrap_or(false) {
        return None;
    }
    Some(crate::tls::NetworkStaple {
        cert: cert.to_path_buf(),
        names: names.to_vec(),
        default,
        verify: ssl.stapling_verify.unwrap_or(false),
        responder: ssl.stapling_responder.clone(),
    })
}

pub(super) fn set_ssl_once<T>(
    slot: &mut Option<T>,
    value: T,
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    *slot = Some(value);
    Ok(())
}

pub(super) fn apply_ssl(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    draft: &mut SslDraft,
) -> Result<(), ConfigError> {
    match name {
        "ssl_session_ticket_key" => {
            return Err(placed.invalid(
                "ssl_session_ticket_key: есть в nginx, у нас пока нет: ring Ticketer не принимает внешний ключ, общий ключ между процессами/перезапусками недостижим",
            ));
        }
        "ssl_dhparam" => {
            return Err(placed.invalid(
                "ssl_dhparam: есть в nginx, у нас пока нет: DHE/DH-параметров нет в ring provider",
            ));
        }
        "ssl_verify_depth" => {
            return Err(placed.invalid(
                "ssl_verify_depth: есть в nginx, у нас пока нет: webpki не даёт числового ограничения глубины цепочки",
            ));
        }
        "ssl_conf_command" | "ssl_password_file" => {
            return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
        }
        _ => {}
    }
    match name {
        "ssl_stapling" => {
            let on = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.stapling_enabled, on, placed, name)
        }
        "ssl_stapling_verify" => {
            let on = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.stapling_verify, on, placed, name)
        }
        "ssl_stapling_responder" => {
            let text = one_string(args, placed)?;
            if !crate::tls::ocsp_responder_url_ok(&text) {
                return Err(placed.invalid("ssl_stapling_responder"));
            }
            set_ssl_once(&mut draft.stapling_responder, text, placed, name)
        }
        "ssl_ocsp" => {
            let text = one_string(args, placed)?;
            let value = match text.as_str() {
                "on" => crate::tls::ClientOcsp::On,
                "off" => crate::tls::ClientOcsp::Off,
                "leaf" => crate::tls::ClientOcsp::Leaf,
                _ => return Err(placed.invalid("ssl_ocsp")),
            };
            set_ssl_once(&mut draft.ocsp, value, placed, name)
        }
        "ssl_ocsp_responder" => {
            let text = one_string(args, placed)?;
            if !crate::tls::ocsp_responder_url_ok(&text) {
                return Err(placed.invalid("ssl_ocsp_responder"));
            }
            set_ssl_once(&mut draft.ocsp_responder, text, placed, name)
        }
        "ssl_ocsp_cache" => {
            let value = parse_ocsp_cache(args, placed)?;
            set_ssl_once(&mut draft.ocsp_cache, value, placed, name)
        }
        "ssl_stapling_file" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            let bytes =
                std::fs::read(&path).map_err(|_| placed.invalid("ssl_stapling_file: файл"))?;
            if bytes.is_empty() || bytes.len() > 65536 {
                return Err(placed.invalid("ssl_stapling_file: файл"));
            }
            set_ssl_once(&mut draft.stapling, bytes, placed, name)
        }
        "ssl_certificate" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.certificate, path, placed, name)
        }
        "ssl_certificate_key" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.key, path, placed, name)
        }
        "ssl_protocols" => {
            let value = parse_protocols(args, placed)?;
            set_ssl_once(&mut draft.protocols, value, placed, name)
        }
        "ssl_client_certificate" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.client_ca, path, placed, name)
        }
        "ssl_trusted_certificate" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.trusted_ca, path, placed, name)
        }
        "ssl_verify_client" => {
            let text = one_string(args, placed)?;
            let value = match text.as_str() {
                "on" => crate::tls::ClientVerify::On,
                "off" => crate::tls::ClientVerify::Off,
                "optional" => crate::tls::ClientVerify::Optional,
                "optional_no_ca" => {
                    return Err(placed.invalid(
                        "ssl_verify_client optional_no_ca: есть в nginx, у нас пока нет: нужен отдельный verifier недоверенной цепочки и канал $ssl_client_* в приложение",
                    ));
                }
                _ => return Err(placed.invalid("ssl_verify_client")),
            };
            set_ssl_once(&mut draft.verify_client, value, placed, name)
        }
        "ssl_crl" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.crl, path, placed, name)
        }
        "ssl_ciphers" => {
            let value = parse_ssl_ciphers(args, placed)?;
            set_ssl_once(&mut draft.ciphers, value, placed, name)
        }
        "ssl_prefer_server_ciphers" => {
            let value = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.prefer_server_ciphers, value, placed, name)
        }
        "ssl_ecdh_curve" => {
            let value = parse_ecdh_curve(args, placed)?;
            set_ssl_once(&mut draft.curves, value, placed, name)
        }
        "ssl_session_cache" => {
            let value = parse_session_cache(args, placed)?;
            set_ssl_once(&mut draft.sessions.cache, value, placed, name)
        }
        "ssl_session_timeout" => {
            let value = parse_session_timeout(args, placed)?;
            set_ssl_once(&mut draft.sessions.timeout, value, placed, name)
        }
        "ssl_session_tickets" => {
            let value = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.sessions.tickets, value, placed, name)
        }
        _ => Err(placed.invalid(format!(
            "ssl-директива {name}: есть в nginx, у нас пока нет"
        ))),
    }
}
