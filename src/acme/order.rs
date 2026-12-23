use super::*;

pub(super) struct Issued {
    pub(super) cert: String,
    pub(super) key: String,
}

pub(super) struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
}

pub(super) async fn place_order(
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

pub(super) async fn place_order_inner(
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
        if job.memory_only() {
            job.lock_memory().account_url = Some(url.clone());
        } else {
            atomic_write(
                &job.state.as_ref().expect("state_path").join("account.url"),
                url.as_bytes(),
            )?;
        }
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
    let mut posted: Vec<PostedChallenge> = Vec::new();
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
        let wanted = job.challenge.acme_type();
        let challenge = auth
            .get("challenges")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .find(|item| item.get("type").and_then(Value::as_str) == Some(wanted))
            })
            .ok_or_else(|| job.challenge.missing().to_string())?;
        let token = challenge
            .get("token")
            .and_then(Value::as_str)
            .ok_or("нет токена")?;
        let challenge_url = challenge
            .get("url")
            .and_then(Value::as_str)
            .ok_or("нет проверки")?;
        let key_auth = format!("{token}.{}", material.thumb);
        match job.challenge {
            ChallengeKind::Http01 => {
                board.insert(token, key_auth);
                posted.push(PostedChallenge::Http(Posted {
                    board: board.clone(),
                    token: token.to_string(),
                }));
            }
            ChallengeKind::TlsAlpn01 => {
                let name = auth
                    .get("identifier")
                    .and_then(|item| item.get("value"))
                    .and_then(Value::as_str)
                    .ok_or("authorization")?;
                let certified = challenge_certificate(name, &key_auth)?;
                job.slots.post_challenge(name, Arc::new(certified));
                posted.push(PostedChallenge::Alpn(AlpnPosted {
                    slots: Arc::clone(&job.slots),
                    name: name.to_ascii_lowercase(),
                }));
            }
            ChallengeKind::Dns01 => {
                let name = auth
                    .get("identifier")
                    .and_then(|item| item.get("value"))
                    .and_then(Value::as_str)
                    .ok_or("authorization")?;
                let dns_name = challenge_name(name);
                let txt = txt_value(&key_auth);
                board.dns_insert(&dns_name, txt.clone());
                posted.push(PostedChallenge::Dns(DnsPosted {
                    board: board.clone(),
                    name: dns_name,
                    txt,
                }));
            }
        }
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
    for item in posted {
        match item {
            PostedChallenge::Http(posted) => drop(posted),
            PostedChallenge::Alpn(posted) => drop(posted),
            PostedChallenge::Dns(posted) => drop(posted),
        }
    }
    Ok(Issued { cert, key: key_pem })
}

pub(super) fn certificate_request(names: &[String]) -> Result<(String, String), String> {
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

pub(super) async fn wait_status(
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

pub(super) async fn wait_certificate(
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

pub(super) async fn fetch_directory(url: &str) -> Result<Directory, String> {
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
