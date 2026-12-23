use super::*;

pub(super) struct AccountMaterial {
    pub(super) pkcs8: Vec<u8>,
    pub(super) x: String,
    pub(super) y: String,
    pub(super) thumb: String,
}

pub(super) fn account_material(job: &Job) -> Result<AccountMaterial, String> {
    if job.memory_only() && job.account_key.is_none() {
        let mut memory = job.lock_memory();
        let pkcs8 = if let Some(pem) = memory.account_pem.clone() {
            let key = PrivatePkcs8KeyDer::from_pem_slice(&pem)
                .map_err(|_| "ключ аккаунта не PKCS8".to_string())?;
            key.secret_pkcs8_der().to_vec()
        } else {
            let pkcs8 = generate_pkcs8()?;
            memory.account_pem = Some(pkcs8_pem(&pkcs8).into_bytes());
            pkcs8
        };
        return material_from_pkcs8(pkcs8);
    }
    let path = job
        .account_key
        .clone()
        .unwrap_or_else(|| job.state.as_ref().expect("state_path").join("account.pem"));
    let pkcs8 = if path.is_file() {
        load_pkcs8(&path)?
    } else if job.account_key.is_some() {
        return Err("не прочитан ключ аккаунта".into());
    } else {
        let pkcs8 = generate_pkcs8()?;
        atomic_write_private(&path, pkcs8_pem(&pkcs8).as_bytes())?;
        pkcs8
    };
    material_from_pkcs8(pkcs8)
}

pub(super) fn generate_pkcs8() -> Result<Vec<u8>, String> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| "ключ аккаунта".to_string())?;
    Ok(doc.as_ref().to_vec())
}

pub(super) fn load_pkcs8(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|_| "не прочитан ключ аккаунта".to_string())?;
    let key = PrivatePkcs8KeyDer::from_pem_slice(&bytes)
        .map_err(|_| "ключ аккаунта не PKCS8".to_string())?;
    Ok(key.secret_pkcs8_der().to_vec())
}

pub(super) fn material_from_pkcs8(pkcs8: Vec<u8>) -> Result<AccountMaterial, String> {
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

pub(super) fn jwk_thumbprint(x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let digest = ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes());
    b64url(digest.as_ref())
}

pub(super) async fn fresh_nonce(url: &str) -> Result<String, String> {
    let reply = http_exchange("GET", url, None, None, "nonce").await?;
    reply.nonce.ok_or("nonce".to_string())
}

pub(super) async fn register(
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

pub(super) async fn signed_json(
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

pub(super) async fn signed_body(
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

pub(super) async fn signed_post(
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

pub(super) fn bad_nonce(reply: &HttpReply) -> bool {
    reply.status == 400 && problem(&reply.body).contains("badNonce")
}

pub(super) fn problem(body: &[u8]) -> String {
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

pub(super) async fn signed_post_once(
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
