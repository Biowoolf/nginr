use super::*;
use ring::rand::SecureRandom;

pub(super) async fn imap_line<S>(
    io: &mut S,
    line: &str,
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(tokens) = imap_tokens(line) else {
        return fail_line(io, state, session, "* BAD\r\n").await;
    };
    let Some(tag) = tokens.first() else {
        return fail_line(io, state, session, "* BAD\r\n").await;
    };
    let tag = imap_tag(tag);
    let command = tokens.get(1).map(|word| word.to_ascii_uppercase());
    match command.as_deref() {
        Some("CAPABILITY") if tokens.len() == 2 => {
            let mut text = imap_capability_text(session, secure);
            text.push_str(tag);
            text.push_str(" OK\r\n");
            if send(io, &text, session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        Some("STARTTLS") if tokens.len() == 2 => {
            starttls_imap(io, secure, session, state, tag).await
        }
        Some("LOGIN") if tokens.len() == 4 => {
            if clear_blocked(session, secure) {
                return fail_line(io, state, session, &format!("{tag} NO\r\n")).await;
            }
            let attempt = Attempt::plain(
                format!("{line}\r\n").into_bytes(),
                tokens[2].clone(),
                tokens[3].clone(),
                "imap",
                state.client_cert_pem.clone(),
                state.local_addr,
            );
            login(
                io,
                session,
                peer,
                shutdown,
                attempt,
                &format!("{tag} NO\r\n"),
            )
            .await
        }
        Some("AUTHENTICATE") => {
            if tokens.len() < 3 || tokens.len() > 4 {
                return fail_line(io, state, session, &format!("{tag} BAD\r\n")).await;
            }
            imap_authenticate(io, &tokens, secure, session, peer, shutdown, state).await
        }
        Some("NOOP") if tokens.len() == 2 => {
            if send(io, &format!("{tag} OK\r\n"), session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        Some("LOGOUT") if tokens.len() == 2 => {
            let _ = send(io, &format!("{tag} OK\r\n"), session.command_timeout).await;
            Action::Stop(End::complete())
        }
        _ => fail_line(io, state, session, &format!("{tag} BAD\r\n")).await,
    }
}

/// Строка `* CAPABILITY ...` как в ngx_mail_imap_module.c: STARTTLS
/// добавляется до TLS, а в режиме `starttls only` вместе с LOGINDISABLED.
/// AUTH= идёт по маске `imap_auth` после пользовательских возможностей.
/// Команды `AUTHENTICATE` (M5) разбираются в `imap_authenticate`; биты маски
/// гейтят только CRAM-MD5/EXTERNAL, а PLAIN/LOGIN доступны всегда.
pub(super) fn imap_capability_text(session: &Session, secure: bool) -> String {
    let mut text = String::from("* CAPABILITY");
    for capability in &session.capabilities {
        text.push(' ');
        text.push_str(capability);
    }
    for name in mail_auth_names(session.imap_auth) {
        text.push_str(" AUTH=");
        text.push_str(name);
    }
    if tls_offer(session, secure) {
        text.push_str(" STARTTLS");
        if clear_blocked(session, secure) {
            text.push_str(" LOGINDISABLED");
        }
    }
    text.push_str("\r\n");
    text
}

pub(super) async fn starttls_imap<S>(
    io: &mut S,
    secure: bool,
    session: &Session,
    state: &mut State,
    tag: &str,
) -> Action
where
    S: AsyncWrite + Unpin,
{
    if !tls_offer(session, secure) {
        return fail_line(io, state, session, &format!("{tag} BAD\r\n")).await;
    }
    if send(io, &format!("{tag} OK\r\n"), session.command_timeout).await {
        Action::Upgrade
    } else {
        Action::Stop(End::error("io"))
    }
}

pub(super) fn imap_tag(tag: &str) -> &str {
    if tag
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'*')
    {
        tag
    } else {
        "*"
    }
}

pub(super) fn imap_tokens(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            return Some(out);
        }
        if let Some(stripped) = rest.strip_prefix('"') {
            let (token, next) = quoted(stripped)?;
            if !next.is_empty() && !next.starts_with(' ') {
                return None;
            }
            out.push(token);
            rest = next;
            continue;
        }
        let end = rest.find(' ').unwrap_or(rest.len());
        let token = &rest[..end];
        if token.is_empty() || token.bytes().any(|byte| byte < 0x20) {
            return None;
        }
        out.push(token.to_string());
        rest = &rest[end..];
    }
}

pub(super) fn quoted(input: &str) -> Option<(String, &str)> {
    let mut chars = input.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some((out, chars.as_str())),
            '\\' => out.push(chars.next()?),
            ch if (ch as u32) >= 0x20 => out.push(ch),
            _ => return None,
        }
    }
    None
}

// ---------------------------------------------------------------------------
// M5: IMAP AUTHENTICATE (PLAIN, LOGIN, CRAM-MD5, EXTERNAL).
//
// Протокол клиентской стороны как в ngx_mail_imap_handler.c:
// * PLAIN и LOGIN принимаются независимо от битов `imap_auth` (биты — только
//   реклама); CRAM-MD5 и EXTERNAL — только при соответствующем бите;
// * continuation-строки идут без тега, финальный ответ (успех через backend
//   либо ошибка) — с тегом исходной команды;
// * `*` в ответ на continuation прерывает обмен: tagged BAD;
// * синтаксические ошибки, невалидный base64, неизвестный или выключенный
//   битом механизм — tagged BAD (как ngx_mail_imap_handler.c: он отвечает
//   `BAD invalid command` и для неизвестного механизма, и для выключенного
//   CRAM-MD5/EXTERNAL); отказ auth_http — tagged NO (через login(reject)).
//   До TLS при starttls-only — tagged NO, как существующий LOGIN-команда в
//   этом дереве. Все ответы идут через fail_line, поэтому max_errors
//   считается как для прочих ошибок команд.
// ---------------------------------------------------------------------------

/// Один шаг SASL-обмена: либо прочитанная продолженная строка, либо уже
/// готовое действие (таймаут, shutdown, закрытие клиентом, слишком длинная
/// строка). Таймаут и отмена используют общий `read_command`, поэтому
/// command_timeout и CancellationToken работают и во время ожидания
/// continuation.
async fn imap_auth_read<S>(
    io: &mut S,
    session: &Session,
    shutdown: &CancellationToken,
) -> Result<String, Action>
where
    S: AsyncRead + Unpin,
{
    match read_command(io, session.command_timeout, shutdown).await {
        Command::Line(line) => Ok(line),
        Command::TooLong(end) | Command::End(end) => Err(Action::Stop(end)),
    }
}

/// Отправка challenge/служебной строки; ошибка записи — io-end, как у send.
async fn imap_auth_send<S>(io: &mut S, session: &Session, text: &str) -> Result<(), Action>
where
    S: AsyncWrite + Unpin,
{
    if send(io, text, session.command_timeout).await {
        Ok(())
    } else {
        Err(Action::Stop(End::error("io")))
    }
}

/// Строгий base64 SASL: только алфавит RFC 4648 и завершающие `=`, без
/// пробелов/переводов строк/прочих символов. Длина 4n+1 невозможна;
/// отсутствующее выравнивание допускается (как в общем base64_decode).
pub(super) fn imap_b64(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return None;
    }
    let valid = bytes
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
    if !valid {
        return None;
    }
    crate::access::base64_decode(input)
}

/// SASL initial-response: `=` означает намеренно пустой ответ (RFC 4959);
/// пустая строка/невалидный base64 — ошибка.
pub(super) fn imap_initial_response(token: &str) -> Option<Vec<u8>> {
    if token == "=" {
        Some(Vec::new())
    } else {
        imap_b64(token)
    }
}

/// Разбор декодированного SASL PLAIN: `[authzid] NUL authcid NUL passwd`.
/// Та же семантика, что у `auth::decode_plain`, но над уже декодированными
/// байтами (нужно для initial-response `=`). Пустой authzid допустим.
pub(super) fn imap_plain_payload(bytes: &[u8]) -> Option<(String, String)> {
    let mut parts = bytes.split(|byte| *byte == 0);
    let first = parts.next()?;
    let second = parts.next()?;
    let third = parts.next();
    if parts.next().is_some() {
        return None;
    }
    let (user, pass) = if let Some(third) = third {
        (second, third)
    } else {
        (first, second)
    };
    Some((utf8_clean(user)?, utf8_clean(pass)?))
}

/// Разбор ответа CRAM-MD5: `username SP 32-hex`. Разделитель — первый
/// пробел, как в nginx (`ngx_mail_auth_cram_md5`) и в POP3/SMTP этого дерева:
/// остаток после него обязан быть ровно 32 ASCII hex-символа, поэтому имя с
/// пробелом не проходит. Регистр digest сохраняется как есть — проверка
/// принадлежит auth_http/backend, мы его не пересчитываем.
pub(super) fn imap_cram_response(bytes: &[u8]) -> Option<(String, String)> {
    let text = utf8_clean(bytes)?;
    let (user, digest) = text.split_once(' ')?;
    if digest.len() != 32 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((user.to_string(), digest.to_string()))
}

/// Локальный base64-encoder: общий `crate::access::base64_encode` в этом
/// дереве скомпилирован только под cfg(test), поэтому для challenge нужен
/// собственный (алфавит и паддинг — стандартный RFC 4648, без CRLF).
pub(super) fn imap_b64_encode(input: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let packed = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(ALPHA[((packed >> 18) & 0x3f) as usize] as char);
        out.push(ALPHA[((packed >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHA[((packed >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHA[(packed & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Salt CRAM-MD5 на соединение в том виде, в котором его хранит nginx
/// (`s->salt`): сырой challenge `<hex.time@server_name>` без CRLF. Клиенту
/// уходит `+ <base64(salt)>`, а в `Auth-Salt` — тот же сырой salt, что и в
/// nginx (`ngx_mail_auth_http_create_request` копирует `s->salt`). Генерируется
/// лениво при первой команде CRAM-MD5 и переиспользуется для всех
/// последующих попыток этого соединения.
///
/// Поля `imap_salt` в общем `State` пока нет (protocol.rs — shared-зона
/// lead'а). Временно используем `pop3_salt`: это per-connection слот соли,
/// который заполняет только POP3-greeting, а IMAP-сессия POP3-команд не
/// исполняет, поэтому пересечения по протоколу нет. При добавлении
/// `imap_salt: Option<String>` в State достаточно заменить обращения здесь.
fn imap_cram_salt(state: &mut State, session: &Session) -> Option<String> {
    if let Some(salt) = &state.pop3_salt {
        return Some(salt.clone());
    }
    let mut random = [0u8; 16];
    let rng = ring::rand::SystemRandom::new();
    rng.fill(&mut random).ok()?;
    let first = u64::from_be_bytes(random[..8].try_into().ok()?);
    let second = u64::from_be_bytes(random[8..].try_into().ok()?);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let time = now as u32;
    let name = session
        .server_name
        .as_deref()
        .filter(|name| !name.is_empty() && header_safe(name))
        .unwrap_or("nginr");
    let salt = format!("<{first:016x}{second:016x}.{time:08x}@{name}>");
    if !header_safe(&salt) {
        return None;
    }
    state.pop3_salt = Some(salt.clone());
    Some(salt)
}

/// Reauth-команда backend'у для PLAIN/LOGIN (уже декодированные login/passwd):
/// `<tag> LOGIN {len}\r\n<user> {len}\r\n<pass>\r\n` — формат nginx из M5/M7.
/// Для CRAM-MD5/EXTERNAL пароля для backend до M7 нет (нужен Auth-Pass
/// override ответа auth_http), поэтому их prelude пустой; digest как пароль
/// в backend не отправляется.
fn imap_login_literal(tag: &str, user: &str, pass: &str) -> Vec<u8> {
    format!(
        "{tag} LOGIN {{{}}}\r\n{user} {{{}}}\r\n{pass}\r\n",
        user.len(),
        pass.len()
    )
    .into_bytes()
}

async fn imap_authenticate<S>(
    io: &mut S,
    tokens: &[String],
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let tag = imap_tag(&tokens[0]);
    let bad = format!("{tag} BAD\r\n");
    let no = format!("{tag} NO\r\n");
    let initial = tokens.get(3).map(String::as_str);
    let mechanism = tokens[2].to_ascii_uppercase();

    // LOGINDISABLED / starttls-only: до TLS ни один механизм не принимается
    // (как и LOGIN-команда ниже, отвечаем tagged NO).
    if clear_blocked(session, secure) {
        return fail_line(io, state, session, &no).await;
    }

    match mechanism.as_str() {
        "PLAIN" => {
            let bytes = if let Some(token) = initial {
                match imap_initial_response(token) {
                    Some(bytes) => bytes,
                    None => return fail_line(io, state, session, &bad).await,
                }
            } else {
                if let Err(action) = imap_auth_send(io, session, "+ \r\n").await {
                    return action;
                }
                let response = match imap_auth_read(io, session, shutdown).await {
                    Ok(line) => line,
                    Err(action) => return action,
                };
                if response == "*" {
                    return fail_line(io, state, session, &bad).await;
                }
                match imap_b64(&response) {
                    Some(bytes) => bytes,
                    None => return fail_line(io, state, session, &bad).await,
                }
            };
            let Some((user, pass)) = imap_plain_payload(&bytes) else {
                return fail_line(io, state, session, &bad).await;
            };
            let attempt = Attempt::plain(
                imap_login_literal(tag, &user, &pass),
                user,
                pass,
                "imap",
                state.client_cert_pem.clone(),
                state.local_addr,
            );
            login(io, session, peer, shutdown, attempt, &no).await
        }
        "LOGIN" => {
            let user_bytes = if let Some(token) = initial {
                match imap_initial_response(token) {
                    Some(bytes) => bytes,
                    None => return fail_line(io, state, session, &bad).await,
                }
            } else {
                if let Err(action) = imap_auth_send(io, session, "+ VXNlcm5hbWU6\r\n").await {
                    return action;
                }
                let response = match imap_auth_read(io, session, shutdown).await {
                    Ok(line) => line,
                    Err(action) => return action,
                };
                if response == "*" {
                    return fail_line(io, state, session, &bad).await;
                }
                match imap_b64(&response) {
                    Some(bytes) => bytes,
                    None => return fail_line(io, state, session, &bad).await,
                }
            };
            let Some(user) = utf8_clean(&user_bytes) else {
                return fail_line(io, state, session, &bad).await;
            };
            if let Err(action) = imap_auth_send(io, session, "+ UGFzc3dvcmQ6\r\n").await {
                return action;
            }
            let response = match imap_auth_read(io, session, shutdown).await {
                Ok(line) => line,
                Err(action) => return action,
            };
            if response == "*" {
                return fail_line(io, state, session, &bad).await;
            }
            let Some(pass) = imap_b64(&response).and_then(|bytes| utf8_clean(&bytes)) else {
                return fail_line(io, state, session, &bad).await;
            };
            let attempt = Attempt::plain(
                imap_login_literal(tag, &user, &pass),
                user,
                pass,
                "imap",
                state.client_cert_pem.clone(),
                state.local_addr,
            );
            login(io, session, peer, shutdown, attempt, &no).await
        }
        "CRAM-MD5" => {
            // Выключенный механизм и initial-response (запрещён контрактом)
            // одинаково дают BAD, как nginx.
            if session.imap_auth & MAIL_AUTH_CRAM_MD5 == 0 || initial.is_some() {
                return fail_line(io, state, session, &bad).await;
            }
            let Some(salt) = imap_cram_salt(state, session) else {
                return fail_line(io, state, session, &no).await;
            };
            let challenge = imap_b64_encode(salt.as_bytes());
            if let Err(action) = imap_auth_send(io, session, &format!("+ {challenge}\r\n")).await {
                return action;
            }
            let response = match imap_auth_read(io, session, shutdown).await {
                Ok(line) => line,
                Err(action) => return action,
            };
            if response == "*" {
                return fail_line(io, state, session, &bad).await;
            }
            let bytes = match imap_b64(&response) {
                Some(bytes) => bytes,
                None => return fail_line(io, state, session, &bad).await,
            };
            let Some((user, digest)) = imap_cram_response(&bytes) else {
                return fail_line(io, state, session, &bad).await;
            };
            let attempt = Attempt {
                // Backend-reauth для CRAM-MD5 — M7 (нужен effective Auth-Pass).
                prelude: Vec::new(),
                method: AuthMethod::CramMd5,
                user: user.clone(),
                pass: digest.clone(),
                salt: Some(salt),
                login: user,
                passwd: None,
                protocol: "imap",
                client_cert_pem: state.client_cert_pem.clone(),
                local_addr: state.local_addr,
            };
            login(io, session, peer, shutdown, attempt, &no).await
        }
        "EXTERNAL" => {
            if session.imap_auth & MAIL_AUTH_EXTERNAL == 0 {
                return fail_line(io, state, session, &bad).await;
            }
            let authzid_bytes = if let Some(token) = initial {
                match imap_initial_response(token) {
                    Some(bytes) => bytes,
                    None => return fail_line(io, state, session, &bad).await,
                }
            } else {
                if let Err(action) = imap_auth_send(io, session, "+ VXNlcm5hbWU6\r\n").await {
                    return action;
                }
                let response = match imap_auth_read(io, session, shutdown).await {
                    Ok(line) => line,
                    Err(action) => return action,
                };
                if response == "*" {
                    return fail_line(io, state, session, &bad).await;
                }
                match imap_b64(&response) {
                    Some(bytes) => bytes,
                    None => return fail_line(io, state, session, &bad).await,
                }
            };
            let Some(authzid) = utf8_clean(&authzid_bytes) else {
                return fail_line(io, state, session, &bad).await;
            };
            let attempt = Attempt {
                // Backend-reauth для EXTERNAL — M7 (пароль только из Auth-Pass).
                prelude: Vec::new(),
                method: AuthMethod::External,
                user: authzid.clone(),
                pass: String::new(),
                salt: None,
                login: authzid,
                passwd: None,
                protocol: "imap",
                client_cert_pem: state.client_cert_pem.clone(),
                local_addr: state.local_addr,
            };
            login(io, session, peer, shutdown, attempt, &no).await
        }
        _ => fail_line(io, state, session, &bad).await,
    }
}
