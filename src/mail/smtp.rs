use super::*;
#[cfg(test)]
use md5::{Digest, Md5};

/// Ответы AUTH-этапа. Коды и тексты — как в
/// `target/nginx_ref/src/mail/ngx_mail_smtp_handler.c:38-49`.
const SMTP_INVALID_COMMAND: &str = "500 5.5.1 Invalid command\r\n";
const SMTP_INVALID_ARGUMENT: &str = "501 5.5.4 Invalid argument\r\n";
/// RFC 4954 §4: отмена продолжения AUTH строкой `*` — 501.
/// В nginx 1.27.0 такой отмены нет (там `*` не декодируется как base64 и
/// даёт 500 Invalid command); это осознанное расширение SMTP-клиента.
const SMTP_AUTH_CANCELLED: &str = "501 5.7.0 Authentication cancelled\r\n";
/// Фиксированный reject nginr после неуспешного auth_http (M3 не меняет).
const SMTP_AUTH_REJECT: &str = "535 nginr\r\n";
const SMTP_INTERNAL_ERROR: &str = "451 4.3.2 Internal server error\r\n";
/// Ответы SMTP-клиенту для `smtp_auth none` (ngx_mail_smtp_handler.c:38-49).
pub(super) const SMTP_OK: &str = "250 2.0.0 OK\r\n";
pub(super) const SMTP_AUTH_OK: &str = "235 2.0.0 OK\r\n";
pub(super) const SMTP_AUTH_REQUIRED: &str = "530 5.7.1 Authentication required\r\n";
pub(super) const SMTP_BAD_SEQUENCE: &str = "503 5.5.1 Bad sequence of commands\r\n";

pub(super) fn smtp_greeting(name: Option<&str>) -> String {
    match name {
        Some(name) => format!("220 {name} ESMTP ready\r\n"),
        None => Protocol::Smtp.greeting().to_string(),
    }
}

pub(super) async fn smtp_line<S>(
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
    let (command, rest) = split_cmd(line);
    match command.to_ascii_uppercase().as_str() {
        "EHLO" => {
            let Some(name) = smtp_hello_argument(rest) else {
                return fail_line(io, state, session, SMTP_INVALID_ARGUMENT).await;
            };
            state.hello = true;
            state.smtp_esmtp = true;
            state.smtp_helo = Some(name);
            state.smtp_from = None;
            state.smtp_to = None;
            let text = ehlo_text(session, secure);
            if send(io, &text, session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "HELO" => {
            let Some(name) = smtp_hello_argument(rest) else {
                return fail_line(io, state, session, SMTP_INVALID_ARGUMENT).await;
            };
            state.hello = true;
            state.smtp_helo = Some(name);
            state.smtp_from = None;
            state.smtp_to = None;
            let text = helo_text(session);
            if send(io, &text, session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "STARTTLS" if rest.is_empty() => {
            if !state.hello {
                return fail_line(io, state, session, "503 nginr\r\n").await;
            }
            if !tls_offer(session, secure) {
                return fail_line(io, state, session, "454 nginr\r\n").await;
            }
            if send(io, "220 nginr\r\n", session.command_timeout).await {
                Action::Upgrade
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "AUTH" => {
            if !state.hello {
                return fail_line(io, state, session, "503 nginr\r\n").await;
            }
            if clear_blocked(session, secure) {
                return fail_line(io, state, session, "535 nginr\r\n").await;
            }
            smtp_auth(io, rest, session, peer, shutdown, state).await
        }
        "MAIL" if state.hello => smtp_mail(io, line, session, state).await,
        "RCPT" if state.hello => smtp_rcpt(io, line, session, peer, shutdown, state).await,
        "NOOP" => {
            if send(io, "250 nginr\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "RSET" if state.hello => {
            state.smtp_from = None;
            state.smtp_to = None;
            if send(io, "250 nginr\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "QUIT" => {
            let _ = send(io, "221 nginr\r\n", session.command_timeout).await;
            Action::Stop(End::complete())
        }
        _ => fail_line(io, state, session, "500 nginr\r\n").await,
    }
}

/// Аргумент HELO/EHLO: ровно один печатный токен (nginx требует один arg).
fn smtp_hello_argument(rest: &str) -> Option<String> {
    let mut parts = rest.split_whitespace();
    let name = parts.next()?;
    if parts.next().is_some() || !header_safe(name) {
        return None;
    }
    Some(name.to_string())
}

/// Сохранённая клиентская команда MAIL/RCPT: полная строка без хвостовых
/// пробелов и без C0/DEL (в т.ч. NUL); CR/LF уже отрезаны read_command.
fn smtp_stored_command(line: &str) -> Option<String> {
    let stored = line.trim_end_matches(' ');
    if stored.is_empty() || !header_safe(stored) {
        return None;
    }
    Some(stored.to_string())
}

/// `MAIL FROM:...` при `smtp_auth none` (ngx_mail_smtp_handler.c:739-786):
/// без бита none — 530, повтор после уже принятого MAIL — 503, без аргумента —
/// 501. Команда сохраняется целиком и позже уходит в backend.
async fn smtp_mail<S>(io: &mut S, line: &str, session: &Session, state: &mut State) -> Action
where
    S: AsyncWrite + Unpin,
{
    if session.smtp_auth & MAIL_AUTH_NONE == 0 {
        return fail_line(io, state, session, SMTP_AUTH_REQUIRED).await;
    }
    if state.smtp_from.is_some() {
        return fail_line(io, state, session, SMTP_BAD_SEQUENCE).await;
    }
    let Some(stored) = smtp_stored_command(line).filter(|stored| stored.len() > "MAIL".len())
    else {
        return fail_line(io, state, session, SMTP_INVALID_ARGUMENT).await;
    };
    state.smtp_from = Some(stored);
    state.smtp_to = None;
    if send(io, SMTP_OK, session.command_timeout).await {
        Action::Continue
    } else {
        Action::Stop(End::error("io"))
    }
}

/// `RCPT TO:...` при `smtp_auth none` (ngx_mail_smtp_handler.c:789-825):
/// только после MAIL FROM, иначе 503; без аргумента — 501. На RCPT TO
/// инициируется auth_http с `Auth-Method: none`; ответ backend на RCPT
/// (любой) затем пересылается клиенту из backend-диалога.
async fn smtp_rcpt<S>(
    io: &mut S,
    line: &str,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if state.smtp_from.is_none() {
        return fail_line(io, state, session, SMTP_BAD_SEQUENCE).await;
    }
    let Some(stored) = smtp_stored_command(line).filter(|stored| stored.len() > "RCPT".len())
    else {
        return fail_line(io, state, session, SMTP_INVALID_ARGUMENT).await;
    };
    state.smtp_to = Some(stored);
    let attempt =
        Attempt::none("smtp", state.client_cert_pem.clone(), state.local_addr).with_smtp(state);
    login(io, session, peer, shutdown, attempt, SMTP_AUTH_REJECT).await
}

pub(super) async fn smtp_auth<S>(
    io: &mut S,
    rest: &str,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut parts = rest.split_whitespace();
    let Some(mechanism) = parts.next() else {
        return fail_line(io, state, session, SMTP_INVALID_ARGUMENT).await;
    };
    let initial = parts.next().map(str::to_string);
    let extra = parts.next().is_some();
    match mechanism.to_ascii_uppercase().as_str() {
        // nginx (ngx_mail_parse.c:903-975, ngx_mail_smtp_handler.c:681-700):
        // PLAIN и LOGIN принимаются независимо от битов маски; `smtp_auth`
        // управляет только рекламой. Лишний аргумент — invalid command.
        "LOGIN" if !extra => smtp_login(io, initial, session, peer, shutdown, state).await,
        "PLAIN" if !extra => smtp_plain(io, initial, session, peer, shutdown, state).await,
        // CRAM-MD5: ровно один аргумент, initial-response запрещён.
        "CRAM-MD5" if initial.is_none() && !extra => {
            smtp_cram_md5(io, session, peer, shutdown, state).await
        }
        "EXTERNAL" if !extra => smtp_external(io, initial, session, peer, shutdown, state).await,
        _ => fail_line(io, state, session, SMTP_INVALID_COMMAND).await,
    }
}

/// Строка-продолжение AUTH (LOGIN/PLAIN/CRAM-MD5/EXTERNAL). `*` — отмена по
/// RFC 4954; закрытие клиента, `TooLong`, таймаут и shutdown возвращают
/// готовый `Action::Stop`, как и у обычных команд.
enum AuthLine {
    Line(String),
    Cancelled,
    Stop(Action),
}

async fn read_auth_line<S>(io: &mut S, session: &Session, shutdown: &CancellationToken) -> AuthLine
where
    S: AsyncRead + Unpin,
{
    match read_command(io, session.command_timeout, shutdown).await {
        Command::Line(line) if line == "*" => AuthLine::Cancelled,
        Command::Line(line) => AuthLine::Line(line),
        Command::TooLong(end) | Command::End(end) => AuthLine::Stop(Action::Stop(end)),
    }
}

pub(super) async fn smtp_login<S>(
    io: &mut S,
    initial: Option<String>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let user_b64 = if let Some(initial) = initial {
        initial
    } else if !send(io, "334 VXNlcm5hbWU6\r\n", session.command_timeout).await {
        return Action::Stop(End::error("io"));
    } else {
        let line = match read_auth_line(io, session, shutdown).await {
            AuthLine::Line(line) => line,
            AuthLine::Cancelled => return fail_line(io, state, session, SMTP_AUTH_CANCELLED).await,
            AuthLine::Stop(action) => return action,
        };
        line
    };
    let Some(user) = crate::access::base64_decode(&user_b64).and_then(|bytes| utf8_clean(&bytes))
    else {
        return fail_line(io, state, session, SMTP_INVALID_COMMAND).await;
    };
    if !send(io, "334 UGFzc3dvcmQ6\r\n", session.command_timeout).await {
        return Action::Stop(End::error("io"));
    }
    let pass_b64 = match read_auth_line(io, session, shutdown).await {
        AuthLine::Line(line) => line,
        AuthLine::Cancelled => return fail_line(io, state, session, SMTP_AUTH_CANCELLED).await,
        AuthLine::Stop(action) => return action,
    };
    let Some(pass) = crate::access::base64_decode(&pass_b64).and_then(|bytes| utf8_clean(&bytes))
    else {
        return fail_line(io, state, session, SMTP_INVALID_COMMAND).await;
    };
    let attempt = Attempt::plain(
        user,
        pass,
        "smtp",
        state.client_cert_pem.clone(),
        state.local_addr,
    )
    .with_smtp(state);
    login(io, session, peer, shutdown, attempt, SMTP_AUTH_REJECT).await
}

pub(super) async fn smtp_plain<S>(
    io: &mut S,
    initial: Option<String>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let raw = if let Some(initial) = initial {
        initial
    } else if !send(io, "334\r\n", session.command_timeout).await {
        return Action::Stop(End::error("io"));
    } else {
        let line = match read_auth_line(io, session, shutdown).await {
            AuthLine::Line(line) => line,
            AuthLine::Cancelled => return fail_line(io, state, session, SMTP_AUTH_CANCELLED).await,
            AuthLine::Stop(action) => return action,
        };
        line
    };
    let Some((user, pass)) = decode_plain(&raw) else {
        return fail_line(io, state, session, SMTP_INVALID_COMMAND).await;
    };
    let attempt = Attempt::plain(
        user,
        pass,
        "smtp",
        state.client_cert_pem.clone(),
        state.local_addr,
    )
    .with_smtp(state);
    login(io, session, peer, shutdown, attempt, SMTP_AUTH_REJECT).await
}

/// `AUTH CRAM-MD5` (ngx_mail_smtp_handler.c:702-721):
/// - только при бите `cram-md5`; иначе 500 Invalid command;
/// - initial-response запрещён (ровно один аргумент);
/// - challenge `334 <base64(salt)>`, salt без CRLF;
/// - ответ `base64(login SP 32-hex)`, method `cram-md5`, Auth-Pass = digest,
///   Auth-Salt = salt; effective backend passwd до override отсутствует.
pub(super) async fn smtp_cram_md5<S>(
    io: &mut S,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if session.smtp_auth & MAIL_AUTH_CRAM_MD5 == 0 {
        return fail_line(io, state, session, SMTP_INVALID_COMMAND).await;
    }
    // Один salt на соединение (как nginx s->salt): повторный AUTH CRAM-MD5
    // после невалидного ответа получает тот же challenge.
    let Some(salt) = smtp_cram_salt(state, session) else {
        let _ = send(io, SMTP_INTERNAL_ERROR, session.command_timeout).await;
        return Action::Stop(End::error("random"));
    };
    let challenge = crate::access::base64_encode(salt.as_bytes());
    if !send(io, &format!("334 {challenge}\r\n"), session.command_timeout).await {
        return Action::Stop(End::error("io"));
    }
    let raw = match read_auth_line(io, session, shutdown).await {
        AuthLine::Line(line) => line,
        AuthLine::Cancelled => return fail_line(io, state, session, SMTP_AUTH_CANCELLED).await,
        AuthLine::Stop(action) => return action,
    };
    let Some((user, digest)) = decode_cram_md5(&raw) else {
        return fail_line(io, state, session, SMTP_INVALID_COMMAND).await;
    };
    let attempt = Attempt {
        method: AuthMethod::CramMd5,
        user: user.clone(),
        pass: digest,
        salt: Some(salt),
        login: user,
        passwd: None,
        protocol: "smtp",
        client_cert_pem: state.client_cert_pem.clone(),
        local_addr: state.local_addr,
        smtp_helo: state.smtp_helo.clone(),
        smtp_esmtp: state.smtp_esmtp,
        smtp_from: None,
        smtp_to: None,
        tag: None,
    };
    login(io, session, peer, shutdown, attempt, SMTP_AUTH_REJECT).await
}

/// `AUTH EXTERNAL [initial]` (ngx_mail_smtp_handler.c:723-733,
/// ngx_mail_handler.c:722-753): только при бите `external`; без initial —
/// `334 VXNlcm5hbWU6`, затем base64 authzid; method `external`, pass пустой,
/// Auth-Pass пуст, Auth-Salt не шлётся.
pub(super) async fn smtp_external<S>(
    io: &mut S,
    initial: Option<String>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if session.smtp_auth & MAIL_AUTH_EXTERNAL == 0 {
        return fail_line(io, state, session, SMTP_INVALID_COMMAND).await;
    }
    let raw = if let Some(initial) = initial {
        initial
    } else if !send(io, "334 VXNlcm5hbWU6\r\n", session.command_timeout).await {
        return Action::Stop(End::error("io"));
    } else {
        match read_auth_line(io, session, shutdown).await {
            AuthLine::Line(line) => line,
            AuthLine::Cancelled => return fail_line(io, state, session, SMTP_AUTH_CANCELLED).await,
            AuthLine::Stop(action) => return action,
        }
    };
    let Some(authzid) = crate::access::base64_decode(&raw).and_then(|bytes| utf8_clean(&bytes))
    else {
        return fail_line(io, state, session, SMTP_INVALID_COMMAND).await;
    };
    let attempt = Attempt {
        method: AuthMethod::External,
        user: authzid.clone(),
        pass: String::new(),
        salt: None,
        login: authzid,
        passwd: None,
        protocol: "smtp",
        client_cert_pem: state.client_cert_pem.clone(),
        local_addr: state.local_addr,
        smtp_helo: state.smtp_helo.clone(),
        smtp_esmtp: state.smtp_esmtp,
        smtp_from: None,
        smtp_to: None,
        tag: None,
    };
    login(io, session, peer, shutdown, attempt, SMTP_AUTH_REJECT).await
}

/// Разбор ответа CRAM-MD5: base64(`login SP 32-hex`). После декодирования
/// требуем UTF-8/печатаемый ASCII (`utf8_clean`/`header_safe`), ровно один
/// пробел-разделитель и digest строго из 32 ASCII hex (nginx проверяет только
/// длину 32; проверка hex — требование §5 контракта).
fn decode_cram_md5(raw: &str) -> Option<(String, String)> {
    let bytes = crate::access::base64_decode(raw)?;
    let text = utf8_clean(&bytes)?;
    let (login, digest) = text.split_once(' ')?;
    if digest.len() != 32 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((login.to_string(), digest.to_string()))
}

/// Salt/challenge CRAM-MD5 на CSPRNG: `<random.time@server_name>`, без CRLF
/// (как `ngx_mail_salt`, ngx_mail_handler.c:480-497, но random — из
/// `ring::rand::SystemRandom`, а не ngx_random). Ленивый, один на соединение.
///
/// `State.pop3_salt` — временный общий per-connection слот соли (его уже
/// использует IMAP в imap.rs); SMTP-сессия не исполняет POP3-команд, поэтому
/// пересечения нет. При появлении нейтрального `smtp_salt`/`auth_salt` в
/// `State` (protocol.rs — зона lead'а) достаточно заменить обращения здесь.
fn smtp_cram_salt(state: &mut State, session: &Session) -> Option<String> {
    if let Some(salt) = &state.pop3_salt {
        return Some(salt.clone());
    }
    use ring::rand::{SecureRandom, SystemRandom};
    let mut random = [0u8; 16];
    SystemRandom::new().fill(&mut random).ok()?;
    let mut nonce = String::with_capacity(32);
    for byte in random {
        use std::fmt::Write as _;
        write!(&mut nonce, "{byte:02x}").ok()?;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let name = smtp_server_name(session);
    let name = if !name.is_empty() && header_safe(name) {
        name
    } else {
        "nginr"
    };
    let salt = format!("<{nonce}.{now}@{name}>");
    state.pop3_salt = Some(salt.clone());
    Some(salt)
}

/// HMAC-MD5 (RFC 2104) на `md-5`: блок 64 байта, ключ длиннее блока сначала
/// хешируется. Нужен для проверки CRAM-MD5 (в тестах и auth_http-стороне);
/// сами credentials/digest нигде не логируются.
#[cfg(test)]
pub(super) fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..16].copy_from_slice(&md5_bytes(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Md5::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Md5::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner_hash.as_slice());
    let mut out = [0u8; 16];
    out.copy_from_slice(outer.finalize().as_slice());
    out
}

#[cfg(test)]
fn md5_bytes(data: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(hasher.finalize().as_slice());
    out
}

/// Ожидаемый CRAM-MD5 digest: HMAC-MD5(password, salt) в lowercase hex
/// (32 символа) — ровно то, что клиент присылает в `login SP digest`.
#[cfg(test)]
pub(super) fn cram_md5_hex(password: &str, salt: &str) -> String {
    let digest = hmac_md5(password.as_bytes(), salt.as_bytes());
    let mut hex = String::with_capacity(32);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn smtp_server_name(session: &Session) -> &str {
    session.server_name.as_deref().unwrap_or("nginr")
}

pub(super) fn helo_text(session: &Session) -> String {
    format!("250 {}\r\n", smtp_server_name(session))
}

/// Ответ на EHLO. Порядок как у nginx: имя сервера, настроенные расширения,
/// AUTH (механизмы, включённые конфигом `smtp_auth`), STARTTLS последней строкой.
/// В режиме `starttls only` до рукопожатия AUTH не рекламируется.
pub(super) fn ehlo_text(session: &Session, secure: bool) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(session.capabilities.len() + 3);
    lines.push(smtp_server_name(session).to_string());
    lines.extend(session.capabilities.iter().cloned());
    let auth = mail_auth_names(session.smtp_auth);
    if !clear_blocked(session, secure) && !auth.is_empty() {
        lines.push(format!("AUTH {}", auth.join(" ")));
    }
    if tls_offer(session, secure) {
        lines.push("STARTTLS".to_string());
    }
    let last = lines.len() - 1;
    let mut text = String::new();
    for (index, line) in lines.iter().enumerate() {
        text.push_str(if index == last { "250 " } else { "250-" });
        text.push_str(line);
        text.push_str("\r\n");
    }
    text
}
