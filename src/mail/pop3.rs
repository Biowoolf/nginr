use super::*;
use ring::rand::{SecureRandom, SystemRandom};

/// Greeting POP3 с salt/challenge. Salt генерируется один раз на соединение
/// (CSPRNG, формат nginx `<random.time@server_name>`) и переиспользуется
/// между приветствием, AUTH CRAM-MD5 и APOP. Нужен при включённом `apop`
/// или `cram-md5`; без них greeting прежний `+OK nginr`.
pub(super) fn pop3_greeting(session: &Session, salt: &mut Option<String>) -> String {
    if session.pop3_auth & (MAIL_AUTH_APOP | MAIL_AUTH_CRAM_MD5) == 0 {
        return Protocol::Pop3.greeting().to_string();
    }
    if salt.is_none() {
        *salt = generate_pop3_salt(session);
    }
    match salt.as_deref() {
        Some(value) => format!("+OK nginr {value}\r\n"),
        // Системный CSPRNG недоступен: salt не выдумываем из предсказуемых
        // данных. Тогда APOP/CRAM-MD5 ниже отклоняются (fail-closed).
        None => Protocol::Pop3.greeting().to_string(),
    }
}

fn generate_pop3_salt(session: &Session) -> Option<String> {
    let mut bytes = [0u8; 4];
    SystemRandom::new().fill(&mut bytes).ok()?;
    let random = u32::from_be_bytes(bytes);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let server_name = session.server_name.as_deref().unwrap_or("");
    Some(format!("<{random}.{now}@{server_name}>"))
}

/// Ответ на `AUTH` без аргументов: заголовок и по SASL-имени на строку,
/// затем точка. Имена — из `pop3_auth_names`: `LOGIN` появляется при `plain`,
/// `APOP` в списке отсутствует.
pub(super) fn pop3_auth_capability(mask: u8) -> String {
    let mut text = String::from("+OK methods supported:\r\n");
    for name in pop3_auth_names(mask) {
        text.push_str(name);
        text.push_str("\r\n");
    }
    text.push_str(".\r\n");
    text
}

/// Prelude для backend после успешного auth_http. До M7 backend-диалог
/// nginx-style (USER/PASS с effective кредами) не реализован, поэтому это
/// ровно клиентские значения: для PLAIN/LOGIN это корректные USER/PASS,
/// для APOP/CRAM-MD5 digest как пароль (известное ограничение до M7).
fn pop3_backend_prelude(user: &str, pass: &str) -> Vec<u8> {
    format!("USER {user}\r\nPASS {pass}\r\n").into_bytes()
}

fn decode_b64_text(raw: &str) -> Option<String> {
    crate::access::base64_decode(raw).and_then(|bytes| utf8_clean(&bytes))
}

/// Ошибка как в nginx POP3 (`pop3_invalid_command`): инкрементирует errors
/// через `fail_line`, поэтому семантика `max_errors` не меняется.
const INVALID: &str = "-ERR invalid command\r\n";

async fn read_auth_line<S>(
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

pub(super) async fn pop_line<S>(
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
        "CAPA" if rest.is_empty() => {
            // nginx передаёт stls=1 только в состоянии до USER; после USER
            // CAPA уже не рекламирует STLS.
            let text = pop3_capa_text(session, secure, state.pop_user.is_none());
            if send(io, &text, session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "STLS" if rest.is_empty() => {
            if !tls_offer(session, secure) {
                return fail_line(io, state, session, "-ERR\r\n").await;
            }
            if send(io, "+OK\r\n", session.command_timeout).await {
                Action::Upgrade
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "USER" if !rest.is_empty() => {
            if clear_blocked(session, secure) || state.pop_user.is_some() {
                return fail_line(io, state, session, "-ERR\r\n").await;
            }
            state.pop_user = Some(rest.to_string());
            state.pop_line = Some(format!("{line}\r\n"));
            if send(io, "+OK\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "PASS" => {
            let Some(user) = state.pop_user.take() else {
                return fail_line(io, state, session, "-ERR\r\n").await;
            };
            let user_line = state.pop_line.take().unwrap_or_default();
            if clear_blocked(session, secure) {
                return fail_line(io, state, session, "-ERR\r\n").await;
            }
            let mut prelude = user_line.into_bytes();
            prelude.extend(format!("{line}\r\n").into_bytes());
            let attempt = Attempt::plain(
                prelude,
                user,
                rest.to_string(),
                "pop3",
                state.client_cert_pem.clone(),
                state.local_addr,
            );
            login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
        }
        "APOP" => pop3_apop(io, rest, secure, session, peer, shutdown, state).await,
        "AUTH" => pop3_auth(io, rest, secure, session, peer, shutdown, state).await,
        "NOOP" if rest.is_empty() => {
            if send(io, "+OK\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "QUIT" if rest.is_empty() => {
            let _ = send(io, "+OK\r\n", session.command_timeout).await;
            Action::Stop(End::complete())
        }
        _ => fail_line(io, state, session, "-ERR\r\n").await,
    }
}

async fn pop3_apop<S>(
    io: &mut S,
    rest: &str,
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if clear_blocked(session, secure)
        || state.pop_user.is_some()
        || session.pop3_auth & MAIL_AUTH_APOP == 0
    {
        return fail_line(io, state, session, INVALID).await;
    }
    let mut args = rest.split(' ').filter(|part| !part.is_empty());
    let (Some(user), Some(digest), None) = (args.next(), args.next(), args.next()) else {
        return fail_line(io, state, session, INVALID).await;
    };
    // Без salt из greeting APOP невозможен (CSPRNG не сработал при greeting).
    let Some(salt) = state.pop3_salt.clone() else {
        return fail_line(io, state, session, INVALID).await;
    };
    // Digest не пересчитываем и не нормализуем: ровно то, что прислал клиент.
    let attempt = Attempt {
        prelude: pop3_backend_prelude(user, digest),
        method: AuthMethod::Apop,
        user: user.to_string(),
        pass: digest.to_string(),
        salt: Some(salt),
        login: user.to_string(),
        passwd: None,
        protocol: "pop3",
        client_cert_pem: state.client_cert_pem.clone(),
        local_addr: state.local_addr,
    };
    login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
}

async fn pop3_auth<S>(
    io: &mut S,
    rest: &str,
    secure: bool,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if clear_blocked(session, secure) || state.pop_user.is_some() {
        return fail_line(io, state, session, INVALID).await;
    }
    if rest.is_empty() {
        let text = pop3_auth_capability(session.pop3_auth);
        return if send(io, &text, session.command_timeout).await {
            Action::Continue
        } else {
            Action::Stop(End::error("io"))
        };
    }
    let mut args = rest.split(' ').filter(|part| !part.is_empty());
    let Some(mechanism) = args.next() else {
        return fail_line(io, state, session, INVALID).await;
    };
    let initial = args.next();
    if args.next().is_some() {
        return fail_line(io, state, session, INVALID).await;
    }
    match mechanism.to_ascii_uppercase().as_str() {
        // LOGIN/PLAIN принимаются независимо от бита `plain` (nginx 1.27.0):
        // реклама управляется маской, сами команды — нет.
        "LOGIN" => pop3_auth_login(io, initial, session, peer, shutdown, state).await,
        "PLAIN" => pop3_auth_plain(io, initial, session, peer, shutdown, state).await,
        "CRAM-MD5" => {
            if initial.is_some() || session.pop3_auth & MAIL_AUTH_CRAM_MD5 == 0 {
                return fail_line(io, state, session, INVALID).await;
            }
            pop3_auth_cram(io, session, peer, shutdown, state).await
        }
        "EXTERNAL" => {
            if session.pop3_auth & MAIL_AUTH_EXTERNAL == 0 {
                return fail_line(io, state, session, INVALID).await;
            }
            pop3_auth_external(io, initial, session, peer, shutdown, state).await
        }
        _ => fail_line(io, state, session, INVALID).await,
    }
}

async fn pop3_auth_login<S>(
    io: &mut S,
    initial: Option<&str>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let user_b64 = match initial {
        Some(value) => value.to_string(),
        None => {
            if !send(io, "+ VXNlcm5hbWU6\r\n", session.command_timeout).await {
                return Action::Stop(End::error("io"));
            }
            match read_auth_line(io, session, shutdown).await {
                Ok(line) => line,
                Err(stop) => return stop,
            }
        }
    };
    let Some(user) = decode_b64_text(&user_b64) else {
        return fail_line(io, state, session, INVALID).await;
    };
    if !send(io, "+ UGFzc3dvcmQ6\r\n", session.command_timeout).await {
        return Action::Stop(End::error("io"));
    }
    let pass_b64 = match read_auth_line(io, session, shutdown).await {
        Ok(line) => line,
        Err(stop) => return stop,
    };
    let Some(pass) = decode_b64_text(&pass_b64) else {
        return fail_line(io, state, session, INVALID).await;
    };
    let attempt = Attempt::plain(
        pop3_backend_prelude(&user, &pass),
        user,
        pass,
        "pop3",
        state.client_cert_pem.clone(),
        state.local_addr,
    );
    login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
}

async fn pop3_auth_plain<S>(
    io: &mut S,
    initial: Option<&str>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let raw = match initial {
        Some(value) => value.to_string(),
        None => {
            if !send(io, "+ \r\n", session.command_timeout).await {
                return Action::Stop(End::error("io"));
            }
            match read_auth_line(io, session, shutdown).await {
                Ok(line) => line,
                Err(stop) => return stop,
            }
        }
    };
    let Some((user, pass)) = decode_plain(&raw) else {
        return fail_line(io, state, session, INVALID).await;
    };
    let attempt = Attempt::plain(
        pop3_backend_prelude(&user, &pass),
        user,
        pass,
        "pop3",
        state.client_cert_pem.clone(),
        state.local_addr,
    );
    login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
}

async fn pop3_auth_cram<S>(
    io: &mut S,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Salt берётся из greeting этого же соединения; без него (CSPRNG не
    // сработал) механизм отклоняется, а не получает предсказуемый challenge.
    let Some(salt) = state.pop3_salt.clone() else {
        return fail_line(io, state, session, INVALID).await;
    };
    let challenge = format!("+ {}\r\n", crate::access::base64_encode(salt.as_bytes()));
    if !send(io, &challenge, session.command_timeout).await {
        return Action::Stop(End::error("io"));
    }
    let response = match read_auth_line(io, session, shutdown).await {
        Ok(line) => line,
        Err(stop) => return stop,
    };
    let Some(decoded) = crate::access::base64_decode(&response) else {
        return fail_line(io, state, session, INVALID).await;
    };
    // Ответ: `username SP 32-hex`; разделитель — первый пробел (как nginx).
    let Some(space) = decoded.iter().position(|byte| *byte == b' ') else {
        return fail_line(io, state, session, INVALID).await;
    };
    let Some(user) = utf8_clean(&decoded[..space]) else {
        return fail_line(io, state, session, INVALID).await;
    };
    let digest_bytes = &decoded[space + 1..];
    if digest_bytes.len() != 32 || !digest_bytes.iter().all(u8::is_ascii_hexdigit) {
        return fail_line(io, state, session, INVALID).await;
    }
    // Все байты — ASCII hex, поэтому from_utf8 не может не сработать.
    let Ok(digest) = std::str::from_utf8(digest_bytes) else {
        return fail_line(io, state, session, INVALID).await;
    };
    let digest = digest.to_string();
    let attempt = Attempt {
        prelude: pop3_backend_prelude(&user, &digest),
        method: AuthMethod::CramMd5,
        user: user.clone(),
        pass: digest,
        salt: Some(salt),
        login: user,
        passwd: None,
        protocol: "pop3",
        client_cert_pem: state.client_cert_pem.clone(),
        local_addr: state.local_addr,
    };
    login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
}

async fn pop3_auth_external<S>(
    io: &mut S,
    initial: Option<&str>,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    state: &mut State,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let raw = match initial {
        Some(value) => value.to_string(),
        None => {
            if !send(io, "+ VXNlcm5hbWU6\r\n", session.command_timeout).await {
                return Action::Stop(End::error("io"));
            }
            match read_auth_line(io, session, shutdown).await {
                Ok(line) => line,
                Err(stop) => return stop,
            }
        }
    };
    let Some(login_name) = decode_b64_text(&raw) else {
        return fail_line(io, state, session, INVALID).await;
    };
    // EXTERNAL: authzid — это login, пароля клиента нет; для backend
    // effective passwd отсутствует до override ответом auth_http (M7).
    let attempt = Attempt {
        prelude: pop3_backend_prelude(&login_name, ""),
        method: AuthMethod::External,
        user: login_name.clone(),
        pass: String::new(),
        salt: None,
        login: login_name,
        passwd: None,
        protocol: "pop3",
        client_cert_pem: state.client_cert_pem.clone(),
        local_addr: state.local_addr,
    };
    login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
}

/// Многострочный ответ CAPA. Как в ngx_mail_pop3_module.c: `STLS`
/// добавляется только до установления TLS (и только в состоянии до USER),
/// а в режиме `starttls only` также скрывается `USER`.
pub(super) fn pop3_capa_text(session: &Session, secure: bool, stls: bool) -> String {
    let offer_stls = stls && tls_offer(session, secure);
    let stls_only = offer_stls && session.starttls == StartTls::Only;
    let mut text = String::from("+OK Capability list follows\r\n");
    for capability in &session.capabilities {
        if stls_only && capability.eq_ignore_ascii_case("USER") {
            continue;
        }
        text.push_str(capability);
        text.push_str("\r\n");
    }
    text.push_str("SASL");
    for name in pop3_auth_names(session.pop3_auth) {
        text.push(' ');
        text.push_str(name);
    }
    text.push_str("\r\n");
    if offer_stls {
        text.push_str("STLS\r\n");
    }
    text.push_str(".\r\n");
    text
}
