use super::*;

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
            state.hello = true;
            let text = ehlo_text(session, secure);
            if send(io, &text, session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "HELO" => {
            state.hello = true;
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
        "NOOP" => {
            if send(io, "250 nginr\r\n", session.command_timeout).await {
                Action::Continue
            } else {
                Action::Stop(End::error("io"))
            }
        }
        "RSET" if state.hello => {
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
        return fail_line(io, state, session, "501 nginr\r\n").await;
    };
    let initial = parts.next().map(str::to_string);
    if parts.next().is_some() {
        return fail_line(io, state, session, "501 nginr\r\n").await;
    }
    match mechanism.to_ascii_uppercase().as_str() {
        "LOGIN" => smtp_login(io, initial, session, peer, shutdown, state).await,
        "PLAIN" => smtp_plain(io, initial, session, peer, shutdown, state).await,
        _ => fail_line(io, state, session, "504 nginr\r\n").await,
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
        let line = match read_command(io, session.command_timeout, shutdown).await {
            Command::Line(line) => line,
            Command::TooLong(end) | Command::End(end) => return Action::Stop(end),
        };
        line
    };
    let Some(user) = crate::access::base64_decode(&user_b64).and_then(|bytes| utf8_clean(&bytes))
    else {
        return fail_line(io, state, session, "535 nginr\r\n").await;
    };
    if !send(io, "334 UGFzc3dvcmQ6\r\n", session.command_timeout).await {
        return Action::Stop(End::error("io"));
    }
    let pass_b64 = match read_command(io, session.command_timeout, shutdown).await {
        Command::Line(line) => line,
        Command::TooLong(end) | Command::End(end) => return Action::Stop(end),
    };
    let Some(pass) = crate::access::base64_decode(&pass_b64).and_then(|bytes| utf8_clean(&bytes))
    else {
        return fail_line(io, state, session, "535 nginr\r\n").await;
    };
    let attempt = Attempt {
        prelude: format!("AUTH LOGIN\r\n{user_b64}\r\n{pass_b64}\r\n").into_bytes(),
        method: AuthMethod::Plain,
        user,
        pass,
        protocol: "smtp",
        client_cert_pem: state.client_cert_pem.clone(),
        local_addr: state.local_addr,
    };
    login(io, session, peer, shutdown, attempt, "535 nginr\r\n").await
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
        let line = match read_command(io, session.command_timeout, shutdown).await {
            Command::Line(line) => line,
            Command::TooLong(end) | Command::End(end) => return Action::Stop(end),
        };
        line
    };
    let Some((user, pass)) = decode_plain(&raw) else {
        return fail_line(io, state, session, "535 nginr\r\n").await;
    };
    let attempt = Attempt {
        prelude: format!("AUTH PLAIN {raw}\r\n").into_bytes(),
        method: AuthMethod::Plain,
        user,
        pass,
        protocol: "smtp",
        client_cert_pem: state.client_cert_pem.clone(),
        local_addr: state.local_addr,
    };
    login(io, session, peer, shutdown, attempt, "535 nginr\r\n").await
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
