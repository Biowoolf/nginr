use super::*;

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
            let attempt = Attempt {
                prelude: format!("{line}\r\n").into_bytes(),
                method: AuthMethod::Plain,
                user: tokens[2].clone(),
                pass: tokens[3].clone(),
                protocol: "imap",
                client_cert_pem: state.client_cert_pem.clone(),
                local_addr: state.local_addr,
            };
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
/// AUTH= идёт по маске `imap_auth` после пользовательских возможностей;
/// сами команды AUTHENTICATE появятся в следующих slices M4–M6.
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
