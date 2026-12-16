use super::*;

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
            let attempt = Attempt {
                prelude,
                method: AuthMethod::Plain,
                user,
                pass: rest.to_string(),
                protocol: "pop3",
                client_cert_pem: state.client_cert_pem.clone(),
                local_addr: state.local_addr,
            };
            login(io, session, peer, shutdown, attempt, "-ERR\r\n").await
        }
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
