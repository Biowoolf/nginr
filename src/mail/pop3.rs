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
                method: "plain",
                user,
                pass: rest.to_string(),
                protocol: "pop3",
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
