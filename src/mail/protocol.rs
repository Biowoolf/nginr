use super::*;

pub(super) const MAX_COMMAND: usize = 8 * 1024;

pub(super) struct State {
    pub(super) errors: u32,
    pub(super) hello: bool,
    /// SMTP: клиент использовал EHLO (ESMTP). Нужен для replay HELO/EHLO в
    /// backend после XCLIENT (`s->esmtp` в nginx).
    pub(super) smtp_esmtp: bool,
    /// SMTP: аргумент последнего HELO/EHLO клиента (не серверное имя).
    pub(super) smtp_helo: Option<String>,
    /// SMTP `smtp_auth none`: сохранённые полные команды MAIL FROM / RCPT TO
    /// (без CRLF), уходят в auth_http как Auth-SMTP-From/To и в backend.
    pub(super) smtp_from: Option<String>,
    pub(super) smtp_to: Option<String>,
    pub(super) pop_user: Option<String>,
    /// Нейтральный salt/challenge текущего соединения (POP3 greeting/APOP,
    /// SMTP и IMAP CRAM-MD5, digest-challenge). Один на соединение; переживает
    /// STARTTLS через `MailClient.salt` (nginx `s->salt`).
    pub(super) salt: Option<String>,
    /// PEM листового сертификата, предъявленного клиентом в TLS этого
    /// соединения (доступен только при `ssl_verify_client on|optional`).
    pub(super) client_cert_pem: Option<Vec<u8>>,
    /// Локальный адрес listener'а; переносится в `Attempt` для M2.
    pub(super) local_addr: Option<SocketAddr>,
}

/// Адреса клиентской стороны одного соединения. Effective `peer` уже
/// учитывает доверенный входной PROXY protocol M1; `local_addr` — адрес
/// listener'а, который M2 переносит в `Attempt` для исходящего PROXY v1.
pub(super) struct MailClient {
    pub(super) peer: SocketAddr,
    pub(super) local_addr: Option<SocketAddr>,
    /// Один salt/challenge на всё соединение (POP3 greeting, SMTP/IMAP
    /// CRAM-MD5 и прочие digest-challenge), включая продолжение после STARTTLS.
    pub(super) salt: Option<String>,
}

pub(super) enum Command {
    Line(String),
    TooLong(End),
    End(End),
}

pub(super) enum Talk {
    Upgrade,
    Stop(End),
}

pub(super) enum Action {
    Continue,
    Upgrade,
    Stop(End),
}

pub(super) async fn talk<S>(
    io: &mut S,
    secure: bool,
    greet: bool,
    session: &Session,
    client: &mut MailClient,
    shutdown: &CancellationToken,
    client_cert_pem: Option<Vec<u8>>,
) -> Talk
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // nginx задерживает только первое SMTP-приветствие (STARTTLS после
    // upgrade идёт с greet=false). Любые байты раньше срока означают
    // pipelining до приветствия: отбрасываем их, отвечаем 503 и закрываем
    // соединение, не открывая backend.
    if greet && session.protocol == Protocol::Smtp && !session.greeting_delay.is_zero() {
        let mut probe = [0u8; 1024];
        let ready = tokio::select! {
            () = shutdown.cancelled() => return Talk::Stop(End::aborted("cancel")),
            result = timeout(session.greeting_delay, io.read(&mut probe)) => result,
        };
        match ready {
            Err(_) => {}
            Ok(Ok(0)) => return Talk::Stop(End::aborted("client_closed")),
            Ok(Ok(_)) => {
                let sent = send(
                    io,
                    "503 5.5.0 Improper use of SMTP command pipelining\r\n",
                    session.command_timeout,
                )
                .await;
                if !sent {
                    return Talk::Stop(End::error("io"));
                }
                // Не оставляем непрочитанный pipelined ввод в сокете: иначе
                // close может уйти RST и клиент не успеет получить 503.
                // Сначала отправляем FIN/close_notify, затем ограниченно
                // вычитываем остаток до EOF или короткого grace-таймаута.
                let _ = io.shutdown().await;
                let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
                let mut sink = [0u8; 1024];
                loop {
                    match tokio::time::timeout_at(deadline, io.read(&mut sink)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(_)) => {}
                    }
                }
                return Talk::Stop(End::complete());
            }
            Ok(Err(_)) => return Talk::Stop(End::error("io")),
        }
    }
    if greet {
        let mut greeting = trace::start_child("mail.greeting", SpanKind::Internal);
        let greeting_text = match session.protocol {
            Protocol::Smtp => smtp_greeting(session.server_name.as_deref()),
            Protocol::Pop3 => pop3_greeting(session, &mut client.salt),
            other => other.greeting().to_string(),
        };
        let sent = send(io, &greeting_text, session.command_timeout).await;
        if greeting.is_recording() && !sent {
            greeting.record_error("io");
        }
        if !sent {
            greeting.finish_with("error");
            return Talk::Stop(End::error("io"));
        }
        greeting.finish_with("complete");
    }
    let mut state = State {
        errors: 0,
        hello: false,
        smtp_esmtp: false,
        smtp_helo: None,
        smtp_from: None,
        smtp_to: None,
        pop_user: None,
        salt: client.salt.clone(),
        client_cert_pem,
        local_addr: client.local_addr,
    };
    loop {
        if shutdown.is_cancelled() {
            return Talk::Stop(End::aborted("cancel"));
        }
        let line = match read_command(io, session.command_timeout, shutdown).await {
            Command::Line(text) => text,
            Command::TooLong(end) | Command::End(end) => return Talk::Stop(end),
        };
        match dispatch(
            io,
            &line,
            secure,
            session,
            client.peer,
            shutdown,
            &mut state,
        )
        .await
        {
            Action::Continue => {}
            Action::Upgrade => {
                // Salt, сгенерированный SMTP/IMAP/«digest» challenge внутри
                // этого State, должен пережить STARTTLS (nginx `s->salt`):
                // возвращаем его в общий на соединение MailClient до того,
                // как talk будет вызван заново уже поверх TLS.
                client.salt = state.salt.clone();
                return Talk::Upgrade;
            }
            Action::Stop(end) => return Talk::Stop(end),
        }
    }
}

pub(super) async fn dispatch<S>(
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
    match session.protocol {
        Protocol::Imap => imap_line(io, line, secure, session, peer, shutdown, state).await,
        Protocol::Pop3 => pop_line(io, line, secure, session, peer, shutdown, state).await,
        Protocol::Smtp => smtp_line(io, line, secure, session, peer, shutdown, state).await,
    }
}

pub(super) async fn send<S>(io: &mut S, text: &str, limit: Duration) -> bool
where
    S: AsyncWrite + Unpin,
{
    let write = timeout(limit, async {
        io.write_all(text.as_bytes()).await?;
        io.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await;
    matches!(write, Ok(Ok(())))
}

pub(super) async fn fail_line<S>(
    io: &mut S,
    state: &mut State,
    session: &Session,
    line: &str,
) -> Action
where
    S: AsyncWrite + Unpin,
{
    let wrote = send(io, line, session.command_timeout).await;
    state.errors = state.errors.saturating_add(1);
    if !wrote {
        Action::Stop(End::error("io"))
    } else if state.errors >= session.max_errors {
        Action::Stop(End::error("protocol"))
    } else {
        Action::Continue
    }
}

pub(super) async fn read_command<S>(
    io: &mut S,
    limit: Duration,
    shutdown: &CancellationToken,
) -> Command
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = tokio::select! {
            () = shutdown.cancelled() => return Command::End(End::aborted("cancel")),
            result = timeout(limit, io.read(&mut byte)) => result,
        };
        match read {
            Ok(Ok(1)) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n") {
                    buf.truncate(buf.len() - 2);
                    if buf.len() > MAX_COMMAND {
                        return Command::TooLong(End::error("bad_request"));
                    }
                    return match String::from_utf8(buf) {
                        Ok(text) => Command::Line(text),
                        Err(_) => Command::Line(String::new()),
                    };
                }
                // 8 КиБ текста и ещё один `\r`, пока не пришёл `\n`.
                if buf.len() > MAX_COMMAND + 1 {
                    return Command::TooLong(End::error("bad_request"));
                }
            }
            Ok(Ok(0)) => return Command::End(End::aborted("client_closed")),
            Ok(Ok(_)) => return Command::End(End::aborted("client_closed")),
            Ok(Err(_)) => return Command::End(End::error("io")),
            Err(_) => return Command::End(End::error("timeout")),
        }
    }
}

pub(super) fn split_cmd(line: &str) -> (&str, &str) {
    let line = line.trim_start_matches(' ');
    match line.split_once(' ') {
        Some((command, rest)) => (command, rest.trim_start_matches(' ')),
        None => (line, ""),
    }
}
