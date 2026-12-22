use super::*;

/// Исходящий PROXY v1 для backend: адреса и порты клиентского соединения
/// (effective peer после M1 и локальный listener), не адреса backend-сокета.
/// v2 здесь не пишется; при несовпадении семейств или отсутствии local —
/// `PROXY UNKNOWN`.
pub(super) fn mail_proxy_v1_header(peer: SocketAddr, local: Option<SocketAddr>) -> Vec<u8> {
    match (peer.ip(), local) {
        (IpAddr::V4(source), Some(local)) if local.is_ipv4() => format!(
            "PROXY TCP4 {source} {} {} {}\r\n",
            local.ip(),
            peer.port(),
            local.port()
        )
        .into_bytes(),
        (IpAddr::V6(source), Some(local)) if local.is_ipv6() => format!(
            "PROXY TCP6 {source} {} {} {}\r\n",
            local.ip(),
            peer.port(),
            local.port()
        )
        .into_bytes(),
        _ => b"PROXY UNKNOWN\r\n".to_vec(),
    }
}

pub(super) struct TunnelReport {
    end: End,
    bytes_tx: u64,
    bytes_rx: u64,
}

pub(super) enum ConnectAttempt {
    Cancelled,
    Timeout,
    Failed,
    Connected(TcpStream),
}

/// Счётчик байтов обоих направлений туннеля. Создаётся только при
/// записываемом span; при выключенной трассировке используется старый путь.
pub(super) struct Counted<T> {
    inner: T,
    read: Arc<AtomicU64>,
    written: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            let added = buf.filled().len().saturating_sub(before);
            if added > 0 {
                this.read.fetch_add(added as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(added)) = &poll {
            if *added > 0 {
                this.written.fetch_add(*added as u64, Ordering::Relaxed);
            }
        }
        poll
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(super) async fn login<S>(
    io: &mut S,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    attempt: Attempt,
    reject: &str,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut auth_span = trace::start_child("mail.auth_backend", SpanKind::Client);
    let auth = auth_exchange(session, peer, &attempt, shutdown).await;
    if auth_span.is_recording() {
        if let Some(status) = auth.status {
            auth_span.set_i64("http.response.status_code", i64::from(status));
        }
    }
    let Some(backend) = auth.backend else {
        let kind = auth.error_kind.unwrap_or("auth");
        if auth_span.is_recording() {
            if kind == "cancel" {
                auth_span.set_str("error.kind", kind);
            } else {
                auth_span.record_error(kind);
            }
        }
        if kind == "cancel" {
            auth_span.finish_with("aborted");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::aborted("cancel"));
        }
        auth_span.finish_with("error");
        let _ = send(io, reject, session.command_timeout).await;
        return Action::Stop(End::error(kind));
    };
    auth_span.finish_with("complete");
    // Effective credentials для backend: Auth-User/Auth-Pass ответа auth_http
    // (последнее вхождение) перекрывают исходные. Для CRAM-MD5/APOP/EXTERNAL
    // passwd остаётся None, пока auth_http не прислал Auth-Pass: digest/пустой
    // пароль в backend не отправляется.
    let mut effective = attempt.clone();
    if let Some(login) = &auth.login {
        effective.login = login.clone();
    }
    effective.passwd = auth.passwd.clone();
    // POP3/IMAP: nginx `did not send password` до ngx_mail_proxy_init —
    // без эффективного пароля backend не открываем. SMTP без пароля
    // подключается (greeting, EHLO/HELO, XCLIENT); отказ — позже, перед
    // AUTH PLAIN, если proxy_smtp_auth on. smtp_auth none и proxy_smtp_auth
    // off пароль для backend-диалога не требуют.
    if matches!(session.protocol, Protocol::Pop3 | Protocol::Imap) && effective.passwd.is_none() {
        let _ = send(io, mail_internal_error(session), session.command_timeout).await;
        return Action::Stop(End::error("credentials"));
    }
    let mut connect_span = trace::start_child("mail.backend_connect", SpanKind::Client);
    let connected = tokio::select! {
        () = shutdown.cancelled() => ConnectAttempt::Cancelled,
        result = timeout(session.command_timeout, TcpStream::connect(backend)) => match result {
            Err(_) => ConnectAttempt::Timeout,
            Ok(Err(_)) => ConnectAttempt::Failed,
            Ok(Ok(stream)) => ConnectAttempt::Connected(stream),
        },
    };
    let mut upstream = match connected {
        ConnectAttempt::Connected(stream) => {
            connect_span.finish_with("complete");
            stream
        }
        ConnectAttempt::Cancelled => {
            if connect_span.is_recording() {
                connect_span.set_str("error.kind", "cancel");
            }
            connect_span.finish_with("aborted");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::aborted("cancel"));
        }
        ConnectAttempt::Timeout => {
            if connect_span.is_recording() {
                connect_span.record_error("timeout");
            }
            connect_span.finish_with("error");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::error("timeout"));
        }
        ConnectAttempt::Failed => {
            if connect_span.is_recording() {
                connect_span.record_error("connect");
            }
            connect_span.finish_with("error");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::error("connect"));
        }
    };
    crate::http::disable_nagle(&upstream);
    match &session.proxy_tls {
        Some(tls) => {
            match connect_backend_tls(upstream, tls, backend, session.command_timeout, shutdown)
                .await
            {
                Ok(mut tls) => {
                    authenticated_tunnel(io, &mut tls, &effective, peer, session, shutdown).await
                }
                Err(end) => {
                    let _ = send(io, reject, session.command_timeout).await;
                    Action::Stop(end)
                }
            }
        }
        None => authenticated_tunnel(io, &mut upstream, &effective, peer, session, shutdown).await,
    }
}

/// Протокольно-корректный внутренний ответ почтового протокола
/// (`protocol->internal_server_error` в ngx_mail_*_module.c). Текст чужого
/// backend-ответа передаётся только при `proxy_pass_error_message on`
/// (см. authenticated_tunnel); по умолчанию — этот фиксированный ответ.
pub(super) fn mail_internal_error(session: &Session) -> &'static str {
    match session.protocol {
        Protocol::Smtp => "451 4.3.2 Internal server error\r\n",
        Protocol::Pop3 => "-ERR internal server error\r\n",
        Protocol::Imap => "* BAD internal server error\r\n",
    }
}

/// После успешного auth_http, TCP connect и TLS-рукопожатия (proxy_ssl)
/// ведёт nginx-style диалог с backend (greeting, EHLO/XCLIENT, AUTH PLAIN,
/// MAIL/RCPT или POP3 USER/PASS / IMAP LOGIN-литералы), и только затем
/// склеивает клиента с backend. На вход сюда попадает только уже защищённый
/// или явно разрешённый открытый канал.
pub(super) async fn authenticated_tunnel<S, U>(
    io: &mut S,
    upstream: &mut U,
    attempt: &Attempt,
    client_peer: SocketAddr,
    session: &Session,
    shutdown: &CancellationToken,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if session.proxy_protocol_out {
        let header = mail_proxy_v1_header(client_peer, attempt.local_addr);
        let wrote = timeout(session.command_timeout, upstream.write_all(&header)).await;
        let failed = match wrote {
            Ok(Ok(())) => None,
            Err(_) => Some("timeout"),
            Ok(Err(_)) => Some("io"),
        };
        if let Some(kind) = failed {
            let _ = send(io, mail_internal_error(session), session.command_timeout).await;
            return Action::Stop(End::error(kind));
        }
    }
    let timing = BackendTiming::new(session);
    let buffered = match backend_dialogue(
        io,
        upstream,
        attempt,
        client_peer,
        session,
        shutdown,
        &timing,
    )
    .await
    {
        Ok(buffered) => buffered,
        Err(failure) => {
            let BackendFailure { end, reply } = failure;
            // nginx ngx_mail_proxy_module.c:1093-1112: при
            // `proxy_pass_error_message on` несовпавший с ожидаемым ответ
            // backend (s->out = b->pos..b->last, вместе с CRLF) отправляется
            // клиенту как есть, затем s->quit = 1; при off — protocol
            // internal_server_error, как раньше. Ошибки без ответа backend
            // (таймаут, EOF, IO, credentials) всегда дают internal error.
            let passed = if session.proxy_pass_error_message {
                reply
            } else {
                None
            };
            match passed {
                Some(reply) => {
                    let _ = write_client(io, &reply, session.command_timeout).await;
                }
                None => {
                    let _ = send(io, mail_internal_error(session), session.command_timeout).await;
                }
            }
            return Action::Stop(end);
        }
    };
    // Для `smtp_auth none` ответ backend на RCPT TO (любой) уходит клиенту
    // первым, до начала двунаправленного туннеля.
    if !buffered.is_empty() && !write_client(io, &buffered, session.command_timeout).await {
        return Action::Stop(End::error("io"));
    }
    let mut tunnel_span = trace::start_child("mail.tunnel", SpanKind::Client);
    let recording = trace::current().is_some_and(|context| context.is_recording());
    let report = splice(io, upstream, session.proxy_timeout, shutdown, recording).await;
    if tunnel_span.is_recording() {
        tunnel_span.set_i64("bytes_tx", saturating_i64(report.bytes_tx));
        tunnel_span.set_i64("bytes_rx", saturating_i64(report.bytes_rx));
    }
    apply_end(&mut tunnel_span, report.end);
    tunnel_span.finish_with(report.end.outcome);
    Action::Stop(report.end)
}

const MAX_BACKEND_LINE: usize = 8 * 1024;
const MAX_BACKEND_REPLY_LINES: usize = 64;

/// Общий дедлайн backend-диалога (proxy_timeout, как таймер прокси-фазы в
/// nginx) и потолок одной операции (command_timeout). После диалога таймер
/// туннеля снова считается отдельно (`splice` с proxy_timeout).
struct BackendTiming {
    deadline: tokio::time::Instant,
    command: Duration,
}

impl BackendTiming {
    fn new(session: &Session) -> Self {
        Self {
            deadline: tokio::time::Instant::now() + session.proxy_timeout,
            command: session.command_timeout,
        }
    }

    fn step(&self) -> Option<Duration> {
        let left = self
            .deadline
            .saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            None
        } else {
            Some(left.min(self.command))
        }
    }
}

/// Эффективные login/passwd: недоверенные значения из auth_http повторно
/// проверяются перед вставкой в backend-команду; CR/LF/NUL и прочие C0/DEL
/// отвергаются (печатный ASCII 0x20..0x7e).
fn backend_safe(value: &str) -> bool {
    value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
}

/// `LOGIN=`/`NAME=` в XCLIENT — только безопасный токен без пробелов и управляющих.
pub(super) fn xclient_token_safe(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| (0x21..0x7f).contains(&byte))
}

async fn write_client<S>(io: &mut S, bytes: &[u8], limit: Duration) -> bool
where
    S: AsyncWrite + Unpin,
{
    matches!(
        timeout(limit, async {
            io.write_all(bytes).await?;
            io.flush().await
        })
        .await,
        Ok(Ok(()))
    )
}

async fn backend_write<U>(
    upstream: &mut U,
    bytes: &[u8],
    timing: &BackendTiming,
    shutdown: &CancellationToken,
) -> Result<(), End>
where
    U: AsyncWrite + Unpin,
{
    let Some(step) = timing.step() else {
        return Err(End::error("timeout"));
    };
    let write = tokio::select! {
        () = shutdown.cancelled() => return Err(End::aborted("cancel")),
        result = timeout(step, async {
            upstream.write_all(bytes).await?;
            upstream.flush().await
        }) => result,
    };
    match write {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(End::error("io")),
        Err(_) => Err(End::error("timeout")),
    }
}

/// Одна строка backend-ответа до CRLF (CRLF отрезается). Длина ограничена
/// MAX_BACKEND_LINE; не-UTF-8, EOF и oversize — ошибка backend-этапа.
async fn backend_read_line<U>(
    upstream: &mut U,
    timing: &BackendTiming,
    shutdown: &CancellationToken,
) -> Result<String, End>
where
    U: AsyncRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let Some(step) = timing.step() else {
            return Err(End::error("timeout"));
        };
        let read = tokio::select! {
            () = shutdown.cancelled() => return Err(End::aborted("cancel")),
            result = timeout(step, upstream.read(&mut byte)) => result,
        };
        match read {
            Err(_) => return Err(End::error("timeout")),
            Ok(Ok(1)) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n") {
                    buf.truncate(buf.len() - 2);
                    return String::from_utf8(buf).map_err(|_| End::error("upstream"));
                }
                if buf.len() > MAX_BACKEND_LINE {
                    return Err(End::error("upstream"));
                }
            }
            Ok(Ok(_)) => return Err(End::error("upstream")),
            Ok(Err(_)) => return Err(End::error("io")),
        }
    }
}

/// Ошибка backend-диалога. `reply` — сырой ответ backend вместе с CRLF,
/// не совпавший с ожидаемым (4xx/5xx greeting, EHLO/XCLIENT/AUTH/MAIL,
/// POP3 USER/PASS, IMAP LOGIN и т.п.). При `proxy_pass_error_message on`
/// он передаётся клиенту как есть (nginx: `s->out = b->pos..b->last`,
/// `s->quit = 1`); при off — прежняя protocol internal error.
struct BackendFailure {
    end: End,
    reply: Option<Vec<u8>>,
}

impl BackendFailure {
    fn reply(end: End, reply: Vec<u8>) -> Self {
        Self {
            end,
            reply: Some(reply),
        }
    }
}

impl From<End> for BackendFailure {
    fn from(end: End) -> Self {
        Self { end, reply: None }
    }
}

struct SmtpReply {
    code: u16,
    /// Сырые строки ответа вместе с CRLF (нужно для RCPT TO в `none`).
    raw: Vec<u8>,
}

fn smtp_reply_code(line: &str) -> Option<u16> {
    let bytes = line.as_bytes();
    if bytes.len() < 3 || !bytes[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    match bytes.get(3) {
        None | Some(b' ') | Some(b'-') => {}
        Some(_) => return None,
    }
    let mut code = 0u16;
    for byte in &bytes[..3] {
        code = code * 10 + u16::from(byte - b'0');
    }
    Some(code)
}

/// SMTP-ответ backend: первая строка задаёт код; многострочный ответ (`250-`)
/// продолжается строками того же кода до строки с пробелом/концом.
async fn smtp_reply<U>(
    upstream: &mut U,
    timing: &BackendTiming,
    shutdown: &CancellationToken,
) -> Result<SmtpReply, BackendFailure>
where
    U: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut first: Option<u16> = None;
    let mut lines = 0usize;
    loop {
        let line = backend_read_line(upstream, timing, shutdown).await?;
        let Some(code) = smtp_reply_code(&line) else {
            raw.extend_from_slice(line.as_bytes());
            raw.extend_from_slice(b"\r\n");
            return Err(BackendFailure::reply(End::error("upstream"), raw));
        };
        match first {
            None => first = Some(code),
            Some(expected) if expected != code => {
                raw.extend_from_slice(line.as_bytes());
                raw.extend_from_slice(b"\r\n");
                return Err(BackendFailure::reply(End::error("upstream"), raw));
            }
            Some(_) => {}
        }
        let more = line.as_bytes().get(3) == Some(&b'-');
        raw.extend_from_slice(line.as_bytes());
        raw.extend_from_slice(b"\r\n");
        lines += 1;
        if more {
            if lines >= MAX_BACKEND_REPLY_LINES
                || raw.len() > MAX_BACKEND_LINE * MAX_BACKEND_REPLY_LINES
            {
                return Err(BackendFailure::from(End::error("upstream")));
            }
            continue;
        }
        return Ok(SmtpReply { code, raw });
    }
}

async fn backend_dialogue<S, U>(
    io: &mut S,
    upstream: &mut U,
    attempt: &Attempt,
    client_peer: SocketAddr,
    session: &Session,
    shutdown: &CancellationToken,
    timing: &BackendTiming,
) -> Result<Vec<u8>, BackendFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    match session.protocol {
        Protocol::Smtp => {
            smtp_backend_dialogue(
                io,
                upstream,
                attempt,
                client_peer,
                session,
                shutdown,
                timing,
            )
            .await
        }
        Protocol::Pop3 => pop3_backend_dialogue(upstream, attempt, shutdown, timing).await,
        Protocol::Imap => imap_backend_dialogue(upstream, attempt, shutdown, timing).await,
    }
}

/// POP3 reauth (ngx_mail_proxy_module.c:277-345): greeting `+OK`,
/// `USER <effective login>`, `PASS <effective passwd>`, каждый ответ `+OK`.
async fn pop3_backend_dialogue<U>(
    upstream: &mut U,
    attempt: &Attempt,
    shutdown: &CancellationToken,
    timing: &BackendTiming,
) -> Result<Vec<u8>, BackendFailure>
where
    U: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = backend_read_line(upstream, timing, shutdown).await?;
    if !greeting.starts_with("+OK") {
        return Err(BackendFailure::reply(
            End::error("upstream"),
            format!("{greeting}\r\n").into_bytes(),
        ));
    }
    if !backend_safe(&attempt.login) {
        return Err(End::error("credentials").into());
    }
    backend_write(
        upstream,
        format!("USER {}\r\n", attempt.login).as_bytes(),
        timing,
        shutdown,
    )
    .await?;
    let user_reply = backend_read_line(upstream, timing, shutdown).await?;
    if !user_reply.starts_with("+OK") {
        return Err(BackendFailure::reply(
            End::error("upstream"),
            format!("{user_reply}\r\n").into_bytes(),
        ));
    }
    let Some(passwd) = attempt
        .passwd
        .as_deref()
        .filter(|value| backend_safe(value))
    else {
        return Err(End::error("credentials").into());
    };
    backend_write(
        upstream,
        format!("PASS {passwd}\r\n").as_bytes(),
        timing,
        shutdown,
    )
    .await?;
    let reply = backend_read_line(upstream, timing, shutdown).await?;
    if !reply.starts_with("+OK") {
        return Err(BackendFailure::reply(
            End::error("upstream"),
            format!("{reply}\r\n").into_bytes(),
        ));
    }
    // Финальный +OK на PASS остаётся в буфере прокси и уходит клиенту перед
    // началом туннеля (как nginx ngx_mail_proxy_module.c:317-338).
    Ok(format!("{reply}\r\n").into_bytes())
}

/// IMAP reauth (ngx_mail_proxy_module.c:417-477):
/// greeting `* OK`; `<tag> LOGIN {len}\r\n`, `+`; `<login> {len}\r\n`, `+`;
/// `<passwd>\r\n`, `<tag> OK`. Тег — тег клиентской LOGIN/AUTHENTICATE команды.
async fn imap_backend_dialogue<U>(
    upstream: &mut U,
    attempt: &Attempt,
    shutdown: &CancellationToken,
    timing: &BackendTiming,
) -> Result<Vec<u8>, BackendFailure>
where
    U: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = backend_read_line(upstream, timing, shutdown).await?;
    if !greeting.starts_with("* OK") {
        return Err(BackendFailure::reply(
            End::error("upstream"),
            format!("{greeting}\r\n").into_bytes(),
        ));
    }
    let tag = attempt
        .tag
        .as_deref()
        .filter(|tag| {
            !tag.is_empty()
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b'*')
        })
        .ok_or(End::error("credentials"))?;
    if !backend_safe(&attempt.login) {
        return Err(End::error("credentials").into());
    }
    let Some(passwd) = attempt
        .passwd
        .as_deref()
        .filter(|value| backend_safe(value))
    else {
        return Err(End::error("credentials").into());
    };
    backend_write(
        upstream,
        format!("{tag} LOGIN {{{}}}\r\n", attempt.login.len()).as_bytes(),
        timing,
        shutdown,
    )
    .await?;
    let login_reply = backend_read_line(upstream, timing, shutdown).await?;
    if !login_reply.starts_with('+') {
        return Err(BackendFailure::reply(
            End::error("upstream"),
            format!("{login_reply}\r\n").into_bytes(),
        ));
    }
    backend_write(
        upstream,
        format!("{} {{{}}}\r\n", attempt.login, passwd.len()).as_bytes(),
        timing,
        shutdown,
    )
    .await?;
    let user_reply = backend_read_line(upstream, timing, shutdown).await?;
    if !user_reply.starts_with('+') {
        return Err(BackendFailure::reply(
            End::error("upstream"),
            format!("{user_reply}\r\n").into_bytes(),
        ));
    }
    backend_write(
        upstream,
        format!("{passwd}\r\n").as_bytes(),
        timing,
        shutdown,
    )
    .await?;
    let reply = backend_read_line(upstream, timing, shutdown).await?;
    let ok = reply
        .strip_prefix(tag)
        .is_some_and(|rest| rest.trim_start().starts_with("OK"));
    if !ok {
        return Err(BackendFailure::reply(
            End::error("upstream"),
            format!("{reply}\r\n").into_bytes(),
        ));
    }
    // Финальный tagged OK остаётся в буфере прокси и уходит клиенту перед
    // началом туннеля (ngx_mail_proxy_module.c:478-499).
    Ok(format!("{reply}\r\n").into_bytes())
}

/// `NAME` для XCLIENT: первый PTR адреса, если `resolver.resolve` этого имени
/// возвращает тот же IP. Без резолвера, при ошибке, пустом или небезопасном
/// имени, либо если прямой ответ не содержит `ip`, остаётся `[UNAVAILABLE]`.
/// Аргумент HELO клиента не используется. Ошибка lookup не прерывает диалог.
async fn xclient_name(resolver: Option<&crate::dns::Resolver>, ip: IpAddr) -> String {
    let Some(resolver) = resolver else {
        return "[UNAVAILABLE]".to_string();
    };
    let Ok(names) = resolver.resolve_ptr(ip).await else {
        return "[UNAVAILABLE]".to_string();
    };
    let Some(name) = names.first() else {
        return "[UNAVAILABLE]".to_string();
    };
    if !xclient_token_safe(name) {
        return "[UNAVAILABLE]".to_string();
    }
    match resolver.resolve(name).await {
        Ok(addrs) if addrs.contains(&ip) => name.clone(),
        _ => "[UNAVAILABLE]".to_string(),
    }
}

/// SMTP backend (ngx_mail_proxy_module.c:580-861, 1053-1088). После
/// M2-заголовка: greeting `220`; первый `EHLO|HELO <server_name|nginr>` → `250`
/// (как nginx: `EHLO`, если клиент использовал ESMTP или `xclient on`,
/// иначе `HELO`); при `xclient on` без ESMTP клиента первый `EHLO` всё равно
/// отправляется;
/// при `xclient on` — `XCLIENT ADDR=[IPV6:]<effective ip> [LOGIN=<...>]
/// NAME=<PTR с forward-подтверждением или [UNAVAILABLE]>` (220|250), затем
/// replay клиентского HELO/EHLO → 250;
/// при `proxy_smtp_auth on` и клиентском методе не none — `AUTH PLAIN` → 235
/// и синтезированный клиенту `235 2.0.0 OK`; для `none` — сохранённые
/// `MAIL FROM`/`RCPT TO` (250 / любой ответ, который вернётся клиенту).
async fn smtp_backend_dialogue<S, U>(
    client: &mut S,
    upstream: &mut U,
    attempt: &Attempt,
    client_peer: SocketAddr,
    session: &Session,
    shutdown: &CancellationToken,
    timing: &BackendTiming,
) -> Result<Vec<u8>, BackendFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let greeting = smtp_reply(upstream, timing, shutdown).await?;
    if greeting.code != 220 {
        return Err(BackendFailure::reply(End::error("upstream"), greeting.raw));
    }
    // nginx fallback — hostname машины; здесь — server_name, иначе `nginr`.
    let server_name = session
        .server_name
        .as_deref()
        .filter(|name| !name.is_empty() && header_safe(name))
        .unwrap_or("nginr");
    // ngx_mail_proxy_module.c:599: `(s->esmtp || pcf->xclient) ? "EHLO " : "HELO "`.
    // xclient on всегда требует EHLO; при xclient off выбор зависит только от
    // того, здоровался ли клиент через EHLO. Клиент без HELO/EHLO (attempt
    // без smtp_helo, esmtp=false) получает `HELO server_name`, как и nginx,
    // где esmtp по умолчанию 0. Ответ backend на обе команды ожидается 250.
    let hello_command = if session.xclient || attempt.smtp_esmtp {
        "EHLO"
    } else {
        "HELO"
    };
    backend_write(
        upstream,
        format!("{hello_command} {server_name}\r\n").as_bytes(),
        timing,
        shutdown,
    )
    .await?;
    let reply = smtp_reply(upstream, timing, shutdown).await?;
    if reply.code != 250 {
        return Err(BackendFailure::reply(End::error("upstream"), reply.raw));
    }
    if session.xclient {
        let addr = match client_peer.ip() {
            IpAddr::V6(ip) => format!("IPV6:{ip}"),
            IpAddr::V4(ip) => ip.to_string(),
        };
        // NAME — первый PTR effective IP, подтверждённый прямым A/AAAA
        // (`resolver.resolve` содержит этот IP). Резолвер берётся только из
        // `session.auth.resolver`. Нет резолвера, ошибка, пустое или
        // не-header-safe имя, либо forward не совпал — `NAME=[UNAVAILABLE]`.
        // HELO клиента не подставляется. Сбой lookup не меняет код SMTP.
        let name = xclient_name(session.auth.resolver.as_deref(), client_peer.ip()).await;
        let mut line = format!("XCLIENT ADDR={addr}");
        if attempt.method != AuthMethod::None
            && !attempt.login.is_empty()
            && !session.proxy_smtp_auth
        {
            if !xclient_token_safe(&attempt.login) {
                return Err(End::error("credentials").into());
            }
            line.push_str(" LOGIN=");
            line.push_str(&attempt.login);
        }
        line.push_str(" NAME=");
        line.push_str(&name);
        line.push_str("\r\n");
        if line.len() > MAX_BACKEND_LINE {
            return Err(End::error("credentials").into());
        }
        backend_write(upstream, line.as_bytes(), timing, shutdown).await?;
        let xclient_reply = smtp_reply(upstream, timing, shutdown).await?;
        if xclient_reply.code != 220 && xclient_reply.code != 250 {
            return Err(BackendFailure::reply(
                End::error("upstream"),
                xclient_reply.raw,
            ));
        }
        if let Some(helo) = &attempt.smtp_helo {
            if helo.is_empty() || !header_safe(helo) {
                return Err(End::error("credentials").into());
            }
            let command = if attempt.smtp_esmtp { "EHLO" } else { "HELO" };
            backend_write(
                upstream,
                format!("{command} {helo}\r\n").as_bytes(),
                timing,
                shutdown,
            )
            .await?;
            let helo_reply = smtp_reply(upstream, timing, shutdown).await?;
            if helo_reply.code != 250 {
                return Err(BackendFailure::reply(
                    End::error("upstream"),
                    helo_reply.raw,
                ));
            }
        }
    }
    if attempt.method == AuthMethod::None {
        let Some(from) = attempt
            .smtp_from
            .as_deref()
            .filter(|value| backend_safe(value))
        else {
            return Err(End::error("credentials").into());
        };
        let Some(to) = attempt
            .smtp_to
            .as_deref()
            .filter(|value| backend_safe(value))
        else {
            return Err(End::error("credentials").into());
        };
        backend_write(upstream, format!("{from}\r\n").as_bytes(), timing, shutdown).await?;
        let mail_reply = smtp_reply(upstream, timing, shutdown).await?;
        if mail_reply.code != 250 {
            return Err(BackendFailure::reply(
                End::error("upstream"),
                mail_reply.raw,
            ));
        }
        backend_write(upstream, format!("{to}\r\n").as_bytes(), timing, shutdown).await?;
        // Любой код ответа backend на RCPT TO принимается (nginx: case
        // ngx_smtp_to: return NGX_OK) и пересылается клиенту.
        let reply = smtp_reply(upstream, timing, shutdown).await?;
        return Ok(reply.raw);
    }
    if session.proxy_smtp_auth {
        let (Some(passwd), true) = (
            attempt
                .passwd
                .as_deref()
                .filter(|value| backend_safe(value)),
            backend_safe(&attempt.login),
        ) else {
            return Err(End::error("credentials").into());
        };
        // Ровно как nginx `%Z%V%Z%V`: NUL login NUL passwd (без authzid).
        let mut payload = Vec::with_capacity(attempt.login.len() + passwd.len() + 2);
        payload.push(0);
        payload.extend_from_slice(attempt.login.as_bytes());
        payload.push(0);
        payload.extend_from_slice(passwd.as_bytes());
        let encoded = imap_b64_encode(&payload);
        backend_write(
            upstream,
            format!("AUTH PLAIN {encoded}\r\n").as_bytes(),
            timing,
            shutdown,
        )
        .await?;
        let auth_reply = smtp_reply(upstream, timing, shutdown).await?;
        if auth_reply.code != 235 {
            return Err(BackendFailure::reply(
                End::error("upstream"),
                auth_reply.raw,
            ));
        }
    }
    // nginx синтезирует клиенту `235 2.0.0 OK` сам (smtp_auth_ok);
    // клиентский AUTH-обмен в backend не пересылается.
    if !write_client(client, SMTP_AUTH_OK.as_bytes(), session.command_timeout).await {
        return Err(End::error("io").into());
    }
    Ok(Vec::new())
}

pub(super) async fn splice<C, U>(
    client: &mut C,
    upstream: &mut U,
    limit: Duration,
    shutdown: &CancellationToken,
    recording: bool,
) -> TunnelReport
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if recording {
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));
        let mut client = Counted {
            inner: client,
            read: Arc::clone(&bytes_tx),
            written: Arc::clone(&bytes_rx),
        };
        let end = tokio::select! {
            () = shutdown.cancelled() => End::aborted("cancel"),
            result = timeout(limit, tokio::io::copy_bidirectional(&mut client, upstream)) => {
                match result {
                    Ok(Ok(_)) => End::complete(),
                    Ok(Err(_)) => End::error("io"),
                    Err(_) => End::error("timeout"),
                }
            }
        };
        TunnelReport {
            end,
            bytes_tx: bytes_tx.load(Ordering::Relaxed),
            bytes_rx: bytes_rx.load(Ordering::Relaxed),
        }
    } else {
        let end = tokio::select! {
            () = shutdown.cancelled() => End::aborted("cancel"),
            result = timeout(limit, tokio::io::copy_bidirectional(client, upstream)) => {
                match result {
                    Ok(Ok((tx, rx))) => {
                        return TunnelReport { end: End::complete(), bytes_tx: tx, bytes_rx: rx };
                    }
                    Ok(Err(_)) => End::error("io"),
                    Err(_) => End::error("timeout"),
                }
            }
        };
        TunnelReport {
            end,
            bytes_tx: 0,
            bytes_rx: 0,
        }
    }
}
