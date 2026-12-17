use super::*;

pub(super) const MAX_HEAD: usize = 8 * 1024;

#[derive(Clone)]
pub(super) struct AuthOutcome {
    pub(super) backend: Option<SocketAddr>,
    pub(super) status: Option<u16>,
    pub(super) error_kind: Option<&'static str>,
    /// Effective backend login/passwd после необязательных override-заголовков
    /// Auth-User/Auth-Pass ответа auth_http. Потребители backend-reauth — M7.
    #[allow(dead_code)]
    pub(super) login: Option<String>,
    #[allow(dead_code)]
    pub(super) passwd: Option<String>,
}

impl AuthOutcome {
    fn success(backend: SocketAddr, status: u16, login: String, passwd: Option<String>) -> Self {
        Self {
            backend: Some(backend),
            status: Some(status),
            error_kind: None,
            login: Some(login),
            passwd,
        }
    }

    fn failure(kind: &'static str) -> Self {
        Self {
            backend: None,
            status: None,
            error_kind: Some(kind),
            login: None,
            passwd: None,
        }
    }

    fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// Варианты для будущих mechanisms M4–M6: таблица Auth-Method уже сейчас
// должна быть полной, даже пока клиентские команды создают только Plain.
#[allow(dead_code)]
pub(super) enum AuthMethod {
    Plain,
    Apop,
    CramMd5,
    External,
    None,
}

impl AuthMethod {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Apop => "apop",
            Self::CramMd5 => "cram-md5",
            Self::External => "external",
            Self::None => "none",
        }
    }
}

/// SASL-имена включённых механизмов в фиксированном порядке nginx:
/// PLAIN, LOGIN, CRAM-MD5, EXTERNAL. APOP и NONE в SASL/AUTH не входят.
pub(super) fn mail_auth_names(mask: u8) -> Vec<&'static str> {
    let mut names = Vec::new();
    if mask & MAIL_AUTH_PLAIN != 0 {
        names.push("PLAIN");
    }
    if mask & MAIL_AUTH_LOGIN != 0 {
        names.push("LOGIN");
    }
    if mask & MAIL_AUTH_CRAM_MD5 != 0 {
        names.push("CRAM-MD5");
    }
    if mask & MAIL_AUTH_EXTERNAL != 0 {
        names.push("EXTERNAL");
    }
    names
}

/// SASL-имена POP3: при включённом PLAIN nginx дополнительно добавляет
/// SASL-имя LOGIN (не отдельный допустимый токен `pop3_auth`). APOP не входит.
pub(super) fn pop3_auth_names(mask: u8) -> Vec<&'static str> {
    let mut names = Vec::new();
    if mask & MAIL_AUTH_PLAIN != 0 {
        names.push("PLAIN");
        names.push("LOGIN");
    }
    if mask & MAIL_AUTH_CRAM_MD5 != 0 {
        names.push("CRAM-MD5");
    }
    if mask & MAIL_AUTH_EXTERNAL != 0 {
        names.push("EXTERNAL");
    }
    names
}

#[derive(Clone)]
pub(super) struct Attempt {
    pub(super) method: AuthMethod,
    pub(super) user: String,
    pub(super) pass: String,
    /// Salt/challenge для Auth-Salt (серверный, без CRLF); для plain не шлётся.
    pub(super) salt: Option<String>,
    /// Effective backend login/passwd: инициализируются клиентскими значениями
    /// (passwd только для plain), затем могут быть переопределены ответом.
    pub(super) login: String,
    pub(super) passwd: Option<String>,
    pub(super) protocol: &'static str,
    /// PEM листового сертификата клиента (TLS текущего соединения), если
    /// клиент его предъявил. Значение принадлежит одному соединению и не
    /// хранится в общем `Session`.
    pub(super) client_cert_pem: Option<Vec<u8>>,
    /// Локальный адрес listener'а исходного клиентского соединения. Нужен
    /// для исходящей строки PROXY v1 в backend (`proxy_protocol on`).
    pub(super) local_addr: Option<SocketAddr>,
    /// Аргумент последнего клиентского HELO/EHLO (SMTP). Пересылается backend
    /// после XCLIENT; пустой — клиент не здоровался.
    pub(super) smtp_helo: Option<String>,
    /// Клиент использовал EHLO (ESMTP): от этого зависит HELO/EHLO при replay.
    pub(super) smtp_esmtp: bool,
    /// Полная клиентская команда `MAIL FROM:...` (без CRLF) для `smtp_auth none`.
    pub(super) smtp_from: Option<String>,
    /// Полная клиентская команда `RCPT TO:...` (без CRLF) для `smtp_auth none`.
    pub(super) smtp_to: Option<String>,
    /// Тег клиентской IMAP-команды (LOGIN / AUTHENTICATE): им же тегируется
    /// `LOGIN`-reauth в backend.
    pub(super) tag: Option<String>,
}

impl Attempt {
    pub(super) fn plain(
        user: String,
        pass: String,
        protocol: &'static str,
        client_cert_pem: Option<Vec<u8>>,
        local_addr: Option<SocketAddr>,
    ) -> Self {
        let login = user.clone();
        let passwd = Some(pass.clone());
        Self {
            method: AuthMethod::Plain,
            user,
            pass,
            salt: None,
            login,
            passwd,
            protocol,
            client_cert_pem,
            local_addr,
            smtp_helo: None,
            smtp_esmtp: false,
            smtp_from: None,
            smtp_to: None,
            tag: None,
        }
    }

    /// `Auth-Method: none` (SMTP MAIL FROM/RCPT TO без AUTH): login/passwd
    /// пусты, effective credentials — только из override-ответа auth_http.
    pub(super) fn none(
        protocol: &'static str,
        client_cert_pem: Option<Vec<u8>>,
        local_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            method: AuthMethod::None,
            user: String::new(),
            pass: String::new(),
            salt: None,
            login: String::new(),
            passwd: None,
            protocol,
            client_cert_pem,
            local_addr,
            smtp_helo: None,
            smtp_esmtp: false,
            smtp_from: None,
            smtp_to: None,
            tag: None,
        }
    }

    pub(super) fn with_tag(mut self, tag: &str) -> Self {
        self.tag = Some(tag.to_string());
        self
    }

    /// Переносит SMTP-состояние клиента (HELO/EHLO, MAIL/RCPT) в attempt.
    pub(super) fn with_smtp(mut self, state: &State) -> Self {
        self.smtp_helo = state.smtp_helo.clone();
        self.smtp_esmtp = state.smtp_esmtp;
        self.smtp_from = state.smtp_from.clone();
        self.smtp_to = state.smtp_to.clone();
        self
    }
}

enum LookupFailure {
    Cancel,
    Timeout,
    Resolve,
}

impl AuthEndpoint {
    /// Addresses to try for one authentication attempt. A hostname with a
    /// configured mail `resolver` is looked up through the asynchronous DNS
    /// core (which owns the TTL/negative cache and single-flight coalescing);
    /// literal targets and the startup OS resolution never query DNS here.
    async fn addresses(
        &self,
        deadline: tokio::time::Instant,
        shutdown: &CancellationToken,
    ) -> Result<Vec<SocketAddr>, LookupFailure> {
        let (Some(name), Some(resolver)) = (&self.name, &self.resolver) else {
            return Ok(self.static_addrs.clone());
        };
        let lookup = async {
            // The combined A/AAAA lookup future is large; keep it behind a
            // pointer so it does not enlarge every mail session future.
            match Box::pin(resolver.resolve(name)).await {
                Ok(ips) => Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, self.port))
                    .collect()),
                Err(crate::dns::ResolveError::Timeout) => Err(LookupFailure::Timeout),
                Err(_) => Err(LookupFailure::Resolve),
            }
        };
        tokio::select! {
            () = shutdown.cancelled() => Err(LookupFailure::Cancel),
            result = timeout_at(deadline, lookup) => match result {
                Err(_) => Err(LookupFailure::Timeout),
                Ok(result) => result,
            }
        }
    }

    /// Starting index for a freshly resolved (or static) address set; rotates
    /// the first address tried between authentication attempts.
    fn next_start(&self, len: usize) -> usize {
        if len <= 1 {
            return 0;
        }
        self.cursor.fetch_add(1, Ordering::Relaxed) % len
    }
}

pub(super) async fn auth_exchange(
    session: &Session,
    peer: SocketAddr,
    attempt: &Attempt,
    shutdown: &CancellationToken,
) -> AuthOutcome {
    if shutdown.is_cancelled() {
        return AuthOutcome::failure("cancel");
    }
    if !header_safe(&attempt.user) || !header_safe(&attempt.pass) {
        return AuthOutcome::failure("invalid");
    }
    let Some(request) = auth_request(session, peer, attempt) else {
        return AuthOutcome::failure("invalid");
    };
    let deadline = tokio::time::Instant::now() + session.auth_timeout;
    let addrs = match session.auth.addresses(deadline, shutdown).await {
        Ok(addrs) if !addrs.is_empty() => addrs,
        Ok(_) => return AuthOutcome::failure("resolve"),
        Err(LookupFailure::Cancel) => return AuthOutcome::failure("cancel"),
        Err(LookupFailure::Timeout) => return AuthOutcome::failure("timeout"),
        Err(LookupFailure::Resolve) => return AuthOutcome::failure("resolve"),
    };
    let start = session.auth.next_start(addrs.len());
    let mut connected = None;
    for offset in 0..addrs.len() {
        let addr = addrs[(start + offset) % addrs.len()];
        let stream = tokio::select! {
            () = shutdown.cancelled() => return AuthOutcome::failure("cancel"),
            result = timeout_at(deadline, TcpStream::connect(addr)) => {
                match result {
                    Err(_) => return AuthOutcome::failure("timeout"),
                    Ok(Err(_)) => continue,
                    Ok(Ok(stream)) => stream,
                }
            }
        };
        connected = Some(stream);
        break;
    }
    let Some(mut stream) = connected else {
        return AuthOutcome::failure("connect");
    };
    crate::http::disable_nagle(&stream);
    match timeout_at(deadline, stream.write_all(&request)).await {
        Err(_) => return AuthOutcome::failure("timeout"),
        Ok(Err(_)) => return AuthOutcome::failure("io"),
        Ok(Ok(())) => {}
    }
    let Some(head) = read_http_head(&mut stream, deadline).await else {
        return AuthOutcome::failure("protocol");
    };
    let Some((status, headers)) = parse_status(&head) else {
        return AuthOutcome::failure("protocol");
    };
    if status != 200 {
        return AuthOutcome::failure("auth_rejected").with_status(status);
    }
    if header_value(&headers, "Auth-Status") != Some("OK") {
        return AuthOutcome::failure("auth_rejected").with_status(status);
    }
    let Some(server) = header_value(&headers, "Auth-Server") else {
        return AuthOutcome::failure("protocol").with_status(status);
    };
    let Some(port) = header_value(&headers, "Auth-Port") else {
        return AuthOutcome::failure("protocol").with_status(status);
    };
    let Ok(ip) = server.parse::<IpAddr>() else {
        return AuthOutcome::failure("protocol").with_status(status);
    };
    let Ok(port) = port.parse::<u16>() else {
        return AuthOutcome::failure("protocol").with_status(status);
    };
    if port == 0 {
        return AuthOutcome::failure("protocol").with_status(status);
    }
    let login = match header_value_last(&headers, "Auth-User") {
        Some(value) if header_safe(value) => value.to_string(),
        Some(_) => return AuthOutcome::failure("protocol").with_status(status),
        None => attempt.login.clone(),
    };
    let passwd = match header_value_last(&headers, "Auth-Pass") {
        Some(value) if header_safe(value) => Some(value.to_string()),
        Some(_) => return AuthOutcome::failure("protocol").with_status(status),
        None => attempt.passwd.clone(),
    };
    AuthOutcome::success(SocketAddr::new(ip, port), status, login, passwd)
}

pub(super) fn auth_request(
    session: &Session,
    peer: SocketAddr,
    attempt: &Attempt,
) -> Option<Vec<u8>> {
    if session
        .auth_path
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return None;
    }
    let mut out = Vec::new();
    push_line(&mut out, &format!("GET {} HTTP/1.1", session.auth_path));
    push_line(&mut out, &format!("Host: {}", session.auth.host));
    push_line(
        &mut out,
        &format!("Auth-Method: {}", attempt.method.as_str()),
    );
    push_line(
        &mut out,
        &format!("Auth-User: {}", escape_mail_auth(attempt.user.as_bytes())),
    );
    push_line(
        &mut out,
        &format!("Auth-Pass: {}", escape_mail_auth(attempt.pass.as_bytes())),
    );
    if attempt.method != AuthMethod::Plain {
        if let Some(salt) = &attempt.salt {
            if !salt.is_empty() {
                // Auth-Salt — raw server-generated salt (nginx `<...@host>`
                // или base64 challenge); пустой nginx не шлёт. CR/LF/control
                // и не-ASCII отвергаются header_safe.
                if !header_safe(salt) {
                    return None;
                }
                push_line(&mut out, &format!("Auth-Salt: {salt}"));
            }
        }
    }
    push_line(&mut out, &format!("Auth-Protocol: {}", attempt.protocol));
    push_line(&mut out, "Auth-Login-Attempt: 1");
    push_line(&mut out, &format!("Client-IP: {}", peer.ip()));
    // Client-Host — server_name этого mail server, как в SMTP-приветствии:
    // непустое имя, прошедшее header_safe, иначе литерал nginr. Это не PTR
    // и не HELO. Пробел header_safe пропускает. Небезопасное имя не отменяет
    // весь auth_request.
    let client_host = match session.server_name.as_deref() {
        Some(name) if !name.is_empty() && header_safe(name) => name,
        _ => "nginr",
    };
    push_line(&mut out, &format!("Client-Host: {client_host}"));
    // Заголовок PROXY protocol этого соединения (если был разобран): четыре
    // поля отправляются независимо от доверия set_real_ip_from, поскольку
    // описывают сам факт заголовка. Для UNKNOWN/LOCAL/UNIX/UNSPEC полей нет.
    if let Some(info) = crate::server::proxy_protocol::current() {
        if let Some(source) = info.source {
            push_line(&mut out, &format!("Proxy-Protocol-Addr: {}", source.ip()));
            push_line(&mut out, &format!("Proxy-Protocol-Port: {}", source.port()));
        }
        if let Some(destination) = info.destination {
            push_line(
                &mut out,
                &format!("Proxy-Protocol-Server-Addr: {}", destination.ip()),
            );
            push_line(
                &mut out,
                &format!("Proxy-Protocol-Server-Port: {}", destination.port()),
            );
        }
    }
    // Auth-Method: none (SMTP MAIL FROM/RCPT TO без AUTH): уже разобранные
    // строки без CR/LF. header_safe дополнительно отвергает C0/DEL (0x20..0x7e),
    // поэтому сырой клиентский ввод не может разорвать HTTP-заголовок.
    if attempt.method == AuthMethod::None {
        for (name, value) in [
            ("Auth-SMTP-Helo", attempt.smtp_helo.as_deref().unwrap_or("")),
            ("Auth-SMTP-From", attempt.smtp_from.as_deref().unwrap_or("")),
            ("Auth-SMTP-To", attempt.smtp_to.as_deref().unwrap_or("")),
        ] {
            if !header_safe(value) {
                return None;
            }
            push_line(&mut out, &format!("{name}: {value}"));
        }
    }
    if session.auth_http_pass_client_cert && session.client_auth {
        if let Some(cert) = &attempt.client_cert_pem {
            push_line(
                &mut out,
                &format!("Auth-SSL-Cert: {}", escape_mail_auth(cert)),
            );
        }
    }
    push_line(&mut out, "Connection: close");
    // В nginx дополнительные заголовки дописываются в конец запроса после
    // всех встроенных: повторы и совпадение имён со встроенными допустимы.
    for header in &session.auth_http_headers {
        push_line(&mut out, &format!("{}: {}", header.name, header.value));
    }
    out.extend(b"\r\n");
    Some(out)
}

/// Экранирование как `ngx_escape_uri(..., NGX_ESCAPE_MAIL_AUTH)` в nginx:
/// кодируются `%00-%1F`, пробел, `%` и байты `>= 0x80` (таблица совпадает
/// с memcached); hex — заглавные. Для PEM это переводы строк `%0A` и
/// пробелы `%20`.
pub(super) fn escape_mail_auth(value: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &byte in value {
        if byte <= 0x20 || byte == b'%' || byte >= 0x80 {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        } else {
            out.push(byte as char);
        }
    }
    out
}

pub(super) fn push_line(out: &mut Vec<u8>, line: &str) {
    out.extend(line.as_bytes());
    out.extend(b"\r\n");
}

pub(super) async fn read_http_head<S>(io: &mut S, deadline: tokio::time::Instant) -> Option<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < MAX_HEAD {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return None;
        }
        match timeout(left, io.read(&mut byte)).await {
            Ok(Ok(1)) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    return Some(buf);
                }
            }
            _ => return None,
        }
    }
    None
}

pub(super) fn parse_status(head: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.split(' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let code: u16 = parts.next()?.parse().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        if headers.len() >= 64 {
            return None;
        }
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Some((code, headers))
}

pub(super) fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Для override-заголовков nginx перезаписывает значение каждым следующим
/// Auth-User/Auth-Pass, поэтому действует последнее вхождение.
pub(super) fn header_value_last<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub(super) fn decode_plain(raw: &str) -> Option<(String, String)> {
    let bytes = crate::access::base64_decode(raw)?;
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

pub(super) fn utf8_clean(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !header_safe(text) {
        return None;
    }
    Some(text.to_string())
}

pub(super) fn header_safe(value: &str) -> bool {
    value.bytes().all(|byte| (0x20..0x7f).contains(&byte))
}
