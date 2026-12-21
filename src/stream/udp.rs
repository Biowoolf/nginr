use std::collections::HashMap;

use super::variables::{
    apply_sets, emit_access_log, resolve_dynamic_pass, StreamVars, UpstreamAttempt,
};
use super::*;

pub(super) const MAX_DATAGRAM: usize = 64 * 1024;
const MAX_UDP_BINDINGS: usize = 1024;
const MAX_UDP_DATAGRAMS_PER_BINDING: u32 = 1024;
const DEFAULT_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

pub(super) struct UdpReport {
    end: End,
    bytes_tx: u64,
    bytes_rx: u64,
    datagrams: u64,
}

pub async fn run_udp(
    socket: Arc<UdpSocket>,
    meta: Meta,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    active: Arc<AtomicUsize>,
) {
    run_udp_with_span(
        trace::start_root("stream.udp.worker", 0),
        socket,
        meta,
        slots,
        shutdown,
        active,
    )
    .await;
}

/// Общий жизненный цикл спана. В тестах `run_udp` по-прежнему зовёт
/// `start_root` (no-op без глобальной трассировки); тест передаёт capture-спан
/// из `build_test_root`, чтобы увидеть настоящий `finish_with`.
#[cfg(test)]
pub(super) async fn run_udp_with_span(
    span: trace::Span,
    socket: Arc<UdpSocket>,
    meta: Meta,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    active: Arc<AtomicUsize>,
) {
    run_udp_recorded(span, socket, meta, slots, shutdown, active).await;
}

#[cfg(not(test))]
async fn run_udp_with_span(
    span: trace::Span,
    socket: Arc<UdpSocket>,
    meta: Meta,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    active: Arc<AtomicUsize>,
) {
    run_udp_recorded(span, socket, meta, slots, shutdown, active).await;
}

async fn run_udp_recorded(
    mut span: trace::Span,
    socket: Arc<UdpSocket>,
    meta: Meta,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    active: Arc<AtomicUsize>,
) {
    if span.is_recording() {
        span.set_bool("background", true);
        span.set_str("network", "udp");
        if let Ok(local) = socket.local_addr() {
            span.set_str("local.addr", local.to_string());
        }
    }
    let context = span.context();
    let result = trace::in_context(
        context,
        run_udp_worker(socket, meta, slots, shutdown, active),
    )
    .await;
    if span.is_recording() {
        span.set_i64("bytes_tx", saturating_i64(result.bytes_tx));
        span.set_i64("bytes_rx", saturating_i64(result.bytes_rx));
        span.set_i64("datagram.count", saturating_i64(result.datagrams));
    }
    apply_end(&mut span, result.end);
    span.finish_with(result.end.outcome);
}

/// Результат обработки одной клиентской UDP-датаграммы. Сокет апстрима может
/// пережить датаграмму (`proxy_requests` / `proxy_responses`), но access_log
/// пишется после каждой датаграммы. `$bytes_*` и переменные относятся к ней,
/// а не ко всей последовательности пакетов клиента.
#[derive(Default)]
pub(super) struct UdpOutcome {
    status: u16,
    /// Байты для upload/download rate-лимитов (как раньше): отправленные
    /// upstream и доставленные клиенту.
    rate_tx: u64,
    rate_rx: u64,
    /// `$bytes_sent` — доставлено клиенту.
    log_bytes_sent: u64,
    /// `$bytes_received` — получено от клиента (размер датаграммы).
    log_bytes_received: u64,
    attempts: Vec<UpstreamAttempt>,
    vars: Option<StreamVars>,
    logs: Option<Vec<Arc<AccessLogSink>>>,
}

impl UdpOutcome {
    fn new(status: u16, received: u64) -> Self {
        Self {
            status,
            log_bytes_received: received,
            ..Self::default()
        }
    }
}

pub(super) async fn run_udp_worker(
    socket: Arc<UdpSocket>,
    meta: Meta,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    active: Arc<AtomicUsize>,
) -> UdpReport {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut bytes_tx = 0u64;
    let mut bytes_rx = 0u64;
    let mut datagrams = 0u64;
    let local = socket.local_addr().ok();
    // nginx применяет оба rate-лимита и к UDP: датаграмма не дробится, но
    // следующий приём из сокета задерживается на её размер / rate. Держим общий
    // для направлений момент, раньше которого нельзя читать следующую
    // датаграмму клиента.
    let (upload_rate, download_rate) = meta
        .seats
        .iter()
        .find(|seat| seat.default)
        .or_else(|| meta.seats.first())
        .map(|seat| (seat.virt.upload_rate, seat.virt.download_rate))
        .unwrap_or((0, 0));
    let mut upload_ready = tokio::time::Instant::now();
    let mut download_ready = tokio::time::Instant::now();
    // Сокет апстрима живёт, пока клиент (IP и порт) шлёт датаграммы в пределах
    // proxy_requests и proxy_responses не заставляет его закрыть.
    let mut bindings: HashMap<SocketAddr, UdpBinding> = HashMap::new();
    loop {
        if upload_rate > 0 || download_rate > 0 {
            let gate = upload_ready.max(download_ready);
            tokio::select! {
                () = shutdown.cancelled() => {
                    return UdpReport { end: End::complete(), bytes_tx, bytes_rx, datagrams }
                }
                () = tokio::time::sleep_until(gate) => {}
            }
        }
        let received = tokio::select! {
            () = shutdown.cancelled() => {
                return UdpReport { end: End::complete(), bytes_tx, bytes_rx, datagrams }
            }
            result = socket.recv_from(&mut buf) => result,
        };
        let Ok((n, peer)) = received else {
            return UdpReport {
                end: End::error("io"),
                bytes_tx,
                bytes_rx,
                datagrams,
            };
        };
        if n >= buf.len() {
            continue;
        }
        let payload = buf[..n].to_vec();
        let permit = tokio::select! {
            () = shutdown.cancelled() => {
                return UdpReport { end: End::complete(), bytes_tx, bytes_rx, datagrams }
            }
            result = Arc::clone(&slots).acquire_owned() => result,
        };
        let Ok(_permit) = permit else {
            return UdpReport {
                end: End::aborted("cancel"),
                bytes_tx,
                bytes_rx,
                datagrams,
            };
        };
        let _busy = Busy::enter(&active);
        let idle = if meta.seats.is_empty() {
            DEFAULT_UDP_IDLE_TIMEOUT
        } else {
            select_seat(&meta.seats, None).virt.session_timeout
        };
        let idle = if idle.is_zero() {
            DEFAULT_UDP_IDLE_TIMEOUT
        } else {
            idle
        };
        if !bindings.is_empty() {
            let now = tokio::time::Instant::now();
            bindings.retain(|_, binding| {
                now.saturating_duration_since(binding.last_activity) <= idle
            });
        }
        let started = Instant::now();
        let mut outcome =
            forward_udp(&socket, peer, &payload, &meta, &shutdown, &mut bindings).await;
        let finished = Instant::now();
        emit_access_log(
            outcome.vars.take().map(|vars| (vars, outcome.logs.take())),
            &meta,
            peer,
            local,
            None,
            "UDP",
            outcome.status,
            outcome.log_bytes_sent,
            outcome.log_bytes_received,
            std::mem::take(&mut outcome.attempts),
            started,
            finished,
        );
        let tx = outcome.rate_tx;
        let rx = outcome.rate_rx;
        let now = tokio::time::Instant::now();
        if upload_rate > 0 && tx > 0 {
            upload_ready = upload_ready.max(now) + udp_delay(tx, upload_rate);
        }
        if download_rate > 0 && rx > 0 {
            download_ready = download_ready.max(now) + udp_delay(rx, download_rate);
        }
        bytes_tx = bytes_tx.saturating_add(tx);
        bytes_rx = bytes_rx.saturating_add(rx);
        datagrams = datagrams.saturating_add(1);
    }
}

/// Сокет апстрима, уже связанный с адресом клиента.
pub(super) struct UdpBinding {
    socket: UdpSocket,
    client_datagrams: u32,
    last_activity: tokio::time::Instant,
    upstream: String,
}

pub(super) async fn forward_udp(
    socket: &UdpSocket,
    peer: SocketAddr,
    payload: &[u8],
    meta: &Meta,
    shutdown: &CancellationToken,
    bindings: &mut HashMap<SocketAddr, UdpBinding>,
) -> UdpOutcome {
    let received = payload.len() as u64;
    if meta.seats.is_empty() || payload.len() >= MAX_DATAGRAM {
        return UdpOutcome::new(500, received);
    }
    let virt = select_seat(&meta.seats, None).virt.clone();
    let _guard = match admit(&virt, peer.ip(), &HeaderMap::new()) {
        Ok(guard) => guard,
        Err(status) => {
            // Как TCP: allow/deny — 403, limit_conn — 503; лог-фаза идёт по
            // default server этого listen (переменные ещё не создавались).
            return UdpOutcome::new(status, received);
        }
    };
    let local = socket.local_addr().ok();
    let context = ReturnContext {
        peer,
        local,
        server_name: virt.names.first().map(String::as_str).unwrap_or(""),
        sni: None,
    };
    // set/map/geo считаются заново на каждую датаграмму и не кэшируются
    // на привязке сокета.
    let mut variables = match apply_sets(Arc::clone(&virt.var_catalog), &virt.sets, &context) {
        Ok(variables) => variables,
        Err(()) => {
            let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &context);
            vars.set_protocol("UDP");
            let mut outcome = UdpOutcome::new(500, received);
            outcome.vars = Some(vars);
            outcome.logs = Some(virt.access_logs.clone());
            return outcome;
        }
    };
    variables.set_protocol("UDP");
    if let Some(reply) = &virt.reply {
        let bytes = reply.expand_with(&mut variables);
        let mut outcome = UdpOutcome::new(200, received);
        outcome.vars = Some(variables);
        outcome.logs = Some(virt.access_logs.clone());
        if bytes.is_empty() {
            return outcome;
        }
        let delivered = socket.send_to(&bytes, peer).await.is_ok();
        if delivered {
            outcome.rate_rx = bytes.len() as u64;
            outcome.log_bytes_sent = bytes.len() as u64;
        }
        return outcome;
    }
    let Some(configured_pass) = &virt.pass else {
        let mut outcome = UdpOutcome::new(500, received);
        outcome.vars = Some(variables);
        outcome.logs = Some(virt.access_logs.clone());
        return outcome;
    };
    let dynamic_pass;
    let pass = match configured_pass {
        Pass::Dynamic(template) => {
            let Ok(text) = variables.expand(template) else {
                let mut outcome = UdpOutcome::new(500, received);
                outcome.vars = Some(variables);
                outcome.logs = Some(virt.access_logs.clone());
                return outcome;
            };
            match resolve_dynamic_pass(&text) {
                Ok(resolved) => {
                    dynamic_pass = resolved;
                    &dynamic_pass
                }
                Err(_) => {
                    tracing::debug!(
                        upstream = %text,
                        "stream dynamic proxy_pass: ожидается литеральный IP:port или unix:path"
                    );
                    let mut outcome = UdpOutcome::new(500, received);
                    outcome.vars = Some(variables);
                    outcome.logs = Some(virt.access_logs.clone());
                    return outcome;
                }
            }
        }
        pass => pass,
    };
    let bind = match resolve_stream_bind(virt.bind.as_ref(), &mut variables) {
        Ok(bind) => bind,
        Err(()) => {
            tracing::debug!("stream proxy_bind: раскрытие не дало литеральный адрес");
            let mut outcome = UdpOutcome::new(502, received);
            outcome.vars = Some(variables);
            outcome.logs = Some(virt.access_logs.clone());
            return outcome;
        }
    };
    let mut attempts = Vec::new();
    let mut binding = match bindings.remove(&peer) {
        Some(existing) => match existing.socket.send(payload).await {
            Ok(n) if n == payload.len() => {
                let started = Instant::now();
                attempts.push(UpstreamAttempt::connected(
                    existing.upstream.clone(),
                    started,
                    Instant::now(),
                ));
                existing
            }
            _ => {
                let started = Instant::now();
                attempts.push(UpstreamAttempt::failed(
                    existing.upstream,
                    started,
                    Instant::now(),
                ));
                let mut outcome = UdpOutcome::new(502, received);
                outcome.vars = Some(variables);
                outcome.logs = Some(virt.access_logs.clone());
                outcome.attempts = attempts;
                return outcome;
            }
        },
        None => {
            let Some(upstream) = send_udp(
                pass,
                virt.next_upstream,
                payload,
                bind,
                virt.bind_transparent,
                virt.connect_timeout,
                &mut attempts,
            )
            .await
            else {
                let mut outcome = UdpOutcome::new(502, received);
                outcome.vars = Some(variables);
                outcome.logs = Some(virt.access_logs.clone());
                outcome.attempts = attempts;
                return outcome;
            };
            let upstream_addr = attempts
                .last()
                .map(|attempt| attempt.addr.clone())
                .unwrap_or_default();
            UdpBinding {
                socket: upstream,
                client_datagrams: 0,
                last_activity: tokio::time::Instant::now(),
                upstream: upstream_addr,
            }
        }
    };
    binding.client_datagrams = binding.client_datagrams.saturating_add(1);
    let bytes_tx = payload.len() as u64;
    if let Some(attempt) = attempts.last_mut() {
        attempt.bytes_sent = bytes_tx;
    }

    let replies = match virt.proxy_responses {
        Some(0) => 0,
        Some(limit) => limit,
        None => 1,
    };
    // Some(0): ответ не ждём, сессию закрываем сразу после успешной отправки.
    if virt.proxy_responses == Some(0) {
        let mut outcome = UdpOutcome::new(200, received);
        outcome.rate_tx = bytes_tx;
        outcome.vars = Some(variables);
        outcome.logs = Some(virt.access_logs.clone());
        outcome.attempts = attempts;
        return outcome;
    }

    let mut reply = vec![0u8; MAX_DATAGRAM];
    let mut delivered_bytes = 0u64;
    let mut upstream_bytes = 0u64;
    let mut forwarded = 0u32;
    'replies: for _ in 0..replies {
        let n = tokio::select! {
            () = shutdown.cancelled() => {
                let mut outcome = UdpOutcome::new(200, received);
                outcome.rate_tx = bytes_tx;
                outcome.rate_rx = delivered_bytes;
                outcome.log_bytes_sent = delivered_bytes;
                if let Some(attempt) = attempts.last_mut() {
                    attempt.bytes_received = upstream_bytes;
                }
                outcome.vars = Some(variables);
                outcome.logs = Some(virt.access_logs.clone());
                outcome.attempts = attempts;
                return outcome;
            }
            result = limited(virt.session_timeout, binding.socket.recv(&mut reply)) => {
                match result {
                    Ok(Ok(n)) if n < reply.len() => n,
                    _ => {
                        // Таймаут, ошибка или датаграмма на весь буфер.
                        // При одном ожидаемом ответе (директива опущена) это 502
                        // и сокет не сохраняется. При proxy_responses N>0
                        // останавливаем чтение и решаем статус по числу
                        // уже доставленных ответов.
                        if virt.proxy_responses.is_none() || forwarded == 0 {
                            let mut outcome = UdpOutcome::new(502, received);
                            outcome.rate_tx = bytes_tx;
                            outcome.rate_rx = delivered_bytes;
                            outcome.log_bytes_sent = delivered_bytes;
                            if let Some(attempt) = attempts.last_mut() {
                                attempt.bytes_received = upstream_bytes;
                            }
                            outcome.vars = Some(variables);
                            outcome.logs = Some(virt.access_logs.clone());
                            outcome.attempts = attempts;
                            return outcome;
                        }
                        break 'replies;
                    }
                }
            }
        };
        upstream_bytes = upstream_bytes.saturating_add(n as u64);
        let delivered = socket.send_to(&reply[..n], peer).await.is_ok();
        if virt.proxy_responses.is_none() {
            let sent = if delivered { n as u64 } else { 0 };
            let mut outcome = UdpOutcome::new(200, received);
            outcome.rate_tx = bytes_tx;
            outcome.log_bytes_sent = sent;
            outcome.rate_rx = sent;
            if let Some(attempt) = attempts.last_mut() {
                attempt.bytes_received = n as u64;
            }
            outcome.vars = Some(variables);
            outcome.logs = Some(virt.access_logs.clone());
            outcome.attempts = attempts;
            let request_limit = if virt.proxy_requests == 0 {
                MAX_UDP_DATAGRAMS_PER_BINDING
            } else {
                virt.proxy_requests
            };
            let keep = binding.client_datagrams < request_limit;
            if keep {
                binding.last_activity = tokio::time::Instant::now();
                if bindings.len() >= MAX_UDP_BINDINGS {
                    if let Some(oldest) = bindings
                        .iter()
                        .min_by_key(|(_, bound)| bound.last_activity)
                        .map(|(addr, _)| *addr)
                    {
                        bindings.remove(&oldest);
                    }
                }
                bindings.insert(peer, binding);
            }
            return outcome;
        }
        if delivered {
            delivered_bytes = delivered_bytes.saturating_add(n as u64);
            forwarded = forwarded.saturating_add(1);
        }
    }
    // proxy_responses Some(n), n > 0: сокет всегда закрывается.
    let status = if forwarded == 0 { 502 } else { 200 };
    let mut outcome = UdpOutcome::new(status, received);
    outcome.rate_tx = bytes_tx;
    outcome.rate_rx = delivered_bytes;
    outcome.log_bytes_sent = delivered_bytes;
    if let Some(attempt) = attempts.last_mut() {
        attempt.bytes_received = upstream_bytes;
    }
    outcome.vars = Some(variables);
    outcome.logs = Some(virt.access_logs.clone());
    outcome.attempts = attempts;
    outcome
}

pub(super) async fn send_udp(
    pass: &Pass,
    next_upstream: bool,
    payload: &[u8],
    bind: Option<crate::proxy::ProxyBind>,
    transparent: bool,
    limit: Duration,
    attempts: &mut Vec<UpstreamAttempt>,
) -> Option<UdpSocket> {
    let addrs = match pass {
        Pass::Direct(addr) => vec![*addr],
        Pass::Group(group) => group.live_addrs(),
        Pass::Unix(_) | Pass::Dynamic(_) => return None,
    };
    if addrs.is_empty() {
        return None;
    }
    let count = if next_upstream { addrs.len() } else { 1 };
    for addr in addrs.iter().take(count) {
        if let Some(local) = bind {
            if local.ip.is_ipv4() != addr.is_ipv4() {
                continue;
            }
        }
        let local = bind.map_or_else(
            || unspecified(*addr),
            |local| SocketAddr::new(local.ip, local.port),
        );
        let started = Instant::now();
        let attempt = async {
            let socket = bind_udp(local, transparent)?;
            socket.connect(*addr).await?;
            socket.send(payload).await?;
            Ok::<UdpSocket, std::io::Error>(socket)
        };
        match limited(limit, attempt).await {
            Ok(Ok(socket)) => {
                attempts.push(UpstreamAttempt::connected(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
                return Some(socket);
            }
            Ok(Err(_)) => {
                attempts.push(UpstreamAttempt::failed(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
            }
            Err(_) => {
                attempts.push(UpstreamAttempt::failed(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
            }
        }
    }
    None
}

fn bind_udp(local: SocketAddr, transparent: bool) -> std::io::Result<UdpSocket> {
    let domain = if local.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let raw = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    if transparent {
        crate::proxy::set_transparent(&raw, local.ip())?;
    }
    raw.bind(&local.into())?;
    raw.set_nonblocking(true)?;
    UdpSocket::from_std(raw.into())
}

fn udp_delay(bytes: u64, rate: u64) -> Duration {
    let nanos = (u128::from(bytes) * 1_000_000_000u128)
        .div_ceil(u128::from(rate.max(1)))
        .min(u128::from(u64::MAX)) as u64;
    Duration::from_nanos(nanos.max(1))
}

pub(super) fn unspecified(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}
