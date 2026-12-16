use super::variables::{apply_sets, resolve_dynamic_pass};
use super::*;

pub(super) const MAX_DATAGRAM: usize = 64 * 1024;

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
    let mut span = trace::start_root("stream.udp.worker", 0);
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
        let (tx, rx) = forward_udp(&socket, peer, &payload, &meta, &shutdown).await;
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

pub(super) async fn forward_udp(
    socket: &UdpSocket,
    peer: SocketAddr,
    payload: &[u8],
    meta: &Meta,
    shutdown: &CancellationToken,
) -> (u64, u64) {
    if meta.seats.is_empty() || payload.len() >= MAX_DATAGRAM {
        return (0, 0);
    }
    let virt = select_seat(&meta.seats, None).virt.clone();
    let Some(_guard) = admit(&virt, peer.ip(), &HeaderMap::new()) else {
        return (0, 0);
    };
    let context = ReturnContext {
        peer,
        local: socket.local_addr().ok(),
        server_name: virt.names.first().map(String::as_str).unwrap_or(""),
        sni: None,
    };
    // UDP в этой реализации обрабатывает датаграммы независимо, поэтому
    // set/map/geo вычисляются для каждой датаграммы (эквивалент сессии).
    let Ok(mut variables) = apply_sets(&virt.var_catalog, &virt.sets, &context) else {
        return (0, 0);
    };
    if let Some(reply) = &virt.reply {
        let bytes = reply.expand_with(&mut variables);
        if bytes.is_empty() {
            return (0, 0);
        }
        let delivered = socket.send_to(&bytes, peer).await.is_ok();
        return (0, if delivered { bytes.len() as u64 } else { 0 });
    }
    let Some(configured_pass) = &virt.pass else {
        return (0, 0);
    };
    let dynamic_pass;
    let pass = match configured_pass {
        Pass::Dynamic(template) => {
            let Ok(text) = variables.expand(template) else {
                return (0, 0);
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
                    return (0, 0);
                }
            }
        }
        pass => pass,
    };
    let Some(upstream) = send_udp(
        pass,
        virt.next_upstream,
        payload,
        virt.bind,
        virt.connect_timeout,
    )
    .await
    else {
        return (0, 0);
    };
    let bytes_tx = payload.len() as u64;
    let mut reply = vec![0u8; MAX_DATAGRAM];
    let n = tokio::select! {
        () = shutdown.cancelled() => return (bytes_tx, 0),
        result = limited(virt.session_timeout, upstream.recv(&mut reply)) => {
            match result {
                Ok(Ok(n)) if n < reply.len() => n,
                _ => return (bytes_tx, 0),
            }
        }
    };
    let delivered = socket.send_to(&reply[..n], peer).await.is_ok();
    (bytes_tx, if delivered { n as u64 } else { 0 })
}

pub(super) async fn send_udp(
    pass: &Pass,
    next_upstream: bool,
    payload: &[u8],
    bind: Option<crate::proxy::ProxyBind>,
    limit: Duration,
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
        let attempt = async {
            let socket = UdpSocket::bind(local).await?;
            socket.connect(*addr).await?;
            socket.send(payload).await?;
            Ok::<UdpSocket, std::io::Error>(socket)
        };
        if let Ok(Ok(socket)) = limited(limit, attempt).await {
            return Some(socket);
        }
    }
    None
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
