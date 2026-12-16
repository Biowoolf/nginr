use super::*;

pub(super) fn protocol_wait(meta: &Meta) -> Duration {
    select_seat(&meta.seats, None).virt.protocol_timeout
}

pub(super) fn select_seat<'a>(seats: &'a [Seat], sni: Option<&str>) -> &'a Seat {
    if let Some(name) = sni {
        let lowered = name.to_ascii_lowercase();
        if let Some(seat) = seats
            .iter()
            .find(|seat| seat.virt.names.iter().any(|item| item == &lowered))
        {
            return seat;
        }
    }
    seats.iter().find(|seat| seat.default).unwrap_or(&seats[0])
}

pub(super) fn peer_trusted(access: &Access, peer: IpAddr) -> bool {
    access.real_ip.from.iter().any(|net| net.contains(peer))
}

/// Пропустить соединение через allow/deny и limit_conn. Ошибка — nginx-статус:
/// 403 для правил доступа, 503 для исчерпанного лимита соединений.
pub(super) fn admit(
    virt: &Virt,
    peer: IpAddr,
    headers: &HeaderMap,
) -> Result<access::SlotGuard, u16> {
    let ip = access::client_ip(peer, &virt.access.real_ip, headers);
    if access::rules_allow(&virt.access.rules, ip) == Some(false) {
        return Err(403);
    }
    // В stream ключевые шаблоны ограничены переменными адреса, а адрес
    // клиента уже вычислен, поэтому ключи строятся напрямую из него.
    let keys = vec![ip.to_string(); virt.access.conn.len()];
    access::acquire_conn(&virt.access, ip, &keys).map_err(|()| 503)
}
