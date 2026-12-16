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

pub(super) fn admit(virt: &Virt, peer: IpAddr, headers: &HeaderMap) -> Option<access::SlotGuard> {
    let ip = access::client_ip(peer, &virt.access.real_ip, headers);
    if access::rules_allow(&virt.access.rules, ip) == Some(false) {
        return None;
    }
    // В stream ключевые шаблоны ограничены переменными адреса, а адрес
    // клиента уже вычислен, поэтому ключи строятся напрямую из него.
    let keys = vec![ip.to_string(); virt.access.conn.len()];
    access::acquire_conn(&virt.access, ip, &keys).ok()
}
