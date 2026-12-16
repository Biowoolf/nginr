//! PROXY protocol v1/v2 для plain HTTP listener'ов.
//!
//! Заголовок читается до HTTP-парсера (и до TLS/HTTP/2-classify) в
//! [`read_header`]. Возвращаются разобранные адреса и «хвост» — байты,
//! которые уже были прочитаны из сокета после заголовка; они обязаны попасть
//! в HTTP-парсер без потерь. Если заголовка нет, он битый или не уложился в
//! таймаут, вызывающий закрывает соединение: обычный HTTP без заголовка на
//! таком listener'е не обслуживается.
//!
//! Данные заголовка живут на всё TCP-соединение (не на запрос): они лежат в
//! task-local [`ProxyInfo`] и читаются из `$proxy_protocol_*` и realip.
//! Значения доступны и недоверенному peer'у: `$proxy_protocol_*` — это факт
//! заголовка, а подмена `$remote_addr` требует `set_real_ip_from`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::timeout;

/// Адреса из PROXY-заголовка. Для `UNKNOWN` (v1), `LOCAL` (v2), AF_UNIX и
/// AF_UNSPEC полей нет — все `$proxy_protocol_*` пусты.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ProxyInfo {
    /// Адрес и порт клиента из заголовка (src).
    pub(crate) source: Option<SocketAddr>,
    /// Адрес и порт исходного получателя (dst / server).
    pub(crate) destination: Option<SocketAddr>,
}

tokio::task_local! {
    static CONNECTION_PROXY: ProxyInfo;
}

/// Заголовок текущего TCP-соединения; вне `scope` — `None`.
pub(crate) fn current() -> Option<ProxyInfo> {
    CONNECTION_PROXY.try_with(|info| *info).ok()
}

/// Привязать информацию о соединении ко всей future обработки соединения.
pub(crate) async fn scope<F>(info: ProxyInfo, future: F) -> F::Output
where
    F: std::future::Future,
{
    CONNECTION_PROXY.scope(info, future).await
}

/// Синхронный вариант для лог-фазы: отрисовать access_log в той же задаче,
/// но с данными PROXY protocol, сохранёнными в снимке запроса.
pub(crate) fn sync_scope<F, R>(info: ProxyInfo, f: F) -> R
where
    F: FnOnce() -> R,
{
    CONNECTION_PROXY.sync_scope(info, f)
}

/// Максимальная длина строки PROXY v1 вместе с CRLF (HAProxy spec).
pub(crate) const V1_MAX: usize = 107;

/// Максимальная длина полного v2-заголовка (16-байтный заголовок + payload,
/// включая TLS/TLV). Общий предел защищает от бесконечного чтения: nginx
/// читает v2 в preread-буфере, здесь лимит зафиксирован явно.
pub(crate) const V2_MAX_HEADER: usize = 16 * 1024;

const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

enum Scan {
    More,
    Done(usize, ProxyInfo),
    Invalid,
}

/// Прочитать PROXY-заголовок и вернуть его данные и уже прочитанный хвост.
///
/// Таймаут — общий на весь заголовок (как `client_header_timeout` в nginx):
/// медленные/фрагментированные записи укладываются в него, зависший
/// заголовок закрывается. Ошибка означает «закрыть соединение без ответа».
pub(crate) async fn read_header<S>(
    socket: &mut S,
    wait: Duration,
) -> Result<(ProxyInfo, Vec<u8>), ()>
where
    S: AsyncRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 1024];
    let deadline = Instant::now() + wait;
    loop {
        match scan(&buf) {
            Scan::Done(used, info) => return Ok((info, buf[used..].to_vec())),
            Scan::Invalid => return Err(()),
            Scan::More => {}
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(());
        }
        let n = match timeout(left, socket.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(()),
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn scan(buf: &[u8]) -> Scan {
    let Some(first) = buf.first() else {
        return Scan::More;
    };
    if *first == b'P' {
        if buf.len() < 6 {
            return if b"PROXY ".starts_with(buf) {
                Scan::More
            } else {
                Scan::Invalid
            };
        }
        if &buf[..6] != b"PROXY " {
            return Scan::Invalid;
        }
        let Some(pos) = buf.windows(2).position(|pair| pair == b"\r\n") else {
            return if buf.len() >= V1_MAX {
                Scan::Invalid
            } else {
                Scan::More
            };
        };
        let end = pos + 2;
        if end > V1_MAX {
            return Scan::Invalid;
        }
        return match parse_v1(&buf[..end]) {
            Ok(info) => Scan::Done(end, info),
            Err(()) => Scan::Invalid,
        };
    }
    if *first == b'\r' {
        if buf.len() < V2_SIGNATURE.len() {
            return if V2_SIGNATURE.starts_with(buf) {
                Scan::More
            } else {
                Scan::Invalid
            };
        }
        if &buf[..V2_SIGNATURE.len()] != V2_SIGNATURE.as_slice() {
            return Scan::Invalid;
        }
        if buf.len() < 16 {
            return Scan::More;
        }
        let len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
        let total = 16 + len;
        if total > V2_MAX_HEADER {
            return Scan::Invalid;
        }
        if buf.len() < total {
            return Scan::More;
        }
        return match parse_v2(&buf[..total]) {
            Ok(info) => Scan::Done(total, info),
            Err(()) => Scan::Invalid,
        };
    }
    Scan::Invalid
}

/// `PROXY TCP4|TCP6 src dst sport dport\r\n` либо `PROXY UNKNOWN...\r\n`.
/// После `UNKNOWN` хвост строки игнорируется до CRLF (как в nginx).
fn parse_v1(buf: &[u8]) -> Result<ProxyInfo, ()> {
    let line = buf.strip_suffix(b"\r\n").ok_or(())?;
    let text = std::str::from_utf8(line).map_err(|_| ())?;
    let mut parts = text.split(' ');
    if parts.next() != Some("PROXY") {
        return Err(());
    }
    let kind = parts.next().ok_or(())?;
    if kind == "UNKNOWN" {
        return Ok(ProxyInfo::default());
    }
    if kind != "TCP4" && kind != "TCP6" {
        return Err(());
    }
    let src = parts.next().ok_or(())?.parse::<IpAddr>().map_err(|_| ())?;
    let dst = parts.next().ok_or(())?.parse::<IpAddr>().map_err(|_| ())?;
    let sport = parse_port(parts.next().ok_or(())?)?;
    let dport = parse_port(parts.next().ok_or(())?)?;
    if parts.next().is_some() {
        return Err(());
    }
    let want_v4 = kind == "TCP4";
    if src.is_ipv4() != want_v4 || dst.is_ipv4() != want_v4 {
        return Err(());
    }
    Ok(ProxyInfo {
        source: Some(SocketAddr::new(src, sport)),
        destination: Some(SocketAddr::new(dst, dport)),
    })
}

fn parse_port(text: &str) -> Result<u16, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    text.parse::<u16>().map_err(|_| ())
}

/// Бинарный v2: signature, version=2, command LOCAL/PROXY, family/transport,
/// length. Для PROXY проверяются адресный блок (INET/INET6/UNIX), порты и
/// TLV-цепочка (каждый TLV должен целиком лежать в payload; типы TLV не
/// интерпретируются). Для LOCAL остальное содержимое игнорируется.
fn parse_v2(buf: &[u8]) -> Result<ProxyInfo, ()> {
    if buf.len() < 16 || &buf[..V2_SIGNATURE.len()] != V2_SIGNATURE.as_slice() {
        return Err(());
    }
    if buf[12] >> 4 != 2 {
        return Err(());
    }
    let command = buf[12] & 0x0f;
    let family = buf[13] >> 4;
    let transport = buf[13] & 0x0f;
    let len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if buf.len() != 16 + len {
        return Err(());
    }
    let payload = &buf[16..];
    if command == 0 {
        // LOCAL: соединение установлено самим балансировщиком; адресной
        // информации нет (nginx оставляет c->proxy_protocol пустым).
        return Ok(ProxyInfo::default());
    }
    if command != 1 {
        return Err(());
    }
    match family {
        0 => {
            if transport != 0 {
                return Err(());
            }
            validate_tlvs(payload)?;
            Ok(ProxyInfo::default())
        }
        1 => {
            if transport != 1 || payload.len() < 12 {
                return Err(());
            }
            let src = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let dst = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
            let sport = u16::from_be_bytes([payload[8], payload[9]]);
            let dport = u16::from_be_bytes([payload[10], payload[11]]);
            validate_tlvs(&payload[12..])?;
            Ok(ProxyInfo {
                source: Some(SocketAddr::new(IpAddr::V4(src), sport)),
                destination: Some(SocketAddr::new(IpAddr::V4(dst), dport)),
            })
        }
        2 => {
            if transport != 1 || payload.len() < 36 {
                return Err(());
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&payload[0..16]);
            dst.copy_from_slice(&payload[16..32]);
            let sport = u16::from_be_bytes([payload[32], payload[33]]);
            let dport = u16::from_be_bytes([payload[34], payload[35]]);
            validate_tlvs(&payload[36..])?;
            Ok(ProxyInfo {
                source: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src)), sport)),
                destination: Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst)), dport)),
            })
        }
        3 => {
            // AF_UNIX: 108 байт src path + 108 байт dst path; это не IP, поэтому
            // connection variables (как и realip) остаются пустыми.
            if transport != 1 || payload.len() < 216 {
                return Err(());
            }
            validate_tlvs(&payload[216..])?;
            Ok(ProxyInfo::default())
        }
        _ => Err(()),
    }
}

fn validate_tlvs(mut rest: &[u8]) -> Result<(), ()> {
    while !rest.is_empty() {
        if rest.len() < 3 {
            return Err(());
        }
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
        let end = 3usize.checked_add(len).ok_or(())?;
        if rest.len() < end {
            return Err(());
        }
        rest = &rest[end..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(command: u8, family: u8, transport: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = V2_SIGNATURE.to_vec();
        out.push(0x20 | command);
        out.push((family << 4) | transport);
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn v1_parses_tcp4_tcp6_unknown_and_rejects_bad_fields() {
        let info = parse_v1(b"PROXY TCP4 203.0.113.9 192.0.2.1 12345 8080\r\n").unwrap();
        assert_eq!(
            info.source,
            Some("203.0.113.9:12345".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(
            info.destination,
            Some("192.0.2.1:8080".parse::<SocketAddr>().unwrap())
        );
        let info = parse_v1(b"PROXY TCP6 2001:db8::9 2001:db8::1 23456 443\r\n").unwrap();
        assert_eq!(info.source.unwrap().port(), 23456);
        assert!(info.source.unwrap().is_ipv6());
        assert_eq!(
            parse_v1(b"PROXY UNKNOWN\r\n").unwrap(),
            ProxyInfo::default()
        );
        assert_eq!(
            parse_v1(b"PROXY UNKNOWN something else\r\n").unwrap(),
            ProxyInfo::default()
        );

        for bad in [
            &b"PROXY TCP4 203.0.113.9 192.0.2.1 70000 80\r\n"[..],
            b"PROXY TCP4 203.0.113.9 192.0.2.1 abc 80\r\n",
            b"PROXY TCP4 203.0.113.9 192.0.2.1 +80 80\r\n",
            b"PROXY TCP4 203.0.113.9 192.0.2.1 80 80 1\r\n",
            b"PROXY TCP4 2001:db8::9 2001:db8::1 80 80\r\n",
            b"PROXY TCP6 203.0.113.9 192.0.2.1 80 80\r\n",
            b"PROXY TCP4 203.0.113.9 192.0.2.1 80 80\n",
            b"PROXY TCP5 203.0.113.9 192.0.2.1 80 80\r\n",
            b"PROXY  TCP4 203.0.113.9 192.0.2.1 80 80\r\n",
            b"GET / HTTP/1.1\r\n",
        ] {
            assert!(parse_v1(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn v2_parses_proxy_local_unix_and_validates_tlvs() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&[198, 51, 100, 7, 192, 0, 2, 33]);
        payload.extend_from_slice(&1111u16.to_be_bytes());
        payload.extend_from_slice(&80u16.to_be_bytes());
        // TLV: type 1, len 3, "abc".
        payload.extend_from_slice(&[0x01, 0x00, 0x03, b'a', b'b', b'c']);
        let info = parse_v2(&v2(1, 1, 1, &payload)).unwrap();
        assert_eq!(
            info.source,
            Some("198.51.100.7:1111".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(
            info.destination,
            Some("192.0.2.33:80".parse::<SocketAddr>().unwrap())
        );

        let mut payload = Vec::new();
        payload.extend_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        payload.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        payload.extend_from_slice(&2222u16.to_be_bytes());
        payload.extend_from_slice(&443u16.to_be_bytes());
        let info = parse_v2(&v2(1, 2, 1, &payload)).unwrap();
        assert_eq!(
            info.source,
            Some("[2001:db8::7]:2222".parse::<SocketAddr>().unwrap())
        );

        assert_eq!(parse_v2(&v2(0, 0, 0, &[])).unwrap(), ProxyInfo::default());
        assert_eq!(
            parse_v2(&v2(1, 3, 1, &[0u8; 216])).unwrap(),
            ProxyInfo::default()
        );
        assert_eq!(
            parse_v2(&v2(1, 0, 0, &[0x01, 0x00, 0x00])).unwrap(),
            ProxyInfo::default()
        );

        let mut too_short = payload.clone();
        too_short.truncate(35);
        assert!(parse_v2(&v2(1, 2, 1, &too_short)).is_err());
        let mut bad_tlv = payload.clone();
        bad_tlv.extend_from_slice(&[0x01, 0x00, 0x05, b'x']);
        assert!(parse_v2(&v2(1, 2, 1, &bad_tlv)).is_err());
        assert!(parse_v2(&v2(1, 1, 2, &[0u8; 12])).is_err());
        assert!(parse_v2(&v2(1, 4, 1, &[])).is_err());
        assert!(parse_v2(&v2(2, 1, 1, &[0u8; 12])).is_err());
        let mut bad_version = v2(1, 1, 1, &[0u8; 12]);
        bad_version[12] = 0x31;
        assert!(parse_v2(&bad_version).is_err());
        let mut bad_signature = v2(1, 1, 1, &[0u8; 12]);
        bad_signature[11] = b'X';
        assert!(parse_v2(&bad_signature).is_err());
    }

    #[test]
    fn scan_rejects_oversize_and_non_proxy_input() {
        assert!(matches!(scan(b"GET / HTTP/1.1\r\n\r\n"), Scan::Invalid));
        let mut header = V2_SIGNATURE.to_vec();
        header.push(0x21);
        header.push(0x11);
        header.extend_from_slice(&u16::MAX.to_be_bytes());
        assert!(matches!(scan(&header), Scan::Invalid));
        // Полный валидный v2, но с байтом HTTP-запроса после него: scan
        // возвращает длину заголовка, хвост не теряется.
        let complete = v2(1, 1, 1, &[0u8; 12]);
        let mut with_tail = complete.clone();
        with_tail.extend_from_slice(b"GET / HTTP/1.1\r\n");
        match scan(&with_tail) {
            Scan::Done(used, _) => assert_eq!(used, complete.len()),
            _ => panic!("заголовок не распознан"),
        }
    }
}
