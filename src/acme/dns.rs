//! DNS-01: UDP отвечает TXT `_acme-challenge.<имя>` значением key authorization.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use super::ChallengeBoard;

const QTYPE_TXT: u16 = 16;
const QCLASS_IN: u16 = 1;
const HEADER_LEN: usize = 12;

pub(super) fn txt_value(key_auth: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, key_auth.as_bytes());
    crate::extra::base64url(digest.as_ref())
}

pub(super) fn challenge_name(identifier: &str) -> String {
    let name = identifier
        .strip_prefix("*.")
        .unwrap_or(identifier)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    format!("_acme-challenge.{name}")
}

pub(crate) async fn serve(board: ChallengeBoard, stop: CancellationToken) {
    let Some(addr) = board.dns_listen() else {
        return;
    };
    let socket = match UdpSocket::bind(addr).await {
        Ok(socket) => socket,
        Err(err) => {
            tracing::error!(%addr, error = %err, "acme dns");
            return;
        }
    };
    let mut buf = [0u8; 512];
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            received = socket.recv_from(&mut buf) => {
                let Ok((len, peer)) = received else {
                    continue;
                };
                if let Some(reply) = answer(&board, &buf[..len]) {
                    let _ = socket.send_to(&reply, peer).await;
                }
            }
        }
    }
}

fn answer(board: &ChallengeBoard, query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < HEADER_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([query[4], query[5]]);
    if qd != 1 {
        return None;
    }
    let (name, next) = read_name(query, HEADER_LEN)?;
    if next + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[next], query[next + 1]]);
    let qclass = u16::from_be_bytes([query[next + 2], query[next + 3]]);
    let question_end = next + 4;
    let known = board.dns_get(&name);
    let txts = if qtype == QTYPE_TXT && qclass == QCLASS_IN {
        known.clone()
    } else {
        Vec::new()
    };
    Some(build_reply(
        query,
        question_end,
        &txts,
        !known.is_empty(),
        board.dns_ttl(),
    ))
}

fn build_reply(
    query: &[u8],
    question_end: usize,
    txts: &[String],
    known: bool,
    ttl: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end + 64);
    out.extend_from_slice(&query[..2]);
    let mut flags = 0x8400u16; // QR + AA
    if !known {
        flags |= 3; // NXDOMAIN
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(txts.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[HEADER_LEN..question_end]);
    for txt in txts {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&QTYPE_TXT.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        let bytes = txt.as_bytes();
        let rdlen = 1 + bytes.len();
        out.extend_from_slice(&(rdlen as u16).to_be_bytes());
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out
}

fn read_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end = offset;
    let mut hops = 0u8;
    loop {
        if offset >= packet.len() || hops > 8 {
            return None;
        }
        let len = packet[offset];
        if len & 0xc0 == 0xc0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            let pointer = (((len as usize) & 0x3f) << 8) | packet[offset + 1] as usize;
            if !jumped {
                end = offset + 2;
            }
            offset = pointer;
            jumped = true;
            hops += 1;
            continue;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        offset += 1;
        if len == 0 {
            if !jumped {
                end = offset;
            }
            break;
        }
        let len = len as usize;
        if offset + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[offset..offset + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset += len;
    }
    Some((labels.join("."), end))
}

pub(crate) fn parse_listen(value: &str) -> Option<SocketAddr> {
    if let Ok(port) = value.parse::<u16>() {
        if port == 0 {
            return None;
        }
        return Some(SocketAddr::from(([0, 0, 0, 0], port)));
    }
    if let Ok(addr) = value.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return None;
        }
        return Some(addr);
    }
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    if let Some(inner) = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        if let Ok(ip) = inner.parse::<std::net::Ipv6Addr>() {
            return Some(SocketAddr::new(ip.into(), 53));
        }
    }
    None
}

impl ChallengeBoard {
    pub(crate) fn set_dns(&self, listen: SocketAddr, ttl: u32) {
        *self
            .dns_listen
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = Some(listen);
        self.dns_ttl.store(ttl, Ordering::Relaxed);
    }

    pub(crate) fn dns_listen(&self) -> Option<SocketAddr> {
        *self
            .dns_listen
            .lock()
            .unwrap_or_else(|err| err.into_inner())
    }

    pub(crate) fn dns_ttl(&self) -> u32 {
        self.dns_ttl.load(Ordering::Relaxed)
    }

    pub(super) fn dns_insert(&self, name: &str, txt: String) {
        let mut board = self.dns.lock().unwrap_or_else(|err| err.into_inner());
        let values = board.entry(name.to_ascii_lowercase()).or_default();
        if !values.iter().any(|value| value == &txt) {
            values.push(txt);
        }
    }

    pub(super) fn dns_remove(&self, name: &str, txt: &str) {
        let mut board = self.dns.lock().unwrap_or_else(|err| err.into_inner());
        let key = name.to_ascii_lowercase();
        if let Some(values) = board.get_mut(&key) {
            values.retain(|value| value != txt);
            if values.is_empty() {
                board.remove(&key);
            }
        }
    }

    pub(super) fn dns_get(&self, name: &str) -> Vec<String> {
        self.dns
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_default()
    }
}
