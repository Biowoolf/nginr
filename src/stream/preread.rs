use super::*;

pub(super) const MAX_PREREAD: usize = 16 * 1024;

pub(super) const PROXY_LIMIT: usize = 108;

pub(super) async fn preread<C>(
    socket: &mut C,
    wait: Duration,
) -> std::io::Result<(Vec<u8>, Option<String>)>
where
    C: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let start = Instant::now();
    loop {
        match look(&buf) {
            Look::Found(name) => return Ok((buf, name)),
            Look::More if buf.len() >= MAX_PREREAD => return Ok((buf, None)),
            Look::More => {}
        }
        let left = wait.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Ok((buf, None));
        }
        let room = (MAX_PREREAD - buf.len()).min(tmp.len());
        let n = match timeout(left, socket.read(&mut tmp[..room])).await {
            Ok(Ok(0)) | Err(_) => return Ok((buf, None)),
            Ok(Err(err)) => return Err(err),
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[derive(Debug)]
pub(super) enum Look {
    More,
    Found(Option<String>),
}

pub(super) fn look(buf: &[u8]) -> Look {
    if buf.is_empty() {
        return Look::More;
    }
    if buf[0] != 0x16 {
        return Look::Found(None);
    }
    if buf.len() < 5 {
        return Look::More;
    }
    let record = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record > MAX_PREREAD || buf.len() < 5 + record {
        if record > MAX_PREREAD {
            return Look::Found(None);
        }
        return Look::More;
    }
    Look::Found(sni_in(&buf[5..5 + record]))
}

pub(super) fn sni_in(fragment: &[u8]) -> Option<String> {
    if fragment.first().copied() != Some(1) || fragment.len() < 4 {
        return None;
    }
    let hello_len = (usize::from(fragment[1]) << 16)
        | (usize::from(fragment[2]) << 8)
        | usize::from(fragment[3]);
    let hello = fragment.get(4..4 + hello_len)?;
    let mut index = 2 + 32;
    let sid = *hello.get(index)? as usize;
    index = index.checked_add(1 + sid)?;
    let cipher_len = u16::from_be_bytes([*hello.get(index)?, *hello.get(index + 1)?]) as usize;
    index = index.checked_add(2 + cipher_len)?;
    let comp_len = *hello.get(index)? as usize;
    index = index.checked_add(1 + comp_len)?;
    if index >= hello.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([*hello.get(index)?, *hello.get(index + 1)?]) as usize;
    index = index.checked_add(2)?;
    let ext_end = index.checked_add(ext_len)?;
    if ext_end > hello.len() {
        return None;
    }
    while index + 4 <= ext_end {
        let kind = u16::from_be_bytes([hello[index], hello[index + 1]]);
        let len = u16::from_be_bytes([hello[index + 2], hello[index + 3]]) as usize;
        index += 4;
        let data = hello.get(index..index + len)?;
        if kind == 0 {
            return host_name(data);
        }
        index += len;
    }
    None
}

pub(super) fn host_name(data: &[u8]) -> Option<String> {
    let list = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
    let body = data.get(2..2 + list)?;
    if body.first().copied() != Some(0) || body.len() < 3 {
        return None;
    }
    let len = u16::from_be_bytes([body[1], body[2]]) as usize;
    let host = body.get(3..3 + len)?;
    let text = std::str::from_utf8(host).ok()?;
    if text.is_empty() || text.len() > 255 {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

pub(super) async fn read_proxy<C>(socket: &mut C, wait: Duration) -> Result<Option<IpAddr>, ()>
where
    C: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(PROXY_LIMIT);
    let mut one = [0u8; 1];
    let start = Instant::now();
    loop {
        if buf.len() >= PROXY_LIMIT {
            return Err(());
        }
        if buf.len() == 1 && buf[0] != b'P' {
            return Err(());
        }
        let left = wait.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(());
        }
        let n = timeout(left, socket.read(&mut one))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.push(one[0]);
        if buf.ends_with(b"\r\n") {
            return parse_v1(&buf);
        }
    }
}

pub(super) fn parse_v1(buf: &[u8]) -> Result<Option<IpAddr>, ()> {
    let text = std::str::from_utf8(buf).map_err(|_| ())?;
    let line = text.trim_end_matches(['\r', '\n']);
    let mut parts = line.split(' ');
    if parts.next() != Some("PROXY") {
        return Err(());
    }
    match parts.next() {
        Some("UNKNOWN") => Ok(None),
        Some(kind @ ("TCP4" | "TCP6")) => {
            let src = parts.next().ok_or(())?;
            let dst = parts.next().ok_or(())?;
            let _sport: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
            let _dport: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
            if parts.next().is_some() {
                return Err(());
            }
            let ip: IpAddr = src.parse().map_err(|_| ())?;
            let _dst_ip: IpAddr = dst.parse().map_err(|_| ())?;
            let v4 = matches!(ip, IpAddr::V4(_));
            if (kind == "TCP4") != v4 {
                return Err(());
            }
            Ok(Some(ip))
        }
        _ => Err(()),
    }
}
