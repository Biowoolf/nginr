use bytes::Bytes;

use super::transport::Outgoing;

pub(super) fn build_uwsgi(
    pairs: &[(String, String)],
    body: &[u8],
    modifier1: u8,
    modifier2: u8,
) -> Result<Outgoing, ()> {
    let mut payload = Vec::new();
    for (name, value) in pairs {
        let key = name.as_bytes();
        let val = value.as_bytes();
        let key_len = u16::try_from(key.len()).map_err(|_| ())?;
        let val_len = u16::try_from(val.len()).map_err(|_| ())?;
        payload.extend_from_slice(&key_len.to_le_bytes());
        payload.extend_from_slice(key);
        payload.extend_from_slice(&val_len.to_le_bytes());
        payload.extend_from_slice(val);
    }
    let size = u16::try_from(payload.len()).map_err(|_| ())?;
    let mut prelude = Vec::new();
    prelude.push(modifier1);
    prelude.extend_from_slice(&size.to_le_bytes());
    prelude.push(modifier2);
    prelude.extend_from_slice(&payload);
    Ok(Outgoing {
        prelude,
        body: Bytes::copy_from_slice(body),
        spool: None,
        epilogue: Vec::new(),
        memcached_key: None,
    })
}
