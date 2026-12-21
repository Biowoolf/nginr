use bytes::Bytes;

use super::transport::Outgoing;

pub(super) fn build_scgi(pairs: &[(String, String)], body: &[u8]) -> Result<Outgoing, ()> {
    let mut encoded = Vec::new();
    for (name, value) in pairs {
        if name.as_bytes().contains(&0) || value.as_bytes().contains(&0) {
            return Err(());
        }
        encoded.extend_from_slice(name.as_bytes());
        encoded.push(0);
        encoded.extend_from_slice(value.as_bytes());
        encoded.push(0);
    }
    let mut prelude = Vec::new();
    prelude.extend_from_slice(encoded.len().to_string().as_bytes());
    prelude.push(b':');
    prelude.extend_from_slice(&encoded);
    prelude.push(b',');
    Ok(Outgoing {
        prelude,
        body: Bytes::copy_from_slice(body),
        spool: None,
        epilogue: Vec::new(),
        memcached_key: None,
    })
}
