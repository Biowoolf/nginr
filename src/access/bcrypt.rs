//! bcrypt (`$2a$`, `$2b$`, `$2y$`): разбор, проверка и вычисление.
//!
//! Реализация на существующем `md-5` не строится: bcrypt использует
//! EksBlowfish (см. `blowfish.rs`). Пароль ограничен 72 байтами, стоимость —
//! 4..=16. Итоговый хеш сравнивается за постоянное время.

use subtle::ConstantTimeEq;

use super::blowfish::Blowfish;

/// bcrypt использует не больше 72 байт пароля (плюс завершающий NUL в ключе).
pub(crate) const MAX_PASSWORD_BYTES: usize = 72;
const MIN_COST: u32 = 4;
const MAX_COST: u32 = 16;
const PREFIX_LEN: usize = 7;
const HASH_LEN: usize = 60;
const SALT_LEN: usize = 16;
const SALT_B64_LEN: usize = 22;
const DIGEST_B64_LEN: usize = 31;
const ALPHABET: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

#[derive(Clone)]
pub(crate) struct BcryptHash {
    cost: u32,
    salt: [u8; SALT_LEN],
    digest: [u8; DIGEST_B64_LEN],
}

impl std::fmt::Debug for BcryptHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BcryptHash")
    }
}

impl BcryptHash {
    /// Разбирает полную строку `$2a$NN$<22 salt><31 hash>`.
    pub(crate) fn parse(secret: &str) -> Option<Self> {
        let bytes = secret.as_bytes();
        if bytes.len() != HASH_LEN {
            return None;
        }
        if bytes[0] != b'$'
            || bytes[1] != b'2'
            || bytes[3] != b'$'
            || bytes[6] != b'$'
            || !matches!(bytes[2], b'a' | b'b' | b'y')
        {
            return None;
        }
        let high = digit(bytes[4])?;
        let low = digit(bytes[5])?;
        let cost = u32::from(high) * 10 + u32::from(low);
        if !(MIN_COST..=MAX_COST).contains(&cost) {
            return None;
        }
        let salt_text = &bytes[PREFIX_LEN..PREFIX_LEN + SALT_B64_LEN];
        let digest_text = &bytes[PREFIX_LEN + SALT_B64_LEN..];
        let salt = decode(salt_text, SALT_LEN)?;
        if encode(&salt) != salt_text {
            return None;
        }
        let digest = decode(digest_text, 23)?;
        if encode(&digest) != digest_text {
            return None;
        }
        let mut salt_array = [0u8; SALT_LEN];
        salt_array.copy_from_slice(&salt);
        let mut digest_array = [0u8; DIGEST_B64_LEN];
        digest_array.copy_from_slice(digest_text);
        Some(Self {
            cost,
            salt: salt_array,
            digest: digest_array,
        })
    }

    /// Проверяет пароль. Для `$2a$`, `$2b$` и `$2y$` ключ включает
    /// завершающий NUL (как в OpenBSD bcrypt); иначе версии совпадают.
    pub(crate) fn verify(&self, password: &str) -> bool {
        let bytes = password.as_bytes();
        if bytes.len() > MAX_PASSWORD_BYTES {
            return false;
        }
        let mut key = Vec::with_capacity(bytes.len() + 1);
        key.extend_from_slice(bytes);
        key.push(0);

        let mut state = Blowfish::new();
        state.expand_state(&self.salt, &key);
        let rounds = 1u32 << self.cost;
        for _ in 0..rounds {
            state.expand0_state(&key);
            state.expand0_state(&self.salt);
        }

        let mut data = [0u32; 6];
        const TEXT: &[u8; 24] = b"OrpheanBeholderScryDoubt";
        for (index, word) in data.iter_mut().enumerate() {
            let start = index * 4;
            *word = u32::from_be_bytes([
                TEXT[start],
                TEXT[start + 1],
                TEXT[start + 2],
                TEXT[start + 3],
            ]);
        }
        for _ in 0..64 {
            for pair in 0..3 {
                let (left, right) = state.encipher(data[pair * 2], data[pair * 2 + 1]);
                data[pair * 2] = left;
                data[pair * 2 + 1] = right;
            }
        }
        let mut raw = [0u8; 24];
        for (index, word) in data.iter().enumerate() {
            raw[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        let encoded = encode(&raw[..23]);
        bool::from(encoded.as_slice().ct_eq(&self.digest))
    }
}

fn digit(byte: u8) -> Option<u8> {
    if byte.is_ascii_digit() {
        Some(byte - b'0')
    } else {
        None
    }
}

fn value(byte: u8) -> Option<u32> {
    match byte {
        b'.' => Some(0),
        b'/' => Some(1),
        b'A'..=b'Z' => Some(u32::from(byte - b'A') + 2),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 28),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 54),
        _ => None,
    }
}

/// Декодирует алфавит bcrypt без `=`: 4 символа -> 3 байта,
/// 3 символа -> 2 байта, 2 символа -> 1 байт.
fn decode(text: &[u8], expected: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(expected);
    let mut index = 0usize;
    while index < text.len() {
        let remaining = text.len() - index;
        if remaining >= 4 {
            let a = value(text[index])?;
            let b = value(text[index + 1])?;
            let c = value(text[index + 2])?;
            let d = value(text[index + 3])?;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            out.push((((c & 0x03) << 6) | d) as u8);
            index += 4;
        } else if remaining == 3 {
            let a = value(text[index])?;
            let b = value(text[index + 1])?;
            let c = value(text[index + 2])?;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
            index += 3;
        } else if remaining == 2 {
            let a = value(text[index])?;
            let b = value(text[index + 1])?;
            out.push(((a << 2) | (b >> 4)) as u8);
            index += 2;
        } else {
            return None;
        }
    }
    if out.len() == expected {
        Some(out)
    } else {
        None
    }
}

/// Кодирует байты алфавитом bcrypt (`./A-Za-z0-9`) без выравнивания.
fn encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 4 / 3 + 2);
    let mut index = 0usize;
    while index < data.len() {
        let first = u32::from(data[index]);
        let second = data.get(index + 1).copied().map(u32::from);
        let third = data.get(index + 2).copied().map(u32::from);
        match (second, third) {
            (Some(second), Some(third)) => {
                out.push(ALPHABET[((first >> 2) & 0x3f) as usize]);
                out.push(ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize]);
                out.push(ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize]);
                out.push(ALPHABET[(third & 0x3f) as usize]);
                index += 3;
            }
            (Some(second), None) => {
                out.push(ALPHABET[((first >> 2) & 0x3f) as usize]);
                out.push(ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize]);
                out.push(ALPHABET[((second & 0x0f) << 2) as usize]);
                index += 2;
            }
            (None, _) => {
                out.push(ALPHABET[((first >> 2) & 0x3f) as usize]);
                out.push(ALPHABET[((first & 0x03) << 4) as usize]);
                index += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_matches_bcrypt_lengths() {
        let salt: Vec<u8> = (0u8..16).collect();
        let text = encode(&salt);
        assert_eq!(text.len(), 22);
        assert_eq!(decode(&text, 16).unwrap(), salt);
        let digest: Vec<u8> = (0u8..23).collect();
        let text = encode(&digest);
        assert_eq!(text.len(), 31);
        assert_eq!(decode(&text, 23).unwrap(), digest);
        assert!(decode(b"!", 1).is_none());
    }

    #[test]
    fn known_vectors_for_all_variants() {
        let hash =
            BcryptHash::parse("$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6")
                .unwrap();
        assert!(hash.verify("password"));
        assert!(!hash.verify("passwore"));
        assert!(!hash.verify(""));
        let y = "$2y$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6";
        assert!(BcryptHash::parse(y).unwrap().verify("password"));
        let a = "$2a$04$vxBN3WuUSxRJIlEEBgUH8OwzVLPFPehwntoBQZPVPjCJ15GS2Iez.";
        assert!(BcryptHash::parse(a).unwrap().verify("password"));
        assert!(!BcryptHash::parse(a).unwrap().verify("Password"));
        let empty = "$2b$04$OdA5WIuiSlUHd9B.XktSk.460t0cgETp3Of1S4h6gM7L/VPVR/5LO";
        assert!(BcryptHash::parse(empty).unwrap().verify(""));
        let symbol = "$2b$04$kpivYG/fGHloe3vvRvwq.OYNoCFSM9jiTZ2FV.tUr3V3kSImVfj5u";
        assert!(BcryptHash::parse(symbol).unwrap().verify("U*U"));
        let phrase = "$2b$04$sCvUK9mpr1HgG2dns1.XQOXozQDwZvaQVUbEIKS4OHKfexWkAoj.W";
        assert!(BcryptHash::parse(phrase).unwrap().verify("Hello world!"));
    }

    #[test]
    fn parsing_rejects_bad_cost_salt_and_tail() {
        let good = "$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6";
        assert!(BcryptHash::parse(good).is_some());
        for bad in [
            &good[..59],
            "$2b$03$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$17$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$4x$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2x$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$3b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6 ",
            "$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK!",
        ] {
            assert!(BcryptHash::parse(bad).is_none(), "{bad}");
        }
    }
}
