//! Парольные хеши `auth_basic_user_file`: `{SHA}`, `{SSHA}`, APR1 и bcrypt.
//!
//! Разбор и проверка живут здесь; пароль, соль и хеш не попадают в `Debug`,
//! ошибки и трассировку. Итоговые хеши сравниваются за постоянное время
//! через `subtle`.

use md5::{Digest, Md5};
use subtle::ConstantTimeEq;

use super::base64_decode;
use super::bcrypt::BcryptHash;

/// Максимальная длина пароля из Basic-заголовка (в байтах).
pub(crate) const MAX_PASSWORD_LEN: usize = 1024;
/// Максимальная длина поля хеша в строке файла пользователей.
pub(crate) const MAX_HASH_LEN: usize = 512;
/// Максимальная длина закодированной соли `{SSHA}`.
const MAX_SSHA_SALT: usize = 64;

const SHA_ERR: &str = "auth_basic_user_file: {SHA}";
const SSHA_ERR: &str = "auth_basic_user_file: {SSHA}";
const APR1_ERR: &str = "auth_basic_user_file: $apr1$";
const BCRYPT_ERR: &str = "auth_basic_user_file: bcrypt";
const UNSUPPORTED: &str = "auth_basic_user_file: неподдерживаемая схема";
const PLAINTEXT: &str = "открытый пароль ещё не принимается";

#[derive(Clone)]
pub(crate) enum StoredHash {
    Sha1([u8; 20]),
    Ssha { digest: [u8; 20], salt: Vec<u8> },
    Apr1 { salt: Vec<u8>, hash: Vec<u8> },
    Bcrypt(BcryptHash),
}

impl std::fmt::Debug for StoredHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Sha1(_) => "StoredHash::Sha1",
            Self::Ssha { .. } => "StoredHash::Ssha",
            Self::Apr1 { .. } => "StoredHash::Apr1",
            Self::Bcrypt(_) => "StoredHash::Bcrypt",
        })
    }
}

impl StoredHash {
    /// Разбирает поле хеша. Ошибки статические и никогда не содержат
    /// фрагменты секрета.
    pub(crate) fn parse(secret: &str) -> Result<Self, &'static str> {
        if secret.len() > MAX_HASH_LEN {
            return Err("auth_basic_user_file: хеш слишком длинный");
        }
        if let Some(rest) = secret.strip_prefix("{SHA}") {
            let bytes = base64_decode(rest).ok_or(SHA_ERR)?;
            let hash: [u8; 20] = bytes.as_slice().try_into().map_err(|_| SHA_ERR)?;
            return Ok(Self::Sha1(hash));
        }
        if let Some(rest) = secret.strip_prefix("{SSHA}") {
            let bytes = base64_decode(rest).ok_or(SSHA_ERR)?;
            // digest(20) + хотя бы один байт соли; соль ограничена.
            if bytes.len() <= 20 || bytes.len() > 20 + MAX_SSHA_SALT {
                return Err(SSHA_ERR);
            }
            let mut digest = [0u8; 20];
            digest.copy_from_slice(&bytes[..20]);
            return Ok(Self::Ssha {
                digest,
                salt: bytes[20..].to_vec(),
            });
        }
        if let Some(rest) = secret.strip_prefix("$apr1$") {
            let (salt, hash) = rest.split_once('$').ok_or(APR1_ERR)?;
            if !valid_apr1_salt(salt.as_bytes()) || !valid_apr1_hash(hash.as_bytes()) {
                return Err(APR1_ERR);
            }
            return Ok(Self::Apr1 {
                salt: salt.as_bytes().to_vec(),
                hash: hash.as_bytes().to_vec(),
            });
        }
        if secret.starts_with("$2a$") || secret.starts_with("$2b$") || secret.starts_with("$2y$") {
            let hash = BcryptHash::parse(secret).ok_or(BCRYPT_ERR)?;
            return Ok(Self::Bcrypt(hash));
        }
        if secret.starts_with('{') || secret.starts_with('$') {
            return Err(UNSUPPORTED);
        }
        Err(PLAINTEXT)
    }

    pub(crate) fn verify(&self, password: &str) -> bool {
        let bytes = password.as_bytes();
        if bytes.len() > MAX_PASSWORD_LEN {
            return false;
        }
        match self {
            Self::Sha1(expected) => {
                let mut actual = [0u8; 20];
                actual.copy_from_slice(super::sha1(bytes).as_slice());
                ct_eq(&actual, expected)
            }
            Self::Ssha { digest, salt } => {
                let mut context =
                    ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
                context.update(bytes);
                context.update(salt);
                let finished = context.finish();
                let mut actual = [0u8; 20];
                actual.copy_from_slice(finished.as_ref());
                ct_eq(&actual, digest)
            }
            Self::Apr1 { salt, hash } => {
                let actual = apr1_encode(bytes, salt);
                ct_eq(&actual, hash)
            }
            Self::Bcrypt(hash) => hash.verify(password),
        }
    }
}

fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

fn valid_apr1_salt(salt: &[u8]) -> bool {
    !salt.is_empty()
        && salt.len() <= 8
        && salt
            .iter()
            .all(|byte| (0x21..=0x7e).contains(byte) && *byte != b'$')
}

fn is_crypt64(byte: u8) -> bool {
    matches!(byte, b'.' | b'/' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
}

fn valid_apr1_hash(hash: &[u8]) -> bool {
    hash.len() == 22 && hash.iter().all(|byte| is_crypt64(*byte))
}

/// APR1 (`$apr1$`, Apache MD5 crypt, он же apr1 в nginx):
/// `md5(password + "$apr1$" + salt)`, затем 1000 раундов и собственный
/// base64-алфавит. Возвращает 22 символа хеша без префикса и соли.
fn apr1_encode(password: &[u8], salt: &[u8]) -> Vec<u8> {
    const MAGIC: &[u8] = b"$apr1$";
    const ALPHABET: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    let mut context = Md5::new();
    context.update(password);
    context.update(MAGIC);
    context.update(salt);

    let mut alternate = Md5::new();
    alternate.update(password);
    alternate.update(salt);
    alternate.update(password);
    let alternate = alternate.finalize();

    let mut remaining = password.len();
    while remaining > 0 {
        let take = remaining.min(16);
        context.update(&alternate[..take]);
        remaining -= take;
    }
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 != 0 {
            // APR1 (в отличие от старого md5crypt) обнуляет буфер `final`
            // перед этим циклом, поэтому нечётный бит добавляет нулевой байт.
            context.update([0u8]);
        } else {
            context.update([password[0]]);
        }
        bits >>= 1;
    }
    let mut final_digest = context.finalize();

    for round in 0..1000u32 {
        let mut next = Md5::new();
        if round & 1 != 0 {
            next.update(password);
        } else {
            next.update(final_digest.as_slice());
        }
        if round % 3 != 0 {
            next.update(salt);
        }
        if round % 7 != 0 {
            next.update(password);
        }
        if round & 1 != 0 {
            next.update(final_digest.as_slice());
        } else {
            next.update(password);
        }
        final_digest = next.finalize();
    }

    let mut out = [0u8; 22];
    let mut position = 0usize;
    let mut put = |value: u32, count: usize| {
        let mut value = value;
        for _ in 0..count {
            out[position] = ALPHABET[(value & 0x3f) as usize];
            position += 1;
            value >>= 6;
        }
    };
    let d = &final_digest;
    put(
        (u32::from(d[0]) << 16) | (u32::from(d[6]) << 8) | u32::from(d[12]),
        4,
    );
    put(
        (u32::from(d[1]) << 16) | (u32::from(d[7]) << 8) | u32::from(d[13]),
        4,
    );
    put(
        (u32::from(d[2]) << 16) | (u32::from(d[8]) << 8) | u32::from(d[14]),
        4,
    );
    put(
        (u32::from(d[3]) << 16) | (u32::from(d[9]) << 8) | u32::from(d[15]),
        4,
    );
    put(
        (u32::from(d[4]) << 16) | (u32::from(d[10]) << 8) | u32::from(d[5]),
        4,
    );
    put(u32::from(d[11]), 2);
    out.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(secret: &str) -> StoredHash {
        StoredHash::parse(secret).unwrap_or_else(|err| panic!("{err}"))
    }

    fn ok(secret: &str, password: &str) {
        let hash = parsed(secret);
        assert!(hash.verify(password), "не сошёлся {secret}");
        assert!(
            !hash.verify(&format!("{password}x")),
            "лишний пароль {secret}"
        );
    }

    #[test]
    fn sha_known_vector() {
        let secret = "{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=";
        ok(secret, "password");
        assert!(!parsed(secret).verify("Password"));
        assert!(!parsed(secret).verify(""));
        assert!(StoredHash::parse("{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g").is_ok());
        assert!(StoredHash::parse("{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g===").is_err());
        assert!(StoredHash::parse("{SHA}").is_err());
    }

    #[test]
    fn ssha_known_vectors() {
        // python: base64(sha1(password + salt) + salt)
        ok("{SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0", "password");
        ok("{SSHA}Ixeqctr6CgfwWvR7qi44j5Xc9vMxMjM0NTY3OA==", "password");
        ok("{SSHA}D8PTxqMeaXwhSFaRGav9WlFFmp4AAQID/v8=", "Hello world!");
        assert!(!parsed("{SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0").verify("passwore"));
        // Тот же digest, но соль изменена: проверка обязана провалиться.
        let mut changed = base64_decode("yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0").unwrap();
        changed[20] ^= 0xff;
        let other = super::super::base64_encode(&changed);
        assert!(!parsed(&format!("{{SSHA}}{other}")).verify("password"));
    }

    #[test]
    fn ssha_rejects_malformed_and_oversized_salt() {
        assert!(StoredHash::parse("{SSHA}").is_err());
        assert!(StoredHash::parse("{SSHA}!!!").is_err());
        // Ровно 20 байт — соли нет.
        let digest = super::super::base64_encode(&[0u8; 20]);
        let err = StoredHash::parse(&format!("{{SSHA}}{digest}")).unwrap_err();
        assert!(err.contains("{SSHA}"));
        // Соль 65 байт — сверх лимита.
        let mut long = vec![0u8; 20 + 65];
        long[20] = 1;
        let encoded = super::super::base64_encode(&long);
        assert!(StoredHash::parse(&format!("{{SSHA}}{encoded}")).is_err());
        // Максимальная соль 64 байта принимается.
        let mut longest = vec![0u8; 20 + MAX_SSHA_SALT];
        longest[20] = 7;
        let encoded = super::super::base64_encode(&longest);
        assert!(StoredHash::parse(&format!("{{SSHA}}{encoded}")).is_ok());
    }

    #[test]
    fn apr1_known_vectors_from_openssl() {
        // openssl passwd -apr1 -salt <salt> <password>
        ok("$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.", "password");
        ok("$apr1$abcdefgh$FBwExRW4dCc8aL.OvjpIE1", "password");
        ok("$apr1$12345678$9pHAGSBYtlmFtid2xxNog0", "password");
        ok("$apr1$a$uaXsIQMLByuJ96Y9RmVGM.", "password");
        ok("$apr1$salt$S0ca6Nq4IRBK3LhQ1AAvN1", "Hello world!");
        ok("$apr1$abcdefgh$Unf1zc.jsgCbBQDCL104q.", "Hello world!");
        ok("$apr1$salt$iVIDSxB4rXUL1Pu5Feo9r/", "U*U");
        assert!(!parsed("$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.").verify("passwore"));
        assert!(!parsed("$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.").verify(""));
        assert!(!parsed("$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.").verify("Password"));
    }

    #[test]
    fn apr1_rejects_bad_salt_and_hash() {
        let good_hash = "Xxd1irWT9ycqoYxGFn4cb.";
        for bad in [
            "$apr1$$Xxd1irWT9ycqoYxGFn4cb.".to_string(),
            format!("$apr1$123456789${good_hash}"),
            format!("$apr1$salt${}", &good_hash[..21]),
            format!("$apr1$salt${good_hash}x"),
            format!("$apr1$salt${}", good_hash.replace('.', "!")),
            "$apr1$salt".to_string(),
            "$apr1$salt$".to_string(),
            format!("$apr1$salt with space${good_hash}"),
            format!("$apr1$salt${good_hash}$"),
        ] {
            assert!(StoredHash::parse(&bad).is_err(), "{bad}");
        }
        // 8 символов соли — максимум, который принимается.
        assert!(StoredHash::parse("$apr1$12345678$9pHAGSBYtlmFtid2xxNog0").is_ok());
    }

    #[test]
    fn bcrypt_known_vectors() {
        ok(
            "$2a$04$vxBN3WuUSxRJIlEEBgUH8OwzVLPFPehwntoBQZPVPjCJ15GS2Iez.",
            "password",
        );
        ok(
            "$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "password",
        );
        ok(
            "$2b$05$lvYu54mA7pKzcGtnJyUELepR7HHOVcDa.fr.27.2s9DOpdG9AbMLa",
            "password",
        );
        ok(
            "$2y$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "password",
        );
        ok(
            "$2a$04$vjHgPNoOW4J9y0yke7vqXOEKf27PYK6DBLhi9gCBoZnOLJHc.klGG",
            "test",
        );
        ok(
            "$2a$05$xlTw8pq7vYgV8137NfEZtuLjOHRhyWwY7lC7vhF1UtpDt96VjckzS",
            "Hello world!",
        );
        ok(
            "$2b$04$OdA5WIuiSlUHd9B.XktSk.460t0cgETp3Of1S4h6gM7L/VPVR/5LO",
            "",
        );
        ok(
            "$2b$04$kpivYG/fGHloe3vvRvwq.OYNoCFSM9jiTZ2FV.tUr3V3kSImVfj5u",
            "U*U",
        );
        ok(
            "$2b$04$GGQmjZ9u9BvZ9T9rwYLQQOrs1LJ5rUfFs3Ms98kS8myPP/HOViRN6",
            "пароль",
        );
        // Ровно 72 байта принимаются; 73-й байт не должен игнорироваться.
        let max = "a".repeat(72);
        let hash = parsed("$2b$04$i7Mq8TM6SO/o6trOauk7yOOXMZOWxZ3GdxbQ6A6HbYGCkPC3JbjCq");
        assert!(hash.verify(&max));
        assert!(!hash.verify(&"a".repeat(71)));
        assert!(!hash.verify(&"a".repeat(73)));
        assert!(
            !parsed("$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6")
                .verify("Password")
        );
    }

    #[test]
    fn bcrypt_rejects_bad_format_cost_and_length() {
        for bad in [
            "$2x$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$03$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$17$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$99$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$0x$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
            "$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK",
            "$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6!",
        ] {
            assert!(StoredHash::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn plaintext_and_unknown_schemes_are_rejected_without_leaking() {
        for line in [
            "carol:s3cret",
            "carol:{PLAIN}s3cret",
            "carol:{CRYPT}s3cret",
            "carol:$1$salt$s3cret",
            "carol:$6$salt$s3cret",
        ] {
            let err = StoredHash::parse(line.split_once(':').unwrap().1).unwrap_err();
            assert!(!err.contains("s3cret"), "{err}");
            assert!(!err.contains("carol"), "{err}");
        }
    }

    #[test]
    fn long_hash_and_debug_do_not_expose_secrets() {
        let long = format!("{{SHA}}{}", "A".repeat(MAX_HASH_LEN));
        assert!(StoredHash::parse(&long).is_err());
        for (secret, secret_fragment) in [
            ("{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=", "W6ph5"),
            ("{SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0", "yI6c"),
            ("$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.", "Xxd1ir"),
            (
                "$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6",
                "bg/u.W",
            ),
        ] {
            let debug = format!("{:?}", parsed(secret));
            assert!(!debug.contains(secret_fragment), "{debug}");
        }
        // Пароль длиннее лимита отвергается до вычисления хеша.
        let hash = parsed("{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=");
        assert!(!hash.verify(&format!("password{}", "x".repeat(MAX_PASSWORD_LEN))));
    }
}
