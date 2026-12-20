use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::syntax::Placed;
use crate::config::ConfigError;

pub(super) fn parse_socket(text: &str) -> Result<SocketAddr, ConfigError> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(port) = text.parse::<u16>() {
        return Ok(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)));
    }
    if let Some(port) = text
        .strip_prefix("*:")
        .or_else(|| text.strip_prefix("localhost:"))
    {
        let port: u16 = port
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("listen: не адрес сокета ({text})")))?;
        let ip = if text.starts_with("localhost:") {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        return Ok(SocketAddr::from((ip, port)));
    }
    Err(ConfigError::Invalid(format!(
        "listen: не адрес сокета ({text})"
    )))
}

pub(super) fn one_string(args: &[String], placed: &Placed) -> Result<String, ConfigError> {
    match args {
        [value] => Ok(value.clone()),
        _ => Err(placed.invalid("нужен один аргумент")),
    }
}

pub(super) fn one_u32(args: &[String], placed: &Placed) -> Result<u32, ConfigError> {
    let text = one_string(args, placed)?;
    parse_u32(&text).map_err(|_| placed.invalid(format!("не число ({text})")))
}

pub(super) fn one_size(args: &[String], placed: &Placed) -> Result<u64, ConfigError> {
    let text = one_string(args, placed)?;
    if text == "off" {
        return Err(placed.invalid("размер без лимита не принимается"));
    }
    parse_size(&text).map_err(|_| placed.invalid(format!("не размер ({text})")))
}

pub(super) fn one_time(args: &[String], placed: &Placed) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    parse_time(&text).map_err(|_| placed.invalid(format!("не время ({text})")))
}

pub(super) fn parse_u32(text: &str) -> Result<u32, ()> {
    text.parse().map_err(|_| ())
}

pub(super) fn parse_size(text: &str) -> Result<u64, ()> {
    let (number, factor) = if let Some(number) = text.strip_suffix(['k', 'K']) {
        (number, 1024u64)
    } else if let Some(number) = text.strip_suffix(['m', 'M']) {
        (number, 1024 * 1024)
    } else if let Some(number) = text.strip_suffix(['g', 'G']) {
        (number, 1024 * 1024 * 1024)
    } else {
        (text, 1)
    };
    let number: u64 = number.parse().map_err(|_| ())?;
    number.checked_mul(factor).ok_or(())
}

pub(super) fn parse_time(text: &str) -> Result<Duration, ()> {
    let (number, unit) = if let Some(number) = text.strip_suffix("ms") {
        (number, "ms")
    } else if let Some(number) = text.strip_suffix(['s', 'm', 'h', 'd', 'w', 'M', 'y']) {
        (number, &text[number.len()..])
    } else {
        (text, "")
    };
    let number: u64 = number.parse().map_err(|_| ())?;
    let seconds = match unit {
        "" | "s" => number,
        "ms" => return Ok(Duration::from_millis(number)),
        "m" => number.checked_mul(60).ok_or(())?,
        "h" => number.checked_mul(3600).ok_or(())?,
        "d" => number.checked_mul(86_400).ok_or(())?,
        "w" => number.checked_mul(86_400 * 7).ok_or(())?,
        "M" => number.checked_mul(86_400 * 30).ok_or(())?,
        "y" => number.checked_mul(86_400 * 365).ok_or(())?,
        _ => return Err(()),
    };
    Ok(Duration::from_secs(seconds))
}
