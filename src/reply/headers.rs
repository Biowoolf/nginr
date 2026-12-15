use hyper::header::{self, HeaderValue};
use hyper::Response;

use crate::config::{AddHeader, Expires};
use crate::http::RespBody;

pub(super) const EXPIRES_EPOCH: &str = "Thu, 01 Jan 1970 00:00:01 GMT";
pub(super) const EXPIRES_MAX: &str = "Thu, 31 Dec 2037 23:55:55 GMT";
pub(super) const MAX_AGE_TEN_YEARS: &str = "max-age=315360000";
pub(super) const HTTP_DATE_MAX: i64 = 253_402_300_799;

fn usual_status(status: u16) -> bool {
    matches!(
        status,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

/// HTTP-date в формате IMF-fixdate, как `ngx_http_time`: отрицательное время
/// прижимается к epoch, слишком большое — к 31 Dec 9999 23:59:59 GMT.
pub(crate) fn http_date(timestamp: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let clamped = timestamp.clamp(0, HTTP_DATE_MAX);
    let date = time::OffsetDateTime::from_unix_timestamp(clamped)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let weekday = WEEKDAYS[usize::from(date.weekday().number_from_monday() % 7)];
    let month = MONTHS[usize::from(date.month() as u8 - 1)];
    format!(
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        date.day(),
        date.year(),
        date.hour(),
        date.minute(),
        date.second()
    )
}

/// Разбор Last-Modified для `expires modified`: IMF-fixdate, RFC 850 и
/// asctime (те же три формата, что принимает `ngx_parse_http_time`).
pub(crate) fn parse_http_date(raw: &str) -> Option<i64> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    match tokens.as_slice() {
        [weekday, day, month, year, clock, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            http_date_from_parts(day, month, year.parse().ok()?, clock)
        }
        [weekday, date, clock, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            let mut pieces = date.split('-');
            let day = pieces.next()?;
            let month = pieces.next()?;
            let year = pieces.next()?.parse::<i32>().ok()?;
            if pieces.next().is_some() {
                return None;
            }
            let year = if year < 70 { year + 2000 } else { year + 1900 };
            http_date_from_parts(day, month, year, clock)
        }
        [weekday, month, day, clock, year] if !weekday.ends_with(',') => {
            http_date_from_parts(day, month, year.parse().ok()?, clock)
        }
        _ => None,
    }
}

fn http_date_from_parts(day: &str, month: &str, year: i32, clock: &str) -> Option<i64> {
    let month = match month {
        "Jan" => time::Month::January,
        "Feb" => time::Month::February,
        "Mar" => time::Month::March,
        "Apr" => time::Month::April,
        "May" => time::Month::May,
        "Jun" => time::Month::June,
        "Jul" => time::Month::July,
        "Aug" => time::Month::August,
        "Sep" => time::Month::September,
        "Oct" => time::Month::October,
        "Nov" => time::Month::November,
        "Dec" => time::Month::December,
        _ => return None,
    };
    let mut pieces = clock.split(':');
    let hour = pieces.next()?.parse::<u8>().ok()?;
    let minute = pieces.next()?.parse::<u8>().ok()?;
    let second = pieces.next()?.parse::<u8>().ok()?;
    if pieces.next().is_some() {
        return None;
    }
    let date = time::Date::from_calendar_date(year, month, day.parse().ok()?).ok()?;
    let clock = time::Time::from_hms(hour, minute, second).ok()?;
    Some(
        time::PrimitiveDateTime::new(date, clock)
            .assume_utc()
            .unix_timestamp(),
    )
}

/// `expires` из `ngx_http_headers_filter_module`: только безопасные статусы,
/// замена всех Expires/Cache-Control (последующие add_header добавляются после).
pub(super) fn apply_expires(
    mut response: Response<RespBody>,
    policy: Expires,
) -> Response<RespBody> {
    if policy == Expires::Off || !usual_status(response.status().as_u16()) {
        return response;
    }
    let local =
        time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    let last_modified = response
        .headers()
        .get(header::LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_http_date);
    let Some((expires_value, cache_control)) = expires_headers(
        policy,
        local.unix_timestamp(),
        last_modified,
        i64::from(local.hour()) * 3600 + i64::from(local.minute()) * 60 + i64::from(local.second()),
    ) else {
        return response;
    };
    let headers = response.headers_mut();
    headers.remove(header::EXPIRES);
    if let Ok(value) = HeaderValue::from_str(&expires_value) {
        headers.insert(header::EXPIRES, value);
    }
    headers.remove(header::CACHE_CONTROL);
    if let Ok(value) = HeaderValue::from_str(&cache_control) {
        headers.insert(header::CACHE_CONTROL, value);
    }
    response
}

/// Чистый расчёт пары заголовков `expires` (now/Last-Modified/second-of-day
/// переданы явно, чтобы семантику можно было проверить без гонки с часами).
pub(super) fn expires_headers(
    policy: Expires,
    now: i64,
    last_modified: Option<i64>,
    local_second_of_day: i64,
) -> Option<(String, String)> {
    Some(match policy {
        Expires::Off => return None,
        Expires::Epoch => (EXPIRES_EPOCH.to_string(), "no-cache".to_string()),
        Expires::Max => (EXPIRES_MAX.to_string(), MAX_AGE_TEN_YEARS.to_string()),
        Expires::Access(time) => {
            if time == 0 {
                (http_date(now), "max-age=0".to_string())
            } else {
                let cache_control = if time < 0 {
                    "no-cache".to_string()
                } else {
                    format!("max-age={time}")
                };
                (http_date(now.saturating_add(time)), cache_control)
            }
        }
        Expires::Modified(time) => {
            if time == 0 {
                (http_date(now), "max-age=0".to_string())
            } else {
                let (expires, max_age) = match last_modified {
                    Some(last_modified) => {
                        let expires = last_modified.saturating_add(time);
                        (expires, expires.saturating_sub(now))
                    }
                    // nginx: без Last-Modified modified ведёт себя как обычное время.
                    None => (now.saturating_add(time), time),
                };
                let cache_control = if time < 0 || max_age < 0 {
                    "no-cache".to_string()
                } else {
                    format!("max-age={max_age}")
                };
                (http_date(expires), cache_control)
            }
        }
        Expires::Daily(time) => {
            let mut max_age = time.saturating_sub(local_second_of_day);
            if max_age <= 0 {
                max_age = max_age.saturating_add(86_400);
            }
            (
                http_date(now.saturating_add(max_age)),
                format!("max-age={max_age}"),
            )
        }
    })
}
pub(super) fn apply_add_headers(response: &mut Response<RespBody>, headers: &[AddHeader]) {
    let status = response.status().as_u16();
    let usual = matches!(
        status,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    );
    for item in headers {
        if !item.always && !usual {
            continue;
        }
        let Ok(name) = hyper::header::HeaderName::from_bytes(item.name.as_bytes()) else {
            continue;
        };
        let Some(text) = item.value.as_static() else {
            continue;
        };
        if text.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
            continue;
        }
        let Ok(value) = HeaderValue::from_str(text) else {
            continue;
        };
        response.headers_mut().append(name, value);
    }
}
