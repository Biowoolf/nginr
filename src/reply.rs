use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response, StatusCode, Version};
use tokio::time::{sleep, Sleep};

use crate::config::{AddHeader, BodyEdit, BodyJail, Expires, FileBase, Gzip, LocationKind, Reply};
use crate::http::RespBody;
use crate::trace;

const RATE_CHUNK: usize = 1024;

pub(crate) struct OutMeta<'a> {
    pub method: &'a Method,
    pub version: Version,
    pub headers: &'a HeaderMap,
    pub proxied: bool,
}

pub(crate) enum Ranges {
    Absent,
    Ignore,
    One { start: u64, end: u64 },
    Unsatisfiable { len: u64 },
}

pub(crate) fn classify_range(header: Option<&str>, len: u64, max_ranges: u32) -> Ranges {
    let Some(header) = header else {
        return Ranges::Absent;
    };
    let Some(rest) = header.trim().strip_prefix("bytes=") else {
        return Ranges::Ignore;
    };
    if max_ranges == 0 {
        return Ranges::Ignore;
    }
    let specs: Vec<&str> = rest
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    if specs.len() != 1 || specs.len() > max_ranges as usize {
        return Ranges::Ignore;
    }
    match parse_one(specs[0], len) {
        One::Bad => Ranges::Ignore,
        One::Miss => Ranges::Unsatisfiable { len },
        One::Hit { start, end } => Ranges::One { start, end },
    }
}

enum One {
    Bad,
    Miss,
    Hit { start: u64, end: u64 },
}

fn parse_one(spec: &str, len: u64) -> One {
    if let Some(suffix_text) = spec.strip_prefix('-') {
        let Ok(suffix) = suffix_text.parse::<u64>() else {
            return One::Bad;
        };
        if suffix == 0 || len == 0 {
            return One::Miss;
        }
        if suffix >= len {
            return One::Hit {
                start: 0,
                end: len - 1,
            };
        }
        return One::Hit {
            start: len - suffix,
            end: len - 1,
        };
    }
    let Some((start_text, end_text)) = spec.split_once('-') else {
        return One::Bad;
    };
    if start_text.is_empty() {
        return One::Bad;
    }
    let Ok(start) = start_text.parse::<u64>() else {
        return One::Bad;
    };
    if end_text.is_empty() {
        if len == 0 || start >= len {
            return One::Miss;
        }
        return One::Hit {
            start,
            end: len - 1,
        };
    }
    let Ok(end) = end_text.parse::<u64>() else {
        return One::Bad;
    };
    if start > end || len == 0 || start >= len {
        return One::Miss;
    }
    One::Hit {
        start,
        end: end.min(len - 1),
    }
}

pub(crate) async fn polish(
    mut response: Response<RespBody>,
    meta: &OutMeta<'_>,
    reply: &Reply,
    max_body: u64,
) -> Response<RespBody> {
    response = apply_expires(response, reply.expires);
    apply_add_headers(&mut response, &reply.headers);
    response = maybe_gunzip(response, meta, &reply.gzip, max_body).await;
    response = edit_body(response, meta, &reply.body, max_body).await;
    response = maybe_gzip(response, meta, &reply.gzip);
    if reply.limit_rate > 0 {
        let (parts, body) = response.into_parts();
        let body = Rated::new(body, reply.limit_rate, reply.limit_rate_after).boxed();
        response = Response::from_parts(parts, body);
    }
    response
}

const EXPIRES_EPOCH: &str = "Thu, 01 Jan 1970 00:00:01 GMT";
const EXPIRES_MAX: &str = "Thu, 31 Dec 2037 23:55:55 GMT";
const MAX_AGE_TEN_YEARS: &str = "max-age=315360000";
const HTTP_DATE_MAX: i64 = 253_402_300_799;

fn usual_status(status: u16) -> bool {
    matches!(
        status,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

/// HTTP-date в формате IMF-fixdate, как `ngx_http_time`: отрицательное время
/// прижимается к epoch, слишком большое — к 31 Dec 9999 23:59:59 GMT.
fn http_date(timestamp: i64) -> String {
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
fn parse_http_date(raw: &str) -> Option<i64> {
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
fn apply_expires(mut response: Response<RespBody>, policy: Expires) -> Response<RespBody> {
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
fn expires_headers(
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

fn gzip_encoding(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    value
        .to_str()
        .ok()
        .is_some_and(|text| text.trim().eq_ignore_ascii_case("gzip"))
}

fn client_gzip_ok(meta: &OutMeta<'_>, gzip: &Gzip) -> bool {
    accepts_gzip(meta.headers)
        && version_ok(meta.version, gzip.http_version)
        && !(meta.proxied && !gzip.proxied_any)
        && !gzip_disabled(&gzip.disable, meta.headers)
}

fn weaken_etag(headers: &mut HeaderMap) {
    let values: Vec<HeaderValue> = headers.get_all(header::ETAG).iter().cloned().collect();
    if values.is_empty() {
        return;
    }
    headers.remove(header::ETAG);
    for value in values {
        if value.as_bytes().starts_with(b"W/") {
            headers.append(header::ETAG, value);
            continue;
        }
        let mut weak = Vec::with_capacity(value.len() + 2);
        weak.extend_from_slice(b"W/");
        weak.extend_from_slice(value.as_bytes());
        if let Ok(value) = HeaderValue::from_bytes(&weak) {
            headers.append(header::ETAG, value);
        }
    }
}

fn strip_gunzipped_headers(headers: &mut HeaderMap) {
    headers.remove(header::CONTENT_ENCODING);
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::ACCEPT_RANGES);
    weaken_etag(headers);
}

fn gunzip_input_limit(max_body: u64) -> u64 {
    max_body
        .saturating_add(max_body / 1000)
        .saturating_add(64 * 1024)
}

async fn collect_limited(mut body: RespBody, limit: u64) -> Result<Vec<u8>, ()> {
    let mut output = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ())?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let next = (output.len() as u64).saturating_add(data.len() as u64);
        if next > limit {
            return Err(());
        }
        output.extend_from_slice(&data);
    }
    Ok(output)
}

/// `gunzip`: nginx разжимает только тогда, когда клиент не проходит
/// `ngx_http_gzip_ok` (Accept-Encoding, gzip_http_version, gzip_proxied,
/// gzip_disable). Тело буферизуется: потоковые и chunked-ответы тоже
/// поддерживаются, но не более `max_body` байт после разжатия.
async fn maybe_gunzip(
    response: Response<RespBody>,
    meta: &OutMeta<'_>,
    gzip: &Gzip,
    max_body: u64,
) -> Response<RespBody> {
    if !gzip.gunzip || !gzip_encoding(response.headers()) {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    if gzip.vary {
        add_vary(&mut parts.headers);
    }
    if client_gzip_ok(meta, gzip) {
        return Response::from_parts(parts, body);
    }
    if *meta.method == Method::HEAD
        || parts.status == StatusCode::NO_CONTENT
        || parts.status == StatusCode::NOT_MODIFIED
    {
        strip_gunzipped_headers(&mut parts.headers);
        return Response::from_parts(parts, full_body(Vec::new()));
    }
    let Ok(compressed) = collect_limited(body, gunzip_input_limit(max_body)).await else {
        return crate::http::text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    if compressed.is_empty() {
        return crate::http::text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut output = Vec::new();
    let decoder = MultiGzDecoder::new(compressed.as_slice());
    let mut limited = decoder.take(max_body.saturating_add(1));
    if limited.read_to_end(&mut output).is_err() || output.len() as u64 > max_body {
        return crate::http::text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    strip_gunzipped_headers(&mut parts.headers);
    parts.headers.remove(header::TRANSFER_ENCODING);
    if let Ok(value) = HeaderValue::from_str(&output.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, value);
    }
    Response::from_parts(parts, full_body(output))
}

fn apply_charset(headers: &mut HeaderMap) {
    let Some(raw) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return;
    };
    let raw = raw.to_string();
    let base = raw.split(';').next().unwrap_or("").trim();
    if !base.to_ascii_lowercase().starts_with("text/") {
        return;
    }
    let has_charset = raw.split(';').skip(1).any(|part| {
        part.split('=')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("charset")
    });
    if has_charset {
        return;
    }
    let next = format!("{raw}; charset=utf-8");
    if let Ok(value) = HeaderValue::from_str(&next) {
        headers.insert(header::CONTENT_TYPE, value);
    }
}

async fn edit_body(
    response: Response<RespBody>,
    meta: &OutMeta<'_>,
    edit: &BodyEdit,
    max_body: u64,
) -> Response<RespBody> {
    let want_sub = edit.sub_search.is_some();
    let want_add = edit.before.is_some() || edit.after.is_some();
    let want_charset = edit.charset_utf8;
    if !want_sub && !edit.ssi && !want_add && !want_charset {
        return response;
    }
    let mut span = trace::start_child("http.body_filter", trace::SpanKind::Internal);
    if span.is_recording() {
        span.set_bool("want_sub", want_sub);
        span.set_bool("want_ssi", edit.ssi);
        span.set_bool("want_add", want_add);
        span.set_bool("want_charset", want_charset);
    }
    let (response, outcome, bytes_in, bytes_out) =
        edit_body_inner(response, meta, edit, max_body, &mut span).await;
    if span.is_recording() {
        if let Some(len) = bytes_in {
            span.set_i64("body_len_in", i64::try_from(len).unwrap_or(i64::MAX));
        }
        if let Some(len) = bytes_out {
            span.set_i64("body_len_out", i64::try_from(len).unwrap_or(i64::MAX));
        }
    }
    span.finish_with(outcome);
    response
}

async fn edit_body_inner(
    mut response: Response<RespBody>,
    meta: &OutMeta<'_>,
    edit: &BodyEdit,
    max_body: u64,
    span: &mut trace::Span,
) -> (Response<RespBody>, &'static str, Option<u64>, Option<u64>) {
    let initial_len = content_length(response.headers());
    if edit.charset_utf8 {
        apply_charset(response.headers_mut());
    }
    let kind = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let len = content_length(response.headers());
    let small = len.is_some_and(|size| size < max_body);
    let head = *meta.method == Method::HEAD;
    let want_sub = edit.sub_search.is_some();
    let scan_sub = !head && want_sub && small && media_ok(kind, &edit.sub_types);
    let scan_ssi = !head && edit.ssi && small && media_is_html(kind);
    if span.is_recording() {
        span.set_bool("scan_sub", scan_sub);
        span.set_bool("scan_ssi", scan_ssi);
        span.set_bool("head", head);
    }
    let prefix = insert_side(edit.before.as_deref(), "prefix", edit, max_body, span).await;
    let suffix = insert_side(edit.after.as_deref(), "suffix", edit, max_body, span).await;
    if head {
        span.set_bool("buffered", false);
        let response = bump_length(response, prefix.len(), suffix.len());
        let out_len = content_length(response.headers());
        return (response, "complete", initial_len, out_len);
    }
    if !scan_sub && !scan_ssi {
        span.set_bool("buffered", false);
        if prefix.is_empty() && suffix.is_empty() {
            return (response, "complete", initial_len, initial_len);
        }
        let response = glue(response, prefix, suffix);
        let out_len = content_length(response.headers());
        return (response, "complete", initial_len, out_len);
    }
    if span.is_recording() {
        span.set_bool("buffered", true);
    }
    let (mut parts, incoming) = response.into_parts();
    let Ok(collected) = incoming.collect().await else {
        set_len(&mut parts.headers, 0);
        span.record_error("body_collect");
        return (
            Response::from_parts(parts, full_body(Vec::new())),
            "error",
            initial_len,
            Some(0),
        );
    };
    let collected = collected.to_bytes();
    let in_len = collected.len() as u64;
    let mut bytes = collected.to_vec();
    if scan_ssi {
        let mut ssi_span = span.start_child("body.ssi", trace::SpanKind::Internal);
        let before = bytes.len();
        let (next, stats) = ssi_bytes(&bytes, edit, max_body).await;
        bytes = next;
        if ssi_span.is_recording() {
            ssi_span.set_i64("bytes_in", attr_i64(before));
            ssi_span.set_i64("bytes_out", attr_i64(bytes.len()));
            ssi_span.set_i64("directives", attr_i64(stats.directives));
            ssi_span.set_i64("includes", attr_i64(stats.includes));
            ssi_span.set_i64("misses", attr_i64(stats.misses));
        }
        ssi_span.finish_with("complete");
    }
    if scan_sub {
        if let Some(search) = &edit.sub_search {
            if let Some(replacement) = edit.sub_replacement.as_static() {
                let mut sub_span = span.start_child("body.sub_filter", trace::SpanKind::Internal);
                let before = bytes.len();
                let recording = sub_span.is_recording();
                let (next, replacements, occurrences) = substitute(
                    &bytes,
                    search.as_bytes(),
                    replacement.as_bytes(),
                    edit.sub_once,
                    recording,
                );
                bytes = next;
                if recording {
                    sub_span.set_i64("bytes_in", attr_i64(before));
                    sub_span.set_i64("bytes_out", attr_i64(bytes.len()));
                    sub_span.set_i64("occurrences", attr_i64(occurrences));
                    sub_span.set_i64("replacements", attr_i64(replacements));
                    sub_span.set_bool("once", edit.sub_once);
                }
                sub_span.finish_with("complete");
            }
        }
    }
    if !prefix.is_empty() || !suffix.is_empty() {
        let mut all = prefix;
        all.extend_from_slice(&bytes);
        all.extend(suffix);
        bytes = all;
    }
    set_len(&mut parts.headers, bytes.len() as u64);
    let out_len = bytes.len() as u64;
    (
        Response::from_parts(parts, full_body(bytes)),
        "complete",
        Some(in_len),
        Some(out_len),
    )
}

fn attr_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn media_ok(header_value: &str, types: &[String]) -> bool {
    let base = header_value.split(';').next().unwrap_or("").trim();
    base.eq_ignore_ascii_case("text/html")
        || types.iter().any(|item| item.eq_ignore_ascii_case(base))
}

fn media_is_html(header_value: &str) -> bool {
    header_value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("text/html")
}

fn bump_length(
    mut response: Response<RespBody>,
    prefix: usize,
    suffix: usize,
) -> Response<RespBody> {
    if prefix == 0 && suffix == 0 {
        return response;
    }
    if let Some(len) = content_length(response.headers()) {
        set_len(
            response.headers_mut(),
            len.saturating_add(prefix as u64)
                .saturating_add(suffix as u64),
        );
    }
    response
}

fn glue(response: Response<RespBody>, prefix: Vec<u8>, suffix: Vec<u8>) -> Response<RespBody> {
    let (mut parts, inner) = response.into_parts();
    if let Some(len) = content_length(&parts.headers) {
        set_len(
            &mut parts.headers,
            len.saturating_add(prefix.len() as u64)
                .saturating_add(suffix.len() as u64),
        );
    }
    let body = Glue {
        prefix: Bytes::from(prefix),
        suffix: Bytes::from(suffix),
        inner,
        phase: GluePhase::Prefix,
    }
    .boxed();
    Response::from_parts(parts, body)
}

fn set_len(headers: &mut HeaderMap, len: u64) {
    if let Ok(value) = HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
}

fn full_body(bytes: Vec<u8>) -> RespBody {
    Full::new(Bytes::from(bytes))
        .map_err(|err| match err {})
        .boxed()
}

fn substitute(
    body: &[u8],
    search: &[u8],
    replacement: &[u8],
    once: bool,
    count_all: bool,
) -> (Vec<u8>, usize, usize) {
    if search.is_empty() {
        return (body.to_vec(), 0, 0);
    }
    let mut out = Vec::new();
    let mut rest = body;
    let mut replacements = 0usize;
    while let Some(pos) = find_bytes(rest, search) {
        out.extend_from_slice(&rest[..pos]);
        out.extend_from_slice(replacement);
        rest = &rest[pos + search.len()..];
        replacements += 1;
        if once {
            break;
        }
    }
    out.extend_from_slice(rest);
    let occurrences = if once && count_all {
        replacements + count_matches(rest, search)
    } else {
        replacements
    };
    (out, replacements, occurrences)
}

fn count_matches(mut rest: &[u8], search: &[u8]) -> usize {
    if search.is_empty() {
        return 0;
    }
    let mut count = 0usize;
    while let Some(pos) = find_bytes(rest, search) {
        count += 1;
        rest = &rest[pos + search.len()..];
    }
    count
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|window| window == needle)
}

async fn insert_side(
    uri: Option<&str>,
    side: &'static str,
    edit: &BodyEdit,
    max_body: u64,
    parent: &trace::Span,
) -> Vec<u8> {
    let Some(uri) = uri else {
        return Vec::new();
    };
    let mut span = parent.start_child("body.insert_file", trace::SpanKind::Internal);
    let recording = span.is_recording();
    if recording {
        span.set_str("side", side);
    }
    let bytes = read_side(uri, edit, max_body).await;
    if recording {
        match &bytes {
            Some(bytes) => {
                span.set_bool("found", true);
                span.set_i64("bytes", attr_i64(bytes.len()));
            }
            None => {
                span.set_bool("found", false);
                span.set_i64("bytes", 0);
            }
        }
    }
    span.finish_with("complete");
    bytes.unwrap_or_default()
}

async fn read_side(uri: &str, edit: &BodyEdit, max_body: u64) -> Option<Vec<u8>> {
    let jail = edit.jail.as_ref()?;
    let path = locate_uri(jail, uri).await?;
    read_capped(&path, max_body).await
}

async fn read_capped(path: &Path, max_body: u64) -> Option<Vec<u8>> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    if !meta.is_file() || meta.len() >= max_body {
        return None;
    }
    let bytes = tokio::fs::read(path).await.ok()?;
    if bytes.len() as u64 >= max_body {
        None
    } else {
        Some(bytes)
    }
}

async fn locate_uri(jail: &BodyJail, uri: &str) -> Option<PathBuf> {
    if uri.contains('$') || uri.contains("://") || !uri.starts_with('/') {
        return None;
    }
    let decoded = percent_decode(uri).ok()?;
    let relative = map_uri(&jail.base, &jail.kind, &decoded)?;
    let base = tokio::fs::canonicalize(jail.base.path()).await.ok()?;
    let candidate = join_inside(&base, &relative)?;
    opened_file(&base, &candidate).await
}

async fn locate_ssi_file(jail: &BodyJail, doc_uri: &str, spec: &str) -> Option<PathBuf> {
    if spec.contains('$') || spec.contains("://") {
        return None;
    }
    let decoded = percent_decode(spec).ok()?;
    let base = tokio::fs::canonicalize(jail.base.path()).await.ok()?;
    let candidate = if decoded.starts_with(['/', '\\']) {
        join_inside(&base, &decoded)?
    } else {
        let doc = map_uri(&jail.base, &jail.kind, doc_uri).unwrap_or_else(|| "/".to_string());
        let doc_path = join_inside(&base, &doc).unwrap_or_else(|| base.clone());
        let parent = doc_path.parent().unwrap_or(base.as_path());
        if parent != base.as_path() && !parent.starts_with(&base) {
            return None;
        }
        join_inside(parent, &decoded)?
    };
    opened_file(&base, &candidate).await
}

async fn opened_file(base: &Path, candidate: &Path) -> Option<PathBuf> {
    let real = tokio::fs::canonicalize(candidate).await.ok()?;
    if real.starts_with(base) && real.is_file() {
        Some(real)
    } else {
        None
    }
}

fn map_uri(base: &FileBase, kind: &LocationKind, decoded: &str) -> Option<String> {
    match base {
        FileBase::Root(_) => Some(decoded.to_string()),
        FileBase::Alias(_) => match kind {
            LocationKind::Regex { .. } => None,
            LocationKind::Exact(_) => Some("/".to_string()),
            LocationKind::Prefix { path, .. } => Some(strip_prefix(path, decoded).to_string()),
        },
    }
}

fn strip_prefix<'a>(prefix: &str, path: &'a str) -> &'a str {
    if prefix == "/" {
        return path;
    }
    if path == prefix {
        return "/";
    }
    path.strip_prefix(prefix).unwrap_or("/")
}

fn join_inside(base: &Path, decoded: &str) -> Option<PathBuf> {
    if decoded.as_bytes().contains(&0) {
        return None;
    }
    let mut out = base.to_path_buf();
    for comp in decoded.split(['/', '\\']) {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." || comp.contains([':', '\0']) {
            return None;
        }
        out.push(comp);
    }
    Some(out)
}

fn percent_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_digit(bytes[index + 1])?;
            let lo = hex_digit(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_digit(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

#[derive(Default)]
struct SsiStats {
    directives: usize,
    includes: usize,
    misses: usize,
}

enum SsiInclude {
    NotInclude,
    Miss,
    Hit(Vec<u8>),
}

async fn ssi_bytes(body: &[u8], edit: &BodyEdit, max_body: u64) -> (Vec<u8>, SsiStats) {
    let mut stats = SsiStats::default();
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(pos) = find_bytes(rest, b"<!--#") {
        out.extend_from_slice(&rest[..pos]);
        let after = &rest[pos + 5..];
        let Some(end) = find_bytes(after, b"-->") else {
            out.extend_from_slice(&rest[pos..]);
            return (out, stats);
        };
        stats.directives += 1;
        match ssi_include(&after[..end], edit, max_body).await {
            SsiInclude::Hit(bytes) => {
                stats.includes += 1;
                out.extend_from_slice(&bytes);
            }
            SsiInclude::Miss => stats.misses += 1,
            SsiInclude::NotInclude => {}
        };
        rest = &after[end + 3..];
    }
    out.extend_from_slice(rest);
    (out, stats)
}

async fn ssi_include(inner: &[u8], edit: &BodyEdit, max_body: u64) -> SsiInclude {
    let Some(text) = std::str::from_utf8(inner).ok().map(str::trim) else {
        return SsiInclude::NotInclude;
    };
    let Some(cmd) = text.split_whitespace().next() else {
        return SsiInclude::NotInclude;
    };
    if cmd != "include" {
        return SsiInclude::NotInclude;
    }
    let rest = text[cmd.len()..].trim();
    let Some((spec, virtual_path)) = (if let Some(value) = ssi_attr(rest, "file") {
        Some((value, false))
    } else {
        ssi_attr(rest, "virtual").map(|value| (value, true))
    }) else {
        return SsiInclude::Miss;
    };
    let Some(jail) = edit.jail.as_ref() else {
        return SsiInclude::Miss;
    };
    let path = if virtual_path {
        if !spec.starts_with('/') {
            return SsiInclude::Miss;
        }
        match locate_uri(jail, &spec).await {
            Some(path) => path,
            None => return SsiInclude::Miss,
        }
    } else {
        match locate_ssi_file(jail, &edit.doc_uri, &spec).await {
            Some(path) => path,
            None => return SsiInclude::Miss,
        }
    };
    match read_capped(&path, max_body).await {
        Some(bytes) => SsiInclude::Hit(bytes),
        None => SsiInclude::Miss,
    }
}

fn ssi_attr(rest: &str, name: &str) -> Option<String> {
    let key = name.as_bytes();
    let bytes = rest.as_bytes();
    let mut index = 0;
    while index + key.len() < bytes.len() {
        let boundary = index == 0 || bytes[index - 1].is_ascii_whitespace();
        if boundary
            && rest[index..].starts_with(name)
            && bytes.get(index + key.len()) == Some(&b'=')
        {
            return attr_value(&rest[index + key.len() + 1..]);
        }
        index += 1;
    }
    None
}

fn attr_value(rest: &str) -> Option<String> {
    let rest = rest.trim_start();
    let quote = rest.as_bytes().first().copied()?;
    if quote == b'"' || quote == b'\'' {
        let body = &rest[1..];
        let end = body.find(quote as char)?;
        return Some(body[..end].to_string());
    }
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        Some(rest[..end].to_string())
    }
}

enum GluePhase {
    Prefix,
    Inner,
    Suffix,
    Done,
}

struct Glue {
    prefix: Bytes,
    suffix: Bytes,
    inner: RespBody,
    phase: GluePhase,
}

impl Body for Glue {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            match this.phase {
                GluePhase::Prefix => {
                    if this.prefix.is_empty() {
                        this.phase = GluePhase::Inner;
                        continue;
                    }
                    let data = std::mem::take(&mut this.prefix);
                    this.phase = GluePhase::Inner;
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                GluePhase::Inner => match Pin::new(&mut this.inner).poll_frame(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                    Poll::Ready(None) => this.phase = GluePhase::Suffix,
                    Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                        Ok(data) if data.is_empty() => continue,
                        Ok(data) => return Poll::Ready(Some(Ok(Frame::data(data)))),
                        Err(_) => continue,
                    },
                },
                GluePhase::Suffix => {
                    if this.suffix.is_empty() {
                        this.phase = GluePhase::Done;
                        return Poll::Ready(None);
                    }
                    let data = std::mem::take(&mut this.suffix);
                    this.phase = GluePhase::Done;
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                GluePhase::Done => return Poll::Ready(None),
            }
        }
    }
}

fn apply_add_headers(response: &mut Response<RespBody>, headers: &[AddHeader]) {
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

struct GzipChoice {
    compress: bool,
    vary: bool,
    reason: &'static str,
}

fn maybe_gzip(response: Response<RespBody>, meta: &OutMeta<'_>, gzip: &Gzip) -> Response<RespBody> {
    let original_len = content_length(response.headers());
    let choice = gzip_choice(response.headers(), meta, gzip);
    let mut span = trace::start_child("http.gzip", trace::SpanKind::Internal);
    if span.is_recording() {
        span.set_bool("gzip.enabled", gzip.on);
        span.set_i64("gzip.level", i64::from(gzip.level));
        span.set_str(
            "gzip.choice",
            if choice.compress { "compress" } else { "skip" },
        );
        span.set_str("gzip.reason", choice.reason);
        span.set_bool("gzip.vary", choice.vary);
        if let Some(len) = original_len {
            span.set_i64("gzip.original_len", i64::try_from(len).unwrap_or(i64::MAX));
        }
    }
    if !choice.compress && !choice.vary {
        span.set_bool("gzip.body_wrapped", false);
        span.finish_with("complete");
        return response;
    }
    let (mut parts, body) = response.into_parts();
    if choice.vary {
        add_vary(&mut parts.headers);
    }
    if !choice.compress {
        span.set_bool("gzip.body_wrapped", false);
        span.finish_with("complete");
        return Response::from_parts(parts, body);
    }
    parts
        .headers
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.remove(header::CONTENT_LENGTH);
    if *meta.method == Method::HEAD {
        span.set_bool("gzip.body_wrapped", false);
        span.finish_with("complete");
        return Response::from_parts(parts, body);
    }
    if span.is_recording() {
        span.set_bool("gzip.body_wrapped", true);
        let encoded = EncodeGzip::new_traced(body, gzip.level, span).boxed();
        Response::from_parts(parts, encoded)
    } else {
        let encoded = EncodeGzip::new(body, gzip.level).boxed();
        Response::from_parts(parts, encoded)
    }
}

fn gzip_choice(headers: &HeaderMap, meta: &OutMeta<'_>, gzip: &Gzip) -> GzipChoice {
    let skip = |reason: &'static str| -> GzipChoice {
        GzipChoice {
            compress: false,
            vary: false,
            reason,
        }
    };
    if !gzip.on {
        return skip("disabled");
    }
    if meta.headers.contains_key(header::RANGE) {
        return skip("range");
    }
    if meta.proxied && !gzip.proxied_any {
        return skip("proxied");
    }
    if !version_ok(meta.version, gzip.http_version) {
        return skip("http_version");
    }
    if encoded(headers) {
        return skip("already_encoded");
    }
    if gzip_disabled(&gzip.disable, meta.headers) {
        return skip("user_agent");
    }
    let Some(kind) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return skip("no_content_type");
    };
    if !type_matches(kind, &gzip.types) {
        return skip("content_type");
    }
    let Some(len) = content_length(headers) else {
        return skip("no_content_length");
    };
    if len < gzip.min_length {
        return skip("too_short");
    }
    let compress = accepts_gzip(meta.headers);
    GzipChoice {
        compress,
        vary: gzip.vary,
        reason: if compress { "accepted" } else { "not_accepted" },
    }
}

fn version_ok(version: Version, min_http: u8) -> bool {
    if min_http <= 10 {
        matches!(
            version,
            Version::HTTP_10 | Version::HTTP_11 | Version::HTTP_2 | Version::HTTP_3
        )
    } else {
        matches!(
            version,
            Version::HTTP_11 | Version::HTTP_2 | Version::HTTP_3
        )
    }
}

fn encoded(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_ENCODING).is_some_and(|value| {
        value
            .to_str()
            .ok()
            .is_some_and(|text| !text.trim().is_empty() && !text.eq_ignore_ascii_case("identity"))
    })
}

fn gzip_disabled(patterns: &[regex::Regex], headers: &HeaderMap) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    patterns.iter().any(|pattern| pattern.is_match(agent))
}

fn type_matches(header_value: &str, types: &[String]) -> bool {
    let base = header_value.split(';').next().unwrap_or("").trim();
    types.iter().any(|item| item.eq_ignore_ascii_case(base))
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    let value = headers.get(header::CONTENT_LENGTH)?;
    value.to_str().ok()?.parse().ok()
}

pub(crate) fn accepts_gzip(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(header::ACCEPT_ENCODING) else {
        return false;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    for part in text.split(',') {
        let mut pieces = part.split(';');
        let name = pieces.next().unwrap_or("").trim();
        if !name.eq_ignore_ascii_case("gzip") {
            continue;
        }
        let mut quality_zero = false;
        for param in pieces {
            if let Some(quality) = param.trim().strip_prefix("q=").or_else(|| {
                let trimmed = param.trim();
                trimmed
                    .get(..2)
                    .filter(|prefix| prefix.eq_ignore_ascii_case("q="))
                    .map(|_| &trimmed[2..])
            }) {
                quality_zero = q_is_zero(quality);
            }
        }
        if !quality_zero {
            return true;
        }
    }
    false
}

fn q_is_zero(quality: &str) -> bool {
    let quality = quality.trim();
    if quality == "0" {
        return true;
    }
    let Some(rest) = quality.strip_prefix("0.") else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|ch| ch == '0')
}

pub(crate) fn add_vary(headers: &mut HeaderMap) {
    let already = headers.get_all(header::VARY).iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("accept-encoding"))
        })
    });
    if !already {
        headers.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

struct GzipTrace {
    span: trace::Span,
    bytes_in: u64,
    bytes_out: u64,
}

struct EncodeGzip {
    inner: RespBody,
    encoder: Option<GzEncoder<Vec<u8>>>,
    pending: Bytes,
    done: bool,
    trace: Option<GzipTrace>,
}

impl EncodeGzip {
    fn new(inner: RespBody, level: u32) -> Self {
        Self {
            inner,
            encoder: Some(GzEncoder::new(Vec::new(), Compression::new(level))),
            pending: Bytes::new(),
            done: false,
            trace: None,
        }
    }

    fn new_traced(inner: RespBody, level: u32, span: trace::Span) -> Self {
        let mut this = Self::new(inner, level);
        this.trace = Some(GzipTrace {
            span,
            bytes_in: 0,
            bytes_out: 0,
        });
        this
    }

    fn add_in(&mut self, bytes: usize) {
        if let Some(trace) = self.trace.as_mut() {
            trace.bytes_in = trace
                .bytes_in
                .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        }
    }

    fn add_out(&mut self, bytes: usize) {
        if let Some(trace) = self.trace.as_mut() {
            trace.bytes_out = trace
                .bytes_out
                .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        }
    }

    fn finish_trace(&mut self, outcome: &'static str, error: Option<&'static str>) {
        let Some(mut trace) = self.trace.take() else {
            return;
        };
        if trace.span.is_recording() {
            trace.span.set_i64(
                "gzip.bytes_in",
                i64::try_from(trace.bytes_in).unwrap_or(i64::MAX),
            );
            trace.span.set_i64(
                "gzip.bytes_out",
                i64::try_from(trace.bytes_out).unwrap_or(i64::MAX),
            );
            if let Some(kind) = error {
                trace.span.record_error(kind);
            }
        }
        trace.span.finish_with(outcome);
    }
}

impl Drop for EncodeGzip {
    fn drop(&mut self) {
        if self.trace.is_some() {
            let outcome = if self.done { "complete" } else { "aborted" };
            self.finish_trace(outcome, None);
        }
    }
}

impl Body for EncodeGzip {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if !this.pending.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(std::mem::take(&mut this.pending)))));
        }
        if this.done {
            this.finish_trace("complete", None);
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => {
                    this.finish_trace("error", Some("body_read"));
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    let data = match frame.into_data() {
                        Ok(data) => data,
                        Err(_) => continue,
                    };
                    if data.is_empty() {
                        continue;
                    }
                    this.add_in(data.len());
                    let step = match this.encoder.as_mut() {
                        Some(encoder) => match encoder.write_all(&data) {
                            Ok(()) => Ok(encoder.get_mut().split_off(0)),
                            Err(err) => Err(("gzip_write", err)),
                        },
                        None => Err(("gzip_state", io::Error::other("gzip"))),
                    };
                    let produced = match step {
                        Ok(produced) => produced,
                        Err((kind, err)) => {
                            this.finish_trace("error", Some(kind));
                            return Poll::Ready(Some(Err(err)));
                        }
                    };
                    if produced.is_empty() {
                        continue;
                    }
                    this.add_out(produced.len());
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(produced)))));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    let Some(encoder) = this.encoder.take() else {
                        this.finish_trace("complete", None);
                        return Poll::Ready(None);
                    };
                    return match encoder.finish() {
                        Ok(buf) if buf.is_empty() => {
                            this.finish_trace("complete", None);
                            Poll::Ready(None)
                        }
                        Ok(buf) => {
                            this.add_out(buf.len());
                            Poll::Ready(Some(Ok(Frame::data(Bytes::from(buf)))))
                        }
                        Err(err) => {
                            this.finish_trace("error", Some("gzip_finish"));
                            Poll::Ready(Some(Err(err)))
                        }
                    };
                }
            }
        }
    }
}

struct Rated {
    inner: RespBody,
    rate: u64,
    free: u64,
    pending: Bytes,
    held: Option<Bytes>,
    sleep: Option<Pin<Box<Sleep>>>,
    done: bool,
}

impl Rated {
    fn new(inner: RespBody, rate: u64, free: u64) -> Self {
        Self {
            inner,
            rate,
            free,
            pending: Bytes::new(),
            held: None,
            sleep: None,
            done: false,
        }
    }

    fn delay_for(&mut self, len: u64) -> Duration {
        if self.rate == 0 || len == 0 {
            return Duration::ZERO;
        }
        let limited = if self.free >= len {
            self.free -= len;
            0
        } else {
            let limited = len - self.free;
            self.free = 0;
            limited
        };
        if limited == 0 {
            Duration::ZERO
        } else {
            Duration::from_nanos(limited.saturating_mul(1_000_000_000) / self.rate)
        }
    }
}

impl Body for Rated {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(sleep) = this.sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.sleep = None;
        }
        if let Some(chunk) = this.held.take() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if this.pending.is_empty() && !this.done {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(None) => this.done = true,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => this.pending = data,
                    Err(_) => this.done = true,
                },
            }
        }
        if this.pending.is_empty() {
            return Poll::Ready(None);
        }
        let size = RATE_CHUNK.min(this.pending.len());
        let chunk = this.pending.split_to(size);
        let delay = this.delay_for(chunk.len() as u64);
        if delay.is_zero() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        this.held = Some(chunk);
        let sleep = sleep(delay);
        this.sleep = Some(Box::pin(sleep));
        if let Some(sleep) = this.sleep.as_mut() {
            let _ = sleep.as_mut().poll(cx);
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::body::{Body, Frame};
    use hyper::header::{self, HeaderMap};
    use hyper::{Method, Response, Version};

    use super::*;
    use crate::config::Reply;
    use crate::http::RespBody;

    #[test]
    fn single_range_and_unsatisfiable() {
        assert!(matches!(
            classify_range(Some("bytes=0-3"), 10, 1),
            Ranges::One { start: 0, end: 3 }
        ));
        assert!(matches!(
            classify_range(Some("bytes=8-"), 10, 1),
            Ranges::One { start: 8, end: 9 }
        ));
        assert!(matches!(
            classify_range(Some("bytes=-3"), 10, 1),
            Ranges::One { start: 7, end: 9 }
        ));
        assert!(matches!(
            classify_range(Some("bytes=10-20"), 10, 1),
            Ranges::Unsatisfiable { len: 10 }
        ));
        assert!(matches!(
            classify_range(Some("bytes=0-1,2-3"), 10, 1),
            Ranges::Ignore
        ));
        assert!(matches!(
            classify_range(Some("bytes=0-1"), 10, 0),
            Ranges::Ignore
        ));
        assert!(matches!(classify_range(None, 10, 1), Ranges::Absent));
    }

    fn edited(search: &str, replacement: &str, once: bool, types: &[&str]) -> Reply {
        let mut reply = Reply::default();
        reply.body.sub_search = Some(search.to_string());
        reply.body.sub_replacement = crate::vars::Template::literal(replacement);
        reply.body.sub_once = once;
        reply.body.sub_types = types.iter().map(|item| (*item).to_string()).collect();
        reply
    }

    fn page(body: &[u8], content_type: &str) -> Response<RespBody> {
        let mut response = Response::new(
            Full::new(Bytes::from(body.to_vec()))
                .map_err(|err| match err {})
                .boxed(),
        );
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_str(content_type).unwrap(),
        );
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            header::HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    fn meta(headers: &HeaderMap) -> OutMeta<'_> {
        OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers,
            proxied: false,
        }
    }

    async fn rendered(
        response: Response<RespBody>,
        reply: &Reply,
        max_body: u64,
    ) -> Response<RespBody> {
        let headers = response.headers().clone();
        polish(response, &meta(&headers), reply, max_body).await
    }

    #[tokio::test]
    async fn sub_filter_once_leaves_the_second_match() {
        let reply = edited("foo", "BAR", true, &["text/html"]);
        let response = rendered(page(b"foo foo", "text/html"), &reply, 1024).await;
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), b"BAR foo");
    }

    #[tokio::test]
    async fn sub_filter_off_replaces_every_non_overlapping_match() {
        let reply = edited("foo", "BAR", false, &["text/html"]);
        let response = rendered(page(b"foo foo", "text/html"), &reply, 1024).await;
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), b"BAR BAR");
    }

    #[tokio::test]
    async fn text_html_matches_when_the_type_list_names_something_else() {
        let reply = edited("foo", "BAR", true, &["text/plain"]);
        let html = rendered(page(b"foo", "text/html"), &reply, 1024).await;
        let html = html.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(html.as_ref(), b"BAR");
        let css = rendered(page(b"foo", "text/css"), &reply, 1024).await;
        let css = css.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(css.as_ref(), b"foo");
    }

    #[tokio::test]
    async fn replacement_crlf_stays_in_the_body() {
        let reply = edited("Z", "a\r\nX-Injected: 1", true, &["text/html"]);
        let response = rendered(page(b"Z", "text/html"), &reply, 1024).await;
        assert!(response.headers().get("x-injected").is_none());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), b"a\r\nX-Injected: 1");
    }

    #[tokio::test]
    async fn charset_utf8_sets_the_parameter_on_text() {
        let mut reply = Reply::default();
        reply.body.charset_utf8 = true;
        let plain = rendered(page(b"hi", "text/plain"), &reply, 1024).await;
        let value = plain
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(value, "text/plain; charset=utf-8");
        let already = rendered(page(b"hi", "text/html; charset=koi8-r"), &reply, 1024).await;
        let value = already
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(value, "text/html; charset=koi8-r");
        let binary = rendered(page(b"hi", "application/octet-stream"), &reply, 1024).await;
        let value = binary
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(value, "application/octet-stream");
    }

    #[tokio::test]
    async fn body_over_the_limit_is_not_buffered() {
        let hits = Arc::new(AtomicUsize::new(0));
        let probe = Probe {
            hits: Arc::clone(&hits),
            chunk: Some(Bytes::from_static(b"foo foo")),
        };
        let mut response = Response::new(probe.boxed());
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("text/html"),
        );
        response.headers_mut().insert(
            header::CONTENT_LENGTH,
            header::HeaderValue::from_static("9000"),
        );
        let reply = edited("foo", "BAR", true, &["text/html"]);
        let headers = response.headers().clone();
        let response = polish(response, &meta(&headers), &reply, 1024).await;
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), b"foo foo");
    }

    struct Probe {
        hits: Arc<AtomicUsize>,
        chunk: Option<Bytes>,
    }

    impl Body for Probe {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            this.hits.fetch_add(1, Ordering::SeqCst);
            match this.chunk.take() {
                Some(data) => std::task::Poll::Ready(Some(Ok(Frame::data(data)))),
                None => std::task::Poll::Ready(None),
            }
        }
    }

    fn slash(path: &std::path::Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    fn load_location(
        dir: &std::path::Path,
        directive: &str,
    ) -> Result<crate::config::Config, crate::config::ConfigError> {
        let www = dir.join("www");
        std::fs::create_dir_all(&www).unwrap();
        let root = slash(&www);
        let conf = format!(
            "events {{ worker_connections 8; }}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\nlocation / {{\n{directive}\n}}\n}}\n}}\n"
        );
        let path = dir.join("nginx.conf");
        std::fs::write(&path, conf).unwrap();
        crate::config::load(&path)
    }

    #[test]
    fn charset_koi8r_and_other_body_directives_do_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("charset koi8-r;", "charset"),
            ("source_charset utf-8;", "source_charset"),
            ("charset_map koi8-r utf-8;", "charset_map"),
            ("ssi_types text/html;", "ssi_types"),
            ("sub_filter_last_modified on;", "sub_filter_last_modified"),
            ("sub_filter a $nope;", "$nope"),
            ("add_before_body http://127.0.0.1/a;", "локальный URI"),
            ("add_before_body $uri;", "ещё не принимается"),
        ];
        for (directive, needle) in cases {
            let err = load_location(dir.path(), directive)
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{directive} -> {err}");
            assert!(
                err.contains("ещё не принимается") || err.contains("локальный URI"),
                "{directive} -> {err}"
            );
        }
    }

    #[test]
    fn add_before_body_cannot_read_outside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret.txt"), b"SECRET").unwrap();
        for directive in [
            "add_before_body /../secret.txt;",
            "add_before_body /%2e%2e/secret.txt;",
        ] {
            let err = load_location(dir.path(), directive)
                .unwrap_err()
                .to_string();
            assert!(err.contains("add_before_body"), "{err}");
            assert!(err.contains("путь вне каталога"), "{err}");
            assert!(!err.contains("SECRET"), "{err}");
        }
    }

    #[tokio::test]
    async fn body_filters_on_a_live_server() {
        let dir = tempfile::tempdir().unwrap();
        let www = dir.path().join("www");
        for name in ["once", "all", "big", "add", "miss", "ssi", "var"] {
            std::fs::create_dir_all(www.join(name)).unwrap();
        }
        std::fs::write(www.join("once/page.html"), b"foo foo").unwrap();
        std::fs::write(www.join("all/page.html"), b"foo foo").unwrap();
        let mut big = b"foo foo".to_vec();
        big.extend(std::iter::repeat_n(b'x', 5000));
        std::fs::write(www.join("big/page.html"), &big).unwrap();
        std::fs::write(www.join("add/page.html"), b"PAGE").unwrap();
        std::fs::write(www.join("add/head.txt"), b"HEAD").unwrap();
        std::fs::write(www.join("add/tail.txt"), b"TAIL").unwrap();
        std::fs::write(www.join("miss/page.html"), b"PAGE").unwrap();
        std::fs::write(www.join("ssi/piece.html"), b"PIECE").unwrap();
        std::fs::write(dir.path().join("secret.txt"), b"SECRET").unwrap();
        let marker = dir.path().join("ran.txt");
        let page = format!(
            "S<!--# include file=\"piece.html\" --><!--# include file=\"../secret.txt\" --><!--# include file=\"%2e%2e/secret.txt\" --><!--# include virtual=\"/ssi/piece.html\" --><!--# include virtual=\"/%2e%2e/secret.txt\" --><!--# exec cmd=\"cmd /c echo pwned> {}\" --><!--# echo var=\"LEAK\" -->E",
            slash(&marker)
        );
        assert!(page.len() < 4096, "{}", page.len());
        std::fs::write(www.join("ssi/page.html"), &page).unwrap();
        std::fs::write(www.join("var/page.html"), b"foo foo").unwrap();
        let root = slash(&www);
        let conf = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4096;\ncharset utf-8;\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\nlocation /once/ {{ sub_filter foo BAR; sub_filter_once on; sub_filter_last_modified off; }}\nlocation /all/ {{ sub_filter foo BAR; sub_filter_once off; }}\nlocation /big/ {{ sub_filter foo BAR; }}\nlocation /add/ {{ add_before_body /add/head.txt; add_after_body /add/tail.txt; }}\nlocation /miss/ {{ add_before_body /miss/nope.txt; }}\nlocation /ssi/ {{ ssi on; }}\nlocation /var/ {{ sub_filter foo $uri; }}\n}}\n}}\n"
        );
        let conf_path = dir.path().join("nginx.conf");
        std::fs::write(&conf_path, conf).unwrap();
        let config = crate::config::load(&conf_path).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        let stop = Stop(shutdown);
        let once = ask(addr, "/once/page.html").await;
        let all = ask(addr, "/all/page.html").await;
        let big = ask(addr, "/big/page.html").await;
        let added = ask(addr, "/add/page.html").await;
        let missing = ask(addr, "/miss/page.html").await;
        let ssi = ask(addr, "/ssi/page.html").await;
        let var_page = ask(addr, "/var/page.html").await;
        stop.0.cancel();
        task.await.unwrap();
        assert_eq!(part(&once), "BAR foo");
        assert_eq!(part(&all), "BAR BAR");
        assert!(part(&big).contains("foo foo"), "{big}");
        assert!(!part(&big).contains("BAR"), "{big}");
        assert_eq!(part(&added), "HEADPAGETAIL");
        assert_eq!(part(&missing), "PAGE");
        let ssi_body = part(&ssi);
        assert_eq!(ssi_body, "SPIECEPIECEE", "{ssi}");
        assert!(!ssi_body.contains("SECRET"), "{ssi}");
        assert!(!ssi_body.contains("LEAK"), "{ssi}");
        assert!(!ssi_body.contains("exec"), "{ssi}");
        assert!(!ssi_body.contains("pwned"), "{ssi}");
        assert!(!marker.exists());
        assert_eq!(part(&var_page), "/var/page.html foo");
        assert!(once.contains("charset=utf-8"), "{once}");
    }

    struct Stop(tokio_util::sync::CancellationToken);

    async fn ask(addr: std::net::SocketAddr, path: &str) -> String {
        use tokio::io::AsyncWriteExt;
        let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        socket.write_all(request.as_bytes()).await.unwrap();
        let buf = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            crate::http::read_response(&mut socket),
        )
        .await
        .unwrap()
        .unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    fn part(response: &str) -> &str {
        response
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("")
    }

    fn trace_attr<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a trace::AttributeValue> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .map(|attribute| &attribute.value)
    }

    fn trace_i64(span: &trace::SpanData, key: &str) -> Option<i64> {
        match trace_attr(span, key) {
            Some(trace::AttributeValue::Int(value)) => Some(*value),
            _ => None,
        }
    }

    fn trace_bool(span: &trace::SpanData, key: &str) -> Option<bool> {
        match trace_attr(span, key) {
            Some(trace::AttributeValue::Bool(value)) => Some(*value),
            _ => None,
        }
    }

    fn trace_str<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
        match trace_attr(span, key) {
            Some(trace::AttributeValue::Str(value)) => Some(value.as_str()),
            _ => None,
        }
    }

    fn trace_spans(capture: &trace::Capture) -> Vec<trace::SpanData> {
        capture
            .lock()
            .unwrap()
            .iter()
            .flat_map(|batch| batch.spans.iter().cloned())
            .collect()
    }

    #[tokio::test]
    async fn trace_gzip_span_follows_lazy_body_and_counts_bytes() {
        let body = b"hello gzip trace payload hello gzip trace payload".to_vec();
        let mut reply = Reply::default();
        reply.gzip.on = true;
        reply.gzip.min_length = 0;
        reply.gzip.vary = true;
        reply.gzip.level = 6;
        let mut request_headers = HeaderMap::new();
        request_headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let out_meta = OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers: &request_headers,
            proxied: false,
        };
        let response = page(&body, "text/html");
        let (root, capture) = trace::build_test_root("http.request", 501, None, true, 1_000, 16);
        let context = root.context();
        let root_id = context.span_id;
        let response = trace::in_context(context, async move {
            polish(response, &out_meta, &reply, 1024).await
        })
        .await;
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert!(
            trace_spans(&capture).is_empty(),
            "пачки не экспортируются до завершения root"
        );
        let compressed = response.into_body().collect().await.unwrap().to_bytes();
        assert!(compressed.starts_with(&[0x1f, 0x8b]));
        root.finish_with("complete");
        let spans = trace_spans(&capture);
        let gzip = spans.iter().find(|span| span.name == "http.gzip").unwrap();
        assert_eq!(gzip.parent_span_id, Some(root_id));
        assert_eq!(gzip.outcome, "complete");
        assert_eq!(trace_bool(gzip, "gzip.enabled"), Some(true));
        assert_eq!(trace_str(gzip, "gzip.choice"), Some("compress"));
        assert_eq!(trace_str(gzip, "gzip.reason"), Some("accepted"));
        assert_eq!(trace_bool(gzip, "gzip.vary"), Some(true));
        assert_eq!(trace_bool(gzip, "gzip.body_wrapped"), Some(true));
        assert_eq!(trace_i64(gzip, "gzip.level"), Some(6));
        assert_eq!(
            trace_i64(gzip, "gzip.original_len"),
            Some(body.len() as i64)
        );
        assert_eq!(trace_i64(gzip, "gzip.bytes_in"), Some(body.len() as i64));
        assert_eq!(
            trace_i64(gzip, "gzip.bytes_out"),
            Some(compressed.len() as i64)
        );
    }

    #[tokio::test]
    async fn trace_gzip_span_is_aborted_when_lazy_body_is_dropped() {
        let mut reply = Reply::default();
        reply.gzip.on = true;
        reply.gzip.min_length = 0;
        let mut request_headers = HeaderMap::new();
        request_headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let out_meta = OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers: &request_headers,
            proxied: false,
        };
        let response = page(b"body that will never be polled", "text/html");
        let (root, capture) = trace::build_test_root("http.request", 504, None, true, 1_000, 16);
        let context = root.context();
        let response = trace::in_context(context, async move {
            polish(response, &out_meta, &reply, 1024).await
        })
        .await;
        drop(response);
        root.finish_with("complete");
        let spans = trace_spans(&capture);
        let gzip = spans.iter().find(|span| span.name == "http.gzip").unwrap();
        assert_eq!(gzip.outcome, "aborted");
        assert_eq!(trace_bool(gzip, "gzip.body_wrapped"), Some(true));
        assert_eq!(trace_i64(gzip, "gzip.bytes_in"), Some(0));
        assert_eq!(trace_i64(gzip, "gzip.bytes_out"), Some(0));
    }

    #[tokio::test]
    async fn trace_gzip_span_records_skip_reason() {
        let mut reply = Reply::default();
        reply.gzip.on = true;
        reply.gzip.min_length = 0;
        reply.gzip.vary = true;
        let request_headers = HeaderMap::new();
        let out_meta = OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers: &request_headers,
            proxied: false,
        };
        let response = page(b"plain body stays as is", "text/html");
        let (root, capture) = trace::build_test_root("http.request", 505, None, true, 1_000, 16);
        let context = root.context();
        let response = trace::in_context(context, async move {
            polish(response, &out_meta, &reply, 1024).await
        })
        .await;
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), b"plain body stays as is");
        root.finish_with("complete");
        let spans = trace_spans(&capture);
        let gzip = spans.iter().find(|span| span.name == "http.gzip").unwrap();
        assert_eq!(gzip.outcome, "complete");
        assert_eq!(trace_str(gzip, "gzip.choice"), Some("skip"));
        assert_eq!(trace_str(gzip, "gzip.reason"), Some("not_accepted"));
        assert_eq!(trace_bool(gzip, "gzip.vary"), Some(true));
        assert_eq!(trace_bool(gzip, "gzip.body_wrapped"), Some(false));
        assert_eq!(trace_i64(gzip, "gzip.bytes_in"), None);
    }

    #[tokio::test]
    async fn trace_body_filter_children_record_counts_without_content() {
        let dir = tempfile::tempdir().unwrap();
        let www = dir.path().join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(www.join("head.txt"), b"HEADDATA").unwrap();
        std::fs::write(www.join("tail.txt"), b"TAILDATA").unwrap();
        std::fs::write(www.join("piece.html"), b"PIECECANARY_XYZ").unwrap();
        let config = load_location(
            dir.path(),
            "ssi on;\nadd_before_body /head.txt;\nadd_after_body /tail.txt;\nsub_filter SEARCHCANARY_XYZ REPLACECANARY_XYZ;\n",
        )
        .unwrap();
        let reply = config.sites[0].locations[0].reply.clone();
        let body =
            b"AA SEARCHCANARY_XYZ <!--# include virtual=\"/piece.html\" --><!--# include virtual=\"/missing.html\" --> ZZ"
                .to_vec();
        let response = page(&body, "text/html");
        let request_headers = HeaderMap::new();
        let out_meta = OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers: &request_headers,
            proxied: false,
        };
        let (root, capture) = trace::build_test_root("http.request", 502, None, true, 1_000, 32);
        let context = root.context();
        let root_id = context.span_id;
        let response = trace::in_context(context, async move {
            polish(response, &out_meta, &reply, 1024).await
        })
        .await;
        let out = response.into_body().collect().await.unwrap().to_bytes();
        let out_text = String::from_utf8_lossy(&out);
        assert!(out_text.starts_with("HEADDATA"), "{out_text}");
        assert!(out_text.contains("PIECECANARY_XYZ"), "{out_text}");
        assert!(out_text.contains("REPLACECANARY_XYZ"), "{out_text}");
        assert!(!out_text.contains("SEARCHCANARY_XYZ"), "{out_text}");
        assert!(!out_text.contains("missing.html"), "{out_text}");
        assert!(out_text.ends_with("TAILDATA"), "{out_text}");
        root.finish_with("complete");
        let spans = trace_spans(&capture);
        let body_filter = spans
            .iter()
            .find(|span| span.name == "http.body_filter")
            .unwrap();
        assert_eq!(body_filter.parent_span_id, Some(root_id));
        assert_eq!(body_filter.outcome, "complete");
        assert_eq!(trace_bool(body_filter, "want_sub"), Some(true));
        assert_eq!(trace_bool(body_filter, "want_ssi"), Some(true));
        assert_eq!(trace_bool(body_filter, "want_add"), Some(true));
        assert_eq!(trace_bool(body_filter, "want_charset"), Some(false));
        assert_eq!(trace_bool(body_filter, "scan_sub"), Some(true));
        assert_eq!(trace_bool(body_filter, "scan_ssi"), Some(true));
        assert_eq!(trace_bool(body_filter, "head"), Some(false));
        assert_eq!(trace_bool(body_filter, "buffered"), Some(true));
        assert_eq!(
            trace_i64(body_filter, "body_len_in"),
            Some(body.len() as i64)
        );
        assert_eq!(
            trace_i64(body_filter, "body_len_out"),
            Some(out.len() as i64)
        );
        let children: Vec<&trace::SpanData> = spans
            .iter()
            .filter(|span| span.name.starts_with("body."))
            .collect();
        assert_eq!(children.len(), 4);
        for child in &children {
            assert_eq!(child.parent_span_id, Some(body_filter.span_id));
            assert_eq!(child.outcome, "complete");
        }
        let sub = spans
            .iter()
            .find(|span| span.name == "body.sub_filter")
            .unwrap();
        assert_eq!(trace_i64(sub, "occurrences"), Some(1));
        assert_eq!(trace_i64(sub, "replacements"), Some(1));
        assert_eq!(trace_bool(sub, "once"), Some(true));
        assert!(trace_i64(sub, "bytes_out").unwrap() > trace_i64(sub, "bytes_in").unwrap());
        let ssi = spans.iter().find(|span| span.name == "body.ssi").unwrap();
        assert_eq!(trace_i64(ssi, "directives"), Some(2));
        assert_eq!(trace_i64(ssi, "includes"), Some(1));
        assert_eq!(trace_i64(ssi, "misses"), Some(1));
        assert_eq!(trace_i64(ssi, "bytes_in"), Some(body.len() as i64));
        let inserts: Vec<&trace::SpanData> = spans
            .iter()
            .filter(|span| span.name == "body.insert_file")
            .collect();
        assert_eq!(inserts.len(), 2);
        let prefix = inserts
            .iter()
            .find(|span| trace_str(span, "side") == Some("prefix"))
            .unwrap();
        assert_eq!(trace_bool(prefix, "found"), Some(true));
        assert_eq!(trace_i64(prefix, "bytes"), Some(8));
        let suffix = inserts
            .iter()
            .find(|span| trace_str(span, "side") == Some("suffix"))
            .unwrap();
        assert_eq!(trace_bool(suffix, "found"), Some(true));
        assert_eq!(trace_i64(suffix, "bytes"), Some(8));
        let dumped = format!("{spans:?}");
        for needle in [
            "SEARCHCANARY_XYZ",
            "REPLACECANARY_XYZ",
            "PIECECANARY_XYZ",
            "head.txt",
            "tail.txt",
            "piece.html",
            "missing.html",
        ] {
            assert!(
                !dumped.contains(needle),
                "атрибуты спанов утекли {needle}: {dumped}"
            );
        }
        assert!(!dumped.contains(&slash(&www)), "{dumped}");
    }

    #[tokio::test]
    async fn trace_insert_file_records_miss() {
        let dir = tempfile::tempdir().unwrap();
        let config = load_location(dir.path(), "add_before_body /missing.txt;\n").unwrap();
        let reply = config.sites[0].locations[0].reply.clone();
        let body = b"PAGE".to_vec();
        let response = page(&body, "text/html");
        let request_headers = HeaderMap::new();
        let out_meta = OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers: &request_headers,
            proxied: false,
        };
        let (root, capture) = trace::build_test_root("http.request", 506, None, true, 1_000, 16);
        let context = root.context();
        let response = trace::in_context(context, async move {
            polish(response, &out_meta, &reply, 1024).await
        })
        .await;
        let out = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(out.as_ref(), b"PAGE");
        root.finish_with("complete");
        let spans = trace_spans(&capture);
        let body_filter = spans
            .iter()
            .find(|span| span.name == "http.body_filter")
            .unwrap();
        assert_eq!(body_filter.outcome, "complete");
        assert_eq!(trace_bool(body_filter, "want_add"), Some(true));
        assert_eq!(trace_bool(body_filter, "scan_sub"), Some(false));
        assert_eq!(
            trace_i64(body_filter, "body_len_in"),
            Some(body.len() as i64)
        );
        assert_eq!(
            trace_i64(body_filter, "body_len_out"),
            Some(body.len() as i64)
        );
        let insert = spans
            .iter()
            .find(|span| span.name == "body.insert_file")
            .unwrap();
        assert_eq!(insert.parent_span_id, Some(body_filter.span_id));
        assert_eq!(insert.outcome, "complete");
        assert_eq!(trace_str(insert, "side"), Some("prefix"));
        assert_eq!(trace_bool(insert, "found"), Some(false));
        assert_eq!(trace_i64(insert, "bytes"), Some(0));
    }

    #[tokio::test]
    async fn trace_body_filter_records_fail_open_collect_error() {
        struct FailBody;

        impl Body for FailBody {
            type Data = Bytes;
            type Error = std::io::Error;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                std::task::Poll::Ready(Some(Err(std::io::Error::other("CANARY_BODY_ERROR"))))
            }
        }

        let mut response = Response::new(FailBody.boxed());
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
        let reply = edited("foo", "BAR", true, &["text/html"]);
        let request_headers = HeaderMap::new();
        let out_meta = OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers: &request_headers,
            proxied: false,
        };
        let (root, capture) = trace::build_test_root("http.request", 503, None, true, 1_000, 16);
        let context = root.context();
        let response = trace::in_context(context, async move {
            polish(response, &out_meta, &reply, 1024).await
        })
        .await;
        assert_eq!(response.status(), hyper::StatusCode::OK);
        let out = response.into_body().collect().await.unwrap().to_bytes();
        assert!(out.is_empty());
        root.finish_with("complete");
        let spans = trace_spans(&capture);
        let body_filter = spans
            .iter()
            .find(|span| span.name == "http.body_filter")
            .unwrap();
        assert_eq!(body_filter.outcome, "error");
        assert_eq!(trace_bool(body_filter, "error"), Some(true));
        assert_eq!(trace_str(body_filter, "error.kind"), Some("body_collect"));
        assert_eq!(trace_i64(body_filter, "body_len_out"), Some(0));
        assert!(spans.iter().all(|span| span.name != "body.sub_filter"));
        let dumped = format!("{spans:?}");
        assert!(!dumped.contains("CANARY_BODY_ERROR"), "{dumped}");
    }

    #[tokio::test]
    async fn trace_body_filter_records_charset_only_span() {
        let mut reply = Reply::default();
        reply.body.charset_utf8 = true;
        let body = b"hi".to_vec();
        let response = page(&body, "text/plain");
        let request_headers = HeaderMap::new();
        let out_meta = OutMeta {
            method: &Method::GET,
            version: Version::HTTP_11,
            headers: &request_headers,
            proxied: false,
        };
        let (root, capture) = trace::build_test_root("http.request", 507, None, true, 1_000, 16);
        let context = root.context();
        let root_id = context.span_id;
        let response = trace::in_context(context, async move {
            polish(response, &out_meta, &reply, 1024).await
        })
        .await;
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        let out = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(out.as_ref(), b"hi");
        root.finish_with("complete");
        let spans = trace_spans(&capture);
        let body_filter = spans
            .iter()
            .find(|span| span.name == "http.body_filter")
            .unwrap();
        assert_eq!(body_filter.parent_span_id, Some(root_id));
        assert_eq!(body_filter.outcome, "complete");
        assert_eq!(trace_bool(body_filter, "want_charset"), Some(true));
        assert_eq!(trace_bool(body_filter, "want_sub"), Some(false));
        assert_eq!(trace_bool(body_filter, "want_ssi"), Some(false));
        assert_eq!(trace_bool(body_filter, "want_add"), Some(false));
        assert_eq!(trace_bool(body_filter, "scan_sub"), Some(false));
        assert_eq!(trace_bool(body_filter, "scan_ssi"), Some(false));
        assert_eq!(trace_bool(body_filter, "buffered"), Some(false));
        assert_eq!(trace_i64(body_filter, "body_len_in"), Some(2));
        assert_eq!(trace_i64(body_filter, "body_len_out"), Some(2));
        assert!(spans.iter().all(|span| !span.name.starts_with("body.")));
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn gunzip_reply() -> Reply {
        let mut reply = Reply::default();
        reply.gzip.gunzip = true;
        reply
    }

    fn encoded_page(status: StatusCode, body: &[u8]) -> Response<RespBody> {
        let mut response = page(body, "text/plain; charset=utf-8");
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        headers.insert(header::ETAG, HeaderValue::from_static("\"strong\""));
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        headers.insert("content-md5", HeaderValue::from_static("deadbeef"));
        response
    }

    struct ChunkedBody {
        chunks: std::collections::VecDeque<Bytes>,
        fail_at: Option<usize>,
        delivered: usize,
    }

    impl ChunkedBody {
        fn new(chunks: Vec<Bytes>) -> Self {
            Self {
                chunks: chunks.into(),
                fail_at: None,
                delivered: 0,
            }
        }

        fn failing(chunks: Vec<Bytes>, fail_at: usize) -> Self {
            Self {
                chunks: chunks.into(),
                fail_at: Some(fail_at),
                delivered: 0,
            }
        }
    }

    impl Body for ChunkedBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            if this.fail_at.is_some_and(|at| this.delivered >= at) {
                this.fail_at = None;
                return Poll::Ready(Some(Err(std::io::Error::other("boom"))));
            }
            match this.chunks.pop_front() {
                Some(data) => {
                    this.delivered += 1;
                    Poll::Ready(Some(Ok(Frame::data(data))))
                }
                None => Poll::Ready(None),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_gunzip(
        reply: &Reply,
        method: Method,
        version: Version,
        request_headers: HeaderMap,
        proxied: bool,
        status: StatusCode,
        compressed: &[u8],
        max_body: u64,
    ) -> (StatusCode, HeaderMap, Bytes) {
        let response = encoded_page(status, compressed);
        let out_meta = OutMeta {
            method: &method,
            version,
            headers: &request_headers,
            proxied,
        };
        let response = polish(response, &out_meta, reply, max_body).await;
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        (parts.status, parts.headers, bytes)
    }

    #[allow(clippy::too_many_arguments)]
    async fn expect_gunzip(
        reply: &Reply,
        method: Method,
        version: Version,
        request_headers: HeaderMap,
        proxied: bool,
        compressed: &[u8],
        plain: &[u8],
        decoded: bool,
    ) {
        let (status, headers, body) = run_gunzip(
            reply,
            method,
            version,
            request_headers,
            proxied,
            StatusCode::OK,
            compressed,
            4096,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{headers:?}");
        let want_len = if decoded {
            plain.len()
        } else {
            compressed.len()
        }
        .to_string();
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(want_len.as_str()),
            "{headers:?}"
        );
        if decoded {
            assert!(
                headers.get(header::CONTENT_ENCODING).is_none(),
                "{headers:?}"
            );
            assert_eq!(body.as_ref(), plain);
        } else {
            assert_eq!(
                headers
                    .get(header::CONTENT_ENCODING)
                    .and_then(|value| value.to_str().ok()),
                Some("gzip"),
                "{headers:?}"
            );
            assert_eq!(body.as_ref(), compressed);
        }
    }

    #[test]
    fn expires_header_math_matches_nginx() {
        let now = 1_700_000_000;
        assert_eq!(http_date(now), "Tue, 14 Nov 2023 22:13:20 GMT");
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(-10), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(HTTP_DATE_MAX), "Fri, 31 Dec 9999 23:59:59 GMT");
        assert_eq!(parse_http_date("Tue, 14 Nov 2023 22:13:20 GMT"), Some(now));
        assert_eq!(
            parse_http_date("Tuesday, 14-Nov-23 22:13:20 GMT"),
            Some(now)
        );
        assert_eq!(parse_http_date("Tue Nov 14 22:13:20 2023"), Some(now));
        assert_eq!(parse_http_date("Tue, 31 Feb 2023 22:13:20 GMT"), None);
        assert_eq!(parse_http_date("not a date"), None);

        assert_eq!(
            expires_headers(Expires::Epoch, now, None, 0),
            Some((EXPIRES_EPOCH.to_string(), "no-cache".to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Max, now, None, 0),
            Some((EXPIRES_MAX.to_string(), MAX_AGE_TEN_YEARS.to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Access(3_600), now, None, 0),
            Some((
                "Tue, 14 Nov 2023 23:13:20 GMT".to_string(),
                "max-age=3600".to_string()
            ))
        );
        assert_eq!(
            expires_headers(Expires::Access(-3_600), now, None, 0),
            Some((
                "Tue, 14 Nov 2023 21:13:20 GMT".to_string(),
                "no-cache".to_string()
            ))
        );
        assert_eq!(
            expires_headers(Expires::Access(0), now, None, 0),
            Some((http_date(now), "max-age=0".to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Modified(0), now, Some(now - 10_000), 0),
            Some((http_date(now), "max-age=0".to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Modified(86_400), now, Some(now - 3_600), 0),
            Some((http_date(now + 82_800), "max-age=82800".to_string()))
        );
        // nginx: без Last-Modified modified считается от текущего времени.
        assert_eq!(
            expires_headers(Expires::Modified(86_400), now, None, 0),
            Some((http_date(now + 86_400), "max-age=86400".to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Modified(3_600), now, Some(now - 7_200), 0),
            Some((http_date(now - 3_600), "no-cache".to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Daily(55_800), now, None, 3_600),
            Some((http_date(now + 52_200), "max-age=52200".to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Daily(0), now, None, 0),
            Some((http_date(now + 86_400), "max-age=86400".to_string()))
        );
        assert_eq!(
            expires_headers(Expires::Daily(86_400), now, None, 1),
            Some((http_date(now + 86_399), "max-age=86399".to_string()))
        );
        assert_eq!(expires_headers(Expires::Off, now, None, 0), None);
    }

    #[tokio::test]
    async fn expires_uses_safe_statuses_and_replaces_existing_headers() {
        let cache_values = |response: &Response<RespBody>| -> Vec<String> {
            response
                .headers()
                .get_all(header::CACHE_CONTROL)
                .iter()
                .map(|value| value.to_str().unwrap().to_string())
                .collect()
        };
        for status in [200u16, 201, 204, 206, 301, 302, 303, 304, 307, 308] {
            let mut response = Response::new(full_body(Vec::new()));
            *response.status_mut() = StatusCode::from_u16(status).unwrap();
            response
                .headers_mut()
                .insert(header::EXPIRES, HeaderValue::from_static("old"));
            response
                .headers_mut()
                .append(header::CACHE_CONTROL, HeaderValue::from_static("public"));
            response.headers_mut().append(
                header::CACHE_CONTROL,
                HeaderValue::from_static("max-age=99"),
            );
            let response = apply_expires(response, Expires::Max);
            let expires: Vec<&str> = response
                .headers()
                .get_all(header::EXPIRES)
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(expires, vec![EXPIRES_MAX], "status {status}");
            assert_eq!(
                cache_values(&response),
                vec![MAX_AGE_TEN_YEARS.to_string()],
                "status {status}"
            );
        }
        for status in [400u16, 403, 404, 418, 499, 500, 501, 503] {
            let mut response = Response::new(full_body(Vec::new()));
            *response.status_mut() = StatusCode::from_u16(status).unwrap();
            response
                .headers_mut()
                .insert(header::EXPIRES, HeaderValue::from_static("old"));
            response
                .headers_mut()
                .append(header::CACHE_CONTROL, HeaderValue::from_static("public"));
            response.headers_mut().append(
                header::CACHE_CONTROL,
                HeaderValue::from_static("max-age=99"),
            );
            let response = apply_expires(response, Expires::Epoch);
            assert_eq!(
                response
                    .headers()
                    .get(header::EXPIRES)
                    .and_then(|value| value.to_str().ok()),
                Some("old"),
                "status {status}"
            );
            assert_eq!(
                cache_values(&response),
                vec!["public".to_string(), "max-age=99".to_string()],
                "status {status}"
            );
        }
        let mut response = Response::new(full_body(Vec::new()));
        response
            .headers_mut()
            .append(header::CACHE_CONTROL, HeaderValue::from_static("public"));
        let response = apply_expires(response, Expires::Off);
        assert_eq!(cache_values(&response), vec!["public".to_string()]);
        assert!(response.headers().get(header::EXPIRES).is_none());

        let mut reply = Reply {
            expires: Expires::Max,
            ..Reply::default()
        };
        reply.headers.push(AddHeader {
            name: "Cache-Control".to_string(),
            value: crate::vars::Template::literal("private"),
            always: false,
        });
        let response = rendered(page(b"ok", "text/plain"), &reply, 1024).await;
        assert_eq!(
            cache_values(&response),
            vec![MAX_AGE_TEN_YEARS.to_string(), "private".to_string()]
        );
    }

    #[tokio::test]
    async fn expires_modified_uses_last_modified_or_falls_back_to_now() {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let old = now - 10_000;
        let mut response = page(b"", "text/plain");
        response.headers_mut().insert(
            header::LAST_MODIFIED,
            HeaderValue::from_str(&http_date(old)).unwrap(),
        );
        let response = apply_expires(response, Expires::Modified(3_600));
        assert_eq!(
            response
                .headers()
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some(http_date(old + 3_600).as_str())
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );

        let mut response = page(b"", "text/plain");
        response.headers_mut().insert(
            header::LAST_MODIFIED,
            HeaderValue::from_str(&http_date(now - 3_600)).unwrap(),
        );
        let response = apply_expires(response, Expires::Modified(86_400));
        assert_eq!(
            response
                .headers()
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some(http_date(now + 82_800).as_str())
        );
        let max_age: i64 = response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("max-age="))
            .and_then(|value| value.parse().ok())
            .unwrap();
        assert!((max_age - 82_800).abs() <= 1, "{max_age}");

        // Без Last-Modified modified считается от now.
        let response = apply_expires(page(b"", "text/plain"), Expires::Modified(3_600));
        let expires = response
            .headers()
            .get(header::EXPIRES)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_http_date)
            .unwrap();
        assert!((expires - (now + 3_600)).abs() <= 1, "{expires} vs {now}");
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("max-age=3600")
        );
    }

    #[tokio::test]
    async fn gunzip_decodes_and_rewrites_entity_headers() {
        let plain = b"hello gunzip, this is plain text; hello gunzip".to_vec();
        let compressed = gzip_bytes(&plain);
        let reply = gunzip_reply();
        let (status, headers, body) = run_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            StatusCode::OK,
            &compressed,
            1024,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(
            headers
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("W/\"strong\"")
        );
        assert!(headers.get(header::ACCEPT_RANGES).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/plain; charset=utf-8")
        );
        // Как в nginx: Content-MD5 не трогаем.
        assert_eq!(
            headers
                .get("content-md5")
                .and_then(|value| value.to_str().ok()),
            Some("deadbeef")
        );
        assert_eq!(body.as_ref(), plain.as_slice());

        let mut response = encoded_page(StatusCode::OK, &compressed);
        response
            .headers_mut()
            .insert(header::ETAG, HeaderValue::from_static("W/\"weak\""));
        let request = HeaderMap::new();
        let response = polish(response, &meta(&request), &reply, 1024).await;
        assert_eq!(
            response
                .headers()
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("W/\"weak\"")
        );
    }

    #[tokio::test]
    async fn gunzip_runs_only_when_client_is_not_gzip_ok() {
        let plain = b"client capability payload; client capability payload".to_vec();
        let compressed = gzip_bytes(&plain);
        let mut gzip_accept = HeaderMap::new();
        gzip_accept.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let mut refused = HeaderMap::new();
        refused.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0"),
        );
        let mut bad_agent = HeaderMap::new();
        bad_agent.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        bad_agent.insert(header::USER_AGENT, HeaderValue::from_static("BadBot/1"));

        let reply = gunzip_reply();
        expect_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            &compressed,
            &plain,
            true,
        )
        .await;
        expect_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            gzip_accept.clone(),
            false,
            &compressed,
            &plain,
            false,
        )
        .await;
        expect_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            refused,
            false,
            &compressed,
            &plain,
            true,
        )
        .await;
        expect_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_10,
            gzip_accept.clone(),
            false,
            &compressed,
            &plain,
            true,
        )
        .await;

        let mut old_gzip = gunzip_reply();
        old_gzip.gzip.http_version = 10;
        expect_gunzip(
            &old_gzip,
            Method::GET,
            Version::HTTP_10,
            gzip_accept.clone(),
            false,
            &compressed,
            &plain,
            false,
        )
        .await;

        // gzip_proxied off (default) не считает проксированный ответ gzip-ok.
        expect_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            gzip_accept.clone(),
            true,
            &compressed,
            &plain,
            true,
        )
        .await;
        let mut proxied = gunzip_reply();
        proxied.gzip.proxied_any = true;
        expect_gunzip(
            &proxied,
            Method::GET,
            Version::HTTP_11,
            gzip_accept.clone(),
            true,
            &compressed,
            &plain,
            false,
        )
        .await;

        let mut disabled = gunzip_reply();
        disabled
            .gzip
            .disable
            .push(regex::Regex::new("BadBot").unwrap());
        expect_gunzip(
            &disabled,
            Method::GET,
            Version::HTTP_11,
            bad_agent,
            false,
            &compressed,
            &plain,
            true,
        )
        .await;

        let mut compress = gunzip_reply();
        compress.gzip.on = true;
        compress.gzip.min_length = 0;
        expect_gunzip(
            &compress,
            Method::GET,
            Version::HTTP_11,
            gzip_accept.clone(),
            false,
            &compressed,
            &plain,
            false,
        )
        .await;

        let mut vary = gunzip_reply();
        vary.gzip.vary = true;
        for request in [gzip_accept.clone(), HeaderMap::new()] {
            let (_, headers, _) = run_gunzip(
                &vary,
                Method::GET,
                Version::HTTP_11,
                request,
                false,
                StatusCode::OK,
                &compressed,
                4096,
            )
            .await;
            let values: Vec<&str> = headers
                .get_all(header::VARY)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .collect();
            assert!(
                values.iter().any(|value| value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("accept-encoding"))),
                "{headers:?}"
            );
        }
    }

    #[tokio::test]
    async fn gunzip_noops_when_disabled_or_content_encoding_is_not_gzip() {
        let plain = b"not to be decoded".to_vec();
        let compressed = gzip_bytes(&plain);
        expect_gunzip(
            &Reply::default(),
            Method::GET,
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            &compressed,
            &plain,
            false,
        )
        .await;

        let reply = gunzip_reply();
        let request = HeaderMap::new();
        for encoding in ["br", "identity", "gzip, br", "x-gzip", "deflate"] {
            let mut response = encoded_page(StatusCode::OK, &compressed);
            response.headers_mut().insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_str(encoding).unwrap(),
            );
            let response = polish(response, &meta(&request), &reply, 4096).await;
            assert_eq!(
                response
                    .headers()
                    .get(header::CONTENT_ENCODING)
                    .and_then(|value| value.to_str().ok()),
                Some(encoding)
            );
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes.as_ref(), compressed.as_slice(), "encoding {encoding}");
        }

        let mut response = encoded_page(StatusCode::OK, &compressed);
        response
            .headers_mut()
            .append(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let response = polish(response, &meta(&request), &reply, 4096).await;
        assert_eq!(
            response
                .headers()
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .count(),
            2
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), compressed.as_slice());

        let mut upper = encoded_page(StatusCode::OK, &compressed);
        upper
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("GZIP"));
        let response = polish(upper, &meta(&request), &reply, 4096).await;
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), plain.as_slice());
    }

    #[tokio::test]
    async fn gunzip_decodes_chunked_multimember_streams() {
        let first = b"first gzip member; ".repeat(40);
        let second = b"second gzip member; ".repeat(40);
        let mut compressed = gzip_bytes(&first);
        compressed.extend_from_slice(&gzip_bytes(&second));
        let mut plain = first.clone();
        plain.extend_from_slice(&second);

        let mut chunks: Vec<Bytes> = compressed.chunks(5).map(Bytes::copy_from_slice).collect();
        if chunks.len() > 2 {
            chunks.insert(2, Bytes::new());
        }
        let mut response = Response::new(ChunkedBody::new(chunks).boxed());
        response
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        response
            .headers_mut()
            .insert(header::ETAG, HeaderValue::from_static("\"multi\""));
        let request = HeaderMap::new();
        let reply = gunzip_reply();
        let response = polish(response, &meta(&request), &reply, 4096).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(
            response
                .headers()
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("W/\"multi\"")
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), plain.as_slice());
    }

    #[tokio::test]
    async fn gunzip_fails_closed_on_malformed_error_and_bomb() {
        let reply = gunzip_reply();
        let big = vec![b'a'; 2048];
        let compressed_big = gzip_bytes(&big);
        let (status, headers, body) = run_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            StatusCode::OK,
            &compressed_big,
            1024,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(headers.get(header::CONTENT_ENCODING).is_none());
        assert_ne!(body.as_ref(), big.as_slice());

        let exact = vec![b'b'; 1024];
        let compressed_exact = gzip_bytes(&exact);
        let (status, _, body) = run_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            StatusCode::OK,
            &compressed_exact,
            1024,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref(), exact.as_slice());

        let valid = gzip_bytes(b"malformed candidates");
        let truncated = valid[..valid.len() - 5].to_vec();
        let mut trailing = valid.clone();
        trailing.extend_from_slice(b"trailing-garbage");
        for bad in [
            b"not gzip".to_vec(),
            truncated,
            trailing,
            Vec::new(),
            b"\x1f\x8b\x08\x00".to_vec(),
        ] {
            let (status, headers, _) = run_gunzip(
                &reply,
                Method::GET,
                Version::HTTP_11,
                HeaderMap::new(),
                false,
                StatusCode::OK,
                &bad,
                4096,
            )
            .await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{bad:?}");
            assert!(headers.get(header::CONTENT_ENCODING).is_none());
            assert!(headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.starts_with("text/plain")));
        }

        let valid = gzip_bytes(b"body error path");
        let mut response =
            Response::new(ChunkedBody::failing(vec![Bytes::from(valid[..6].to_vec())], 1).boxed());
        response
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let request = HeaderMap::new();
        let response = polish(response, &meta(&request), &reply, 4096).await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());

        let huge = Bytes::from(vec![0u8; 70 * 1024]);
        let body = ChunkedBody::new(vec![huge]).boxed();
        assert!(collect_limited(body, 64 * 1024).await.is_err());
    }

    #[tokio::test]
    async fn gunzip_head_and_bodyless_statuses_strip_encoding_headers() {
        let plain = b"bodyless gzip response payload".to_vec();
        let compressed = gzip_bytes(&plain);
        let reply = gunzip_reply();
        for (method, status) in [
            (Method::HEAD, StatusCode::OK),
            (Method::GET, StatusCode::NO_CONTENT),
            (Method::GET, StatusCode::NOT_MODIFIED),
        ] {
            let (got, headers, body) = run_gunzip(
                &reply,
                method.clone(),
                Version::HTTP_11,
                HeaderMap::new(),
                false,
                status,
                &compressed,
                4096,
            )
            .await;
            assert_eq!(got, status, "{method}");
            assert!(headers.get(header::CONTENT_ENCODING).is_none(), "{method}");
            assert!(headers.get(header::CONTENT_LENGTH).is_none(), "{method}");
            assert!(headers.get(header::ACCEPT_RANGES).is_none(), "{method}");
            assert_eq!(
                headers
                    .get(header::ETAG)
                    .and_then(|value| value.to_str().ok()),
                Some("W/\"strong\""),
                "{method}"
            );
            assert_eq!(
                headers
                    .get("content-md5")
                    .and_then(|value| value.to_str().ok()),
                Some("deadbeef"),
                "{method}"
            );
            assert!(body.is_empty(), "{method}");
        }

        let mut accept = HeaderMap::new();
        accept.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        let (status, headers, body) = run_gunzip(
            &reply,
            Method::HEAD,
            Version::HTTP_11,
            accept,
            false,
            StatusCode::OK,
            &compressed,
            4096,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(compressed.len().to_string().as_str())
        );
        assert_eq!(
            headers
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("\"strong\"")
        );
        assert_eq!(body.as_ref(), compressed.as_slice());
    }

    #[tokio::test]
    async fn gunzip_precedes_sub_filter_and_gzip() {
        let plain = b"foo foo";
        let compressed = gzip_bytes(plain);
        let mut reply = gunzip_reply();
        reply.body.sub_search = Some("foo".to_string());
        reply.body.sub_replacement = crate::vars::Template::literal("BAR");
        reply.body.sub_types = vec!["text/plain".to_string()];
        let (status, headers, body) = run_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            StatusCode::OK,
            &compressed,
            4096,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body.as_ref(), b"BAR foo");
        assert!(headers.get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some("7")
        );
        assert_eq!(
            headers
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("W/\"strong\"")
        );
    }
}
