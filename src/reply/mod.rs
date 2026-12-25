//! Постобработка ответа: заголовки (`expires`, `add_header`), правки тела
//! (`sub_filter`, SSI, `charset`, `add_before_body`/`add_after_body`), `gzip`/
//! `gunzip`, диапазоны и ограничение скорости отдачи.

mod body;
pub(crate) mod charset;
mod files;
mod gzip;
mod headers;
mod ranges;
mod rate;
mod ssi;
mod trailers;
mod util;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_addition;
#[cfg(test)]
mod tests_charset;
#[cfg(test)]
mod tests_ssi;

use http_body_util::BodyExt;
use hyper::header::HeaderMap;
use hyper::{Method, Response, Version};

use crate::config::{Expires, Reply};
use crate::http::RespBody;

use self::body::edit_body;
use self::gzip::{maybe_gunzip, maybe_gzip};
use self::headers::{apply_add_headers, apply_expires};
use self::rate::Rated;
use self::trailers::apply_add_trailers;

pub(crate) use self::gzip::{accepts_gzip, add_vary};
pub(crate) use self::headers::{http_date, parse_http_date};
pub(crate) use self::ranges::{classify_range, Ranges};
pub(crate) use self::trailers::attach_trailer_map;

pub(crate) struct OutMeta<'a> {
    pub method: &'a Method,
    pub version: Version,
    pub headers: &'a HeaderMap,
    pub proxied: bool,
}

fn polish_idle(reply: &Reply) -> bool {
    reply.expires == Expires::Off
        && reply.headers.is_empty()
        && reply.trailers.is_empty()
        && !reply.gzip.on
        && !reply.gzip.gunzip
        && reply.limit_rate == 0
        && reply.body.sub_filters.is_empty()
        && !reply.body.ssi
        && !charset::configured(&reply.body)
        && reply.body.before.is_none()
        && reply.body.after.is_none()
        && reply.body.before_template.is_none()
        && reply.body.after_template.is_none()
}

pub(crate) async fn polish(
    mut response: Response<RespBody>,
    meta: &OutMeta<'_>,
    reply: &Reply,
    max_body: u64,
) -> Response<RespBody> {
    if polish_idle(reply) {
        return response;
    }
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
    apply_add_trailers(response, meta.method, &reply.trailers)
}

/// Ограничивает уже собранное тело тем же `Rated`, что и `limit_rate`.
/// Нужен MP4-ответу до общего `polish`, чтобы не прогонять фильтры дважды.
pub(crate) fn limit_rate_body(
    response: Response<RespBody>,
    rate: u64,
    after: u64,
) -> Response<RespBody> {
    if rate == 0 {
        return response;
    }
    let (parts, body) = response.into_parts();
    let body = Rated::new(body, rate, after).boxed();
    Response::from_parts(parts, body)
}
