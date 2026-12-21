use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response, StatusCode, Version};

use crate::config::Gzip;
use crate::http::RespBody;
use crate::trace;

use super::util::{content_length, full_body};
use super::OutMeta;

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

pub(super) async fn collect_limited(mut body: RespBody, limit: u64) -> Result<Vec<u8>, ()> {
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
pub(super) async fn maybe_gunzip(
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
struct GzipChoice {
    compress: bool,
    vary: bool,
    reason: &'static str,
}

pub(super) fn maybe_gzip(
    response: Response<RespBody>,
    meta: &OutMeta<'_>,
    gzip: &Gzip,
) -> Response<RespBody> {
    let original_len = content_length(response.headers());
    let choice = gzip_choice(response.status(), response.headers(), meta, gzip);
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
    // nginx ослабляет ETag при динамическом сжатии: представление изменилось.
    weaken_etag(&mut parts.headers);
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

fn gzip_choice(
    status: StatusCode,
    headers: &HeaderMap,
    meta: &OutMeta<'_>,
    gzip: &Gzip,
) -> GzipChoice {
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
    if matches!(
        status,
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED | StatusCode::PARTIAL_CONTENT
    ) {
        return skip("status");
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
