use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response};

use crate::config::BodyEdit;
use crate::http::RespBody;
use crate::trace;

use super::files::insert_side;
use super::ssi::ssi_bytes;
use super::util::{attr_i64, content_length, find_bytes, full_body, set_len};
use super::OutMeta;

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
pub(super) async fn edit_body(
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
