use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response, Version};
use tokio::time::{sleep, Sleep};

use crate::config::{AddHeader, BodyEdit, BodyJail, FileBase, Gzip, LocationKind, Reply};
use crate::http::RespBody;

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
    if reply.body.charset_utf8 {
        apply_charset(response.headers_mut());
    }
    response = edit_body(response, meta, &reply.body, max_body).await;
    apply_add_headers(&mut response, &reply.headers);
    response = maybe_gzip(response, meta, &reply.gzip);
    if reply.limit_rate > 0 {
        let (parts, body) = response.into_parts();
        let body = Rated::new(body, reply.limit_rate, reply.limit_rate_after).boxed();
        response = Response::from_parts(parts, body);
    }
    response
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
    if !want_sub && !edit.ssi && !want_add {
        return response;
    }
    let kind = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let len = content_length(response.headers());
    let small = len.is_some_and(|size| size < max_body);
    let head = *meta.method == Method::HEAD;
    let scan_sub = !head && want_sub && small && media_ok(kind, &edit.sub_types);
    let scan_ssi = !head && edit.ssi && small && media_is_html(kind);
    let prefix = read_side(edit.before.as_deref(), edit, max_body).await;
    let suffix = read_side(edit.after.as_deref(), edit, max_body).await;
    if head {
        return bump_length(response, prefix.len(), suffix.len());
    }
    if !scan_sub && !scan_ssi {
        if prefix.is_empty() && suffix.is_empty() {
            return response;
        }
        return glue(response, prefix, suffix);
    }
    let (mut parts, incoming) = response.into_parts();
    let Ok(collected) = incoming.collect().await else {
        set_len(&mut parts.headers, 0);
        return Response::from_parts(parts, full_body(Vec::new()));
    };
    let mut bytes = collected.to_bytes().to_vec();
    if scan_ssi {
        bytes = ssi_bytes(&bytes, edit, max_body).await;
    }
    if scan_sub {
        if let Some(search) = &edit.sub_search {
            if let Some(replacement) = edit.sub_replacement.as_static() {
                bytes = substitute(
                    &bytes,
                    search.as_bytes(),
                    replacement.as_bytes(),
                    edit.sub_once,
                );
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
    Response::from_parts(parts, full_body(bytes))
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

fn substitute(body: &[u8], search: &[u8], replacement: &[u8], once: bool) -> Vec<u8> {
    if search.is_empty() {
        return body.to_vec();
    }
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(pos) = find_bytes(rest, search) {
        out.extend_from_slice(&rest[..pos]);
        out.extend_from_slice(replacement);
        rest = &rest[pos + search.len()..];
        if once {
            break;
        }
    }
    out.extend_from_slice(rest);
    out
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len())
        .position(|window| window == needle)
}

async fn read_side(uri: Option<&str>, edit: &BodyEdit, max_body: u64) -> Vec<u8> {
    let Some(uri) = uri else {
        return Vec::new();
    };
    let Some(jail) = &edit.jail else {
        return Vec::new();
    };
    let Some(path) = locate_uri(jail, uri).await else {
        return Vec::new();
    };
    read_capped(&path, max_body).await.unwrap_or_default()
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

async fn ssi_bytes(body: &[u8], edit: &BodyEdit, max_body: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(pos) = find_bytes(rest, b"<!--#") {
        out.extend_from_slice(&rest[..pos]);
        let after = &rest[pos + 5..];
        let Some(end) = find_bytes(after, b"-->") else {
            out.extend_from_slice(&rest[pos..]);
            return out;
        };
        if let Some(bytes) = ssi_include(&after[..end], edit, max_body).await {
            out.extend_from_slice(&bytes);
        }
        rest = &after[end + 3..];
    }
    out.extend_from_slice(rest);
    out
}

async fn ssi_include(inner: &[u8], edit: &BodyEdit, max_body: u64) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(inner).ok()?.trim();
    let cmd = text.split_whitespace().next()?;
    if cmd != "include" {
        return None;
    }
    let rest = text[cmd.len()..].trim();
    let (spec, virtual_path) = if let Some(value) = ssi_attr(rest, "file") {
        (value, false)
    } else {
        let value = ssi_attr(rest, "virtual")?;
        (value, true)
    };
    let jail = edit.jail.as_ref()?;
    let path = if virtual_path {
        let uri = if spec.starts_with('/') {
            spec
        } else {
            return None;
        };
        locate_uri(jail, &uri).await?
    } else {
        locate_ssi_file(jail, &edit.doc_uri, &spec).await?
    };
    read_capped(&path, max_body).await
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
}

fn maybe_gzip(response: Response<RespBody>, meta: &OutMeta<'_>, gzip: &Gzip) -> Response<RespBody> {
    let choice = gzip_choice(response.headers(), meta, gzip);
    if !choice.compress && !choice.vary {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    if choice.vary {
        add_vary(&mut parts.headers);
    }
    if !choice.compress {
        return Response::from_parts(parts, body);
    }
    parts
        .headers
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.remove(header::CONTENT_LENGTH);
    if *meta.method == Method::HEAD {
        return Response::from_parts(parts, body);
    }
    let encoded = EncodeGzip::new(body, gzip.level).boxed();
    Response::from_parts(parts, encoded)
}

fn gzip_choice(headers: &HeaderMap, meta: &OutMeta<'_>, gzip: &Gzip) -> GzipChoice {
    let skip = GzipChoice {
        compress: false,
        vary: false,
    };
    if !gzip.on || meta.headers.contains_key(header::RANGE) {
        return skip;
    }
    if meta.proxied && !gzip.proxied_any {
        return skip;
    }
    if !version_ok(meta.version, gzip.http_version) {
        return skip;
    }
    if encoded(headers) {
        return skip;
    }
    if gzip_disabled(&gzip.disable, meta.headers) {
        return skip;
    }
    let Some(kind) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
    else {
        return skip;
    };
    if !type_matches(kind, &gzip.types) {
        return skip;
    }
    let Some(len) = content_length(headers) else {
        return skip;
    };
    if len < gzip.min_length {
        return skip;
    }
    GzipChoice {
        compress: accepts_gzip(meta.headers),
        vary: gzip.vary,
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

struct EncodeGzip {
    inner: RespBody,
    encoder: Option<GzEncoder<Vec<u8>>>,
    pending: Bytes,
    done: bool,
}

impl EncodeGzip {
    fn new(inner: RespBody, level: u32) -> Self {
        Self {
            inner,
            encoder: Some(GzEncoder::new(Vec::new(), Compression::new(level))),
            pending: Bytes::new(),
            done: false,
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
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(Some(Ok(frame))) => {
                    let data = match frame.into_data() {
                        Ok(data) => data,
                        Err(_) => continue,
                    };
                    if data.is_empty() {
                        continue;
                    }
                    let Some(encoder) = this.encoder.as_mut() else {
                        return Poll::Ready(Some(Err(io::Error::other("gzip"))));
                    };
                    if let Err(err) = encoder.write_all(&data) {
                        return Poll::Ready(Some(Err(err)));
                    }
                    let produced = encoder.get_mut().split_off(0);
                    if produced.is_empty() {
                        continue;
                    }
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(produced)))));
                }
                Poll::Ready(None) => {
                    this.done = true;
                    let Some(encoder) = this.encoder.take() else {
                        return Poll::Ready(None);
                    };
                    return match encoder.finish() {
                        Ok(buf) if buf.is_empty() => Poll::Ready(None),
                        Ok(buf) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(buf))))),
                        Err(err) => Poll::Ready(Some(Err(err))),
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
}
