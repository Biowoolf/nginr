use std::sync::Arc;

use bytes::Bytes;
use hyper::header::{self, HeaderMap};

use crate::client_body::StoredBody;
use crate::vars;

use super::fastcgi::build_fastcgi;
use super::scgi::build_scgi;
use super::transport::{Outgoing, SpoolBody};
use super::uwsgi::build_uwsgi;
use super::{App, Kind};

pub(super) fn build_outgoing(
    app: &App,
    req: &mut vars::Req<'_>,
    body: &StoredBody,
    headers: &HeaderMap,
) -> Result<Outgoing, ()> {
    let len = body.body_len();
    build_outgoing_with_length(app, req, body, headers, Some(len))
}

/// Prelude for `*_request_buffering off`. `content_length` is the declared
/// client length when known. `None` omits FastCGI `CONTENT_LENGTH` so a
/// chunked body is not given an invented length (nginx ticket 2287).
pub(super) fn build_outgoing_with_length(
    app: &App,
    req: &mut vars::Req<'_>,
    body: &StoredBody,
    headers: &HeaderMap,
    content_length: Option<u64>,
) -> Result<Outgoing, ()> {
    if app.kind == Kind::Memcached {
        let key = memcached_key(app, req)?;
        let prelude = format!("get {key}\r\n").into_bytes();
        return Ok(Outgoing {
            prelude,
            body: Bytes::new(),
            spool: None,
            epilogue: Vec::new(),
            memcached_key: Some(key),
        });
    }
    req.set_fastcgi(app.fastcgi_policy());
    let pairs = merged_params(app, req, content_length, headers)?;
    let bytes: &[u8] = match body {
        StoredBody::Memory(bytes) => &bytes[..],
        StoredBody::Temp { .. } => &[],
    };
    let mut outgoing = match app.kind {
        Kind::Fastcgi => build_fastcgi(&pairs, bytes, app.keep_conn)?,
        Kind::Scgi => build_scgi(&pairs, bytes)?,
        Kind::Uwsgi => build_uwsgi(&pairs, bytes, app.modifier1, app.modifier2)?,
        Kind::Memcached => return Err(()),
    };
    if let StoredBody::Temp { file, len } = body {
        outgoing.spool = Some(SpoolBody {
            file: Arc::clone(file),
            len: *len,
        });
    }
    Ok(outgoing)
}

fn memcached_key(app: &App, req: &mut vars::Req<'_>) -> Result<String, ()> {
    let key = if let Some(template) = &app.key {
        req.expand(template)?
    } else if req.uri.is_empty() {
        "/".to_string()
    } else {
        req.uri.clone()
    };
    if key.is_empty()
        || key
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte < 0x20 || byte == 0x7f)
    {
        return Err(());
    }
    Ok(key)
}

fn merged_params(
    app: &App,
    req: &mut vars::Req<'_>,
    content_length: Option<u64>,
    headers: &HeaderMap,
) -> Result<Vec<(String, String)>, ()> {
    // nginx (`ngx_http_fastcgi_init_params`) emits the explicitly configured
    // `fastcgi_param` entries in config order and then appends every built-in
    // default whose name is not overridden. The override check is
    // case-insensitive (`ngx_strcasecmp`), while the explicit spelling of the
    // name is preserved. Explicit duplicates are kept, exactly like nginx;
    // defaults never duplicate an explicit name.
    let mut pairs: Vec<(String, String)> = Vec::with_capacity(app.params.len());
    for param in &app.params {
        let value = req.expand(&param.value)?;
        if param.if_not_empty && value.is_empty() {
            continue;
        }
        pairs.push((param.name.clone(), value));
    }
    for (name, value) in default_params(app, req, content_length, headers) {
        if pairs
            .iter()
            .any(|(explicit, _)| explicit.eq_ignore_ascii_case(&name))
        {
            continue;
        }
        pairs.push((name, value));
    }
    Ok(pairs)
}

fn default_params(
    app: &App,
    req: &vars::Req<'_>,
    content_length: Option<u64>,
    headers: &HeaderMap,
) -> Vec<(String, String)> {
    let len = content_length.map(|value| value.to_string());
    let script = if req.uri.is_empty() {
        "/".to_string()
    } else {
        req.uri.clone()
    };
    match app.kind {
        Kind::Fastcgi => {
            let (script, path) = match app.fastcgi_policy() {
                Some(policy) => policy.values(&script),
                None => (script, String::new()),
            };
            let filename = match &app.root {
                Some(root) => format!("{}{script}", root.trim_end_matches('/')),
                None => script.clone(),
            };
            let mut params = vec![
                ("REQUEST_METHOD".to_string(), req.method.clone()),
                ("SCRIPT_NAME".to_string(), script.clone()),
                ("SCRIPT_FILENAME".to_string(), filename),
                ("PATH_INFO".to_string(), path),
                ("REQUEST_URI".to_string(), req.request_uri.clone()),
                (
                    "DOCUMENT_ROOT".to_string(),
                    app.root.clone().unwrap_or_default(),
                ),
                ("QUERY_STRING".to_string(), req.args.clone()),
            ];
            if let Some(len) = len.clone() {
                params.push(("CONTENT_LENGTH".to_string(), len));
            }
            // Content-Type and Content-Length are CGI parameters, not HTTP_*
            // copies. They are always derived from the actual request body
            // length / media type, independently of pass_request_headers.
            // An explicit `fastcgi_param CONTENT_TYPE ...` still overrides.
            if let Some(value) = headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .filter(|value| !value.is_empty())
            {
                params.push(("CONTENT_TYPE".to_string(), value.to_string()));
            }
            if app.pass_request_headers {
                append_request_headers(&mut params, headers);
            }
            params
        }
        Kind::Scgi => {
            let mut params = vec![
                (
                    "CONTENT_LENGTH".to_string(),
                    len.clone().unwrap_or_else(|| "0".to_string()),
                ),
                ("SCGI".to_string(), "1".to_string()),
                ("REQUEST_METHOD".to_string(), req.method.clone()),
                ("REQUEST_URI".to_string(), req.request_uri.clone()),
            ];
            params.extend(content_type(headers));
            if app.pass_request_headers {
                append_request_headers(&mut params, headers);
            }
            params
        }
        Kind::Uwsgi => {
            let mut params = vec![
                ("REQUEST_METHOD".to_string(), req.method.clone()),
                ("REQUEST_URI".to_string(), req.request_uri.clone()),
                ("QUERY_STRING".to_string(), req.args.clone()),
                (
                    "CONTENT_LENGTH".to_string(),
                    len.unwrap_or_else(|| "0".to_string()),
                ),
            ];
            params.extend(content_type(headers));
            if app.pass_request_headers {
                append_request_headers(&mut params, headers);
            }
            params
        }
        Kind::Memcached => Vec::new(),
    }
}

/// CONTENT_TYPE is a CGI parameter, not an HTTP_* copy. It is always derived
/// from the actual request when present (independently of
/// pass_request_headers), exactly like the FastCGI defaults; an explicit
/// `scgi_param` / `uwsgi_param CONTENT_TYPE` still overrides it in
/// `merged_params`.
fn content_type(headers: &HeaderMap) -> Option<(String, String)> {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty())
        .map(|value| ("CONTENT_TYPE".to_string(), value.to_string()))
}

/// Headers that are connection-specific and must never be copied into the CGI
/// environment (RFC 7230 section 6.1 plus the non-standard Proxy-Connection).
fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// `HTTP_<UPPER with '-' replaced by '_'>`, or None for a header name that
/// cannot be represented as a safe CGI parameter name (anything other than
/// ASCII letters, digits, '-' and '_').
fn http_param_name(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(5 + name.len());
    out.push_str("HTTP_");
    for byte in name.bytes() {
        match byte {
            b'a'..=b'z' => out.push(char::from(byte - 32)),
            b'A'..=b'Z' | b'0'..=b'9' | b'_' => out.push(char::from(byte)),
            b'-' => out.push('_'),
            _ => return None,
        }
    }
    Some(out)
}

/// nginx's `fastcgi_pass_request_headers on` convention: every client header
/// becomes a `HTTP_*` parameter, with duplicate fields joined by ", " and
/// Cookie duplicates joined by "; " (ngx_http_fastcgi_create_request).
/// Hop-by-hop headers, headers nominated in `Connection`, and Content-Type /
/// Content-Length (already exposed as CONTENT_TYPE / CONTENT_LENGTH) are
/// omitted. Values are never logged here.
fn append_request_headers(pairs: &mut Vec<(String, String)>, headers: &HeaderMap) {
    let mut nominated: Vec<String> = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for token in text.split(',') {
            let token = token.trim();
            if !token.is_empty() {
                nominated.push(token.to_ascii_lowercase());
            }
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for name in headers.keys() {
        let key = name.as_str();
        if seen.iter().any(|item| item == key) {
            continue;
        }
        seen.push(key.to_string());
        if is_hop_by_hop(key)
            || nominated.iter().any(|item| item == key)
            || key == "content-length"
            || key == "content-type"
        {
            continue;
        }
        let Some(param) = http_param_name(key) else {
            continue;
        };
        let mut joined = String::new();
        let mut present = false;
        for value in headers.get_all(name) {
            let Ok(text) = value.to_str() else {
                // Opaque non-ASCII header value: not representable as a
                // UTF-8 CGI parameter, skip rather than corrupt it.
                continue;
            };
            if text
                .bytes()
                .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                continue;
            }
            if present {
                joined.push_str(if key == "cookie" { "; " } else { ", " });
            }
            joined.push_str(text);
            present = true;
        }
        // A header present with only unusable values is skipped entirely.
        if present {
            pairs.push((param, joined));
        }
    }
}
