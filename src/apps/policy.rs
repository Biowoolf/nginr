use bytes::Bytes;

use crate::vars;

use super::fastcgi::build_fastcgi;
use super::scgi::build_scgi;
use super::transport::Outgoing;
use super::uwsgi::build_uwsgi;
use super::{App, Kind};

pub(super) fn build_outgoing(
    app: &App,
    req: &mut vars::Req<'_>,
    body: &Bytes,
) -> Result<Outgoing, ()> {
    if app.kind == Kind::Memcached {
        let key = memcached_key(app, req)?;
        return Ok(Outgoing {
            prelude: format!("get {key}\r\n").into_bytes(),
            body: Bytes::new(),
            epilogue: Vec::new(),
        });
    }
    req.set_fastcgi(app.fastcgi_policy());
    let pairs = merged_params(app, req, body.len())?;
    match app.kind {
        Kind::Fastcgi => build_fastcgi(&pairs, body, app.keep_conn),
        Kind::Scgi => build_scgi(&pairs, body),
        Kind::Uwsgi => build_uwsgi(&pairs, body),
        Kind::Memcached => Err(()),
    }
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
    body_len: usize,
) -> Result<Vec<(String, String)>, ()> {
    let mut pairs = default_params(app, req, body_len);
    for param in &app.params {
        let value = req.expand(&param.value)?;
        if let Some(slot) = pairs.iter_mut().find(|(name, _)| name == &param.name) {
            slot.1 = value;
        } else {
            pairs.push((param.name.clone(), value));
        }
    }
    Ok(pairs)
}

fn default_params(app: &App, req: &vars::Req<'_>, body_len: usize) -> Vec<(String, String)> {
    let len = body_len.to_string();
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
            vec![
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
                ("CONTENT_LENGTH".to_string(), len),
            ]
        }
        Kind::Scgi => vec![
            ("CONTENT_LENGTH".to_string(), len),
            ("SCGI".to_string(), "1".to_string()),
            ("REQUEST_METHOD".to_string(), req.method.clone()),
            ("REQUEST_URI".to_string(), req.request_uri.clone()),
        ],
        Kind::Uwsgi => vec![
            ("REQUEST_METHOD".to_string(), req.method.clone()),
            ("REQUEST_URI".to_string(), req.request_uri.clone()),
            ("QUERY_STRING".to_string(), req.args.clone()),
            ("CONTENT_LENGTH".to_string(), len),
        ],
        Kind::Memcached => Vec::new(),
    }
}
