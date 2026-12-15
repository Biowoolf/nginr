use std::path::{Path, PathBuf};

use crate::config::{BodyEdit, BodyJail, FileBase, LocationKind};
use crate::trace;

use super::util::attr_i64;

pub(super) async fn insert_side(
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

pub(super) async fn read_capped(path: &Path, max_body: u64) -> Option<Vec<u8>> {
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

pub(super) async fn locate_uri(jail: &BodyJail, uri: &str) -> Option<PathBuf> {
    if uri.contains('$') || uri.contains("://") || !uri.starts_with('/') {
        return None;
    }
    let decoded = percent_decode(uri).ok()?;
    let relative = map_uri(&jail.base, &jail.kind, &decoded)?;
    let base = tokio::fs::canonicalize(jail.base.path()).await.ok()?;
    let candidate = join_inside(&base, &relative)?;
    opened_file(&base, &candidate).await
}

pub(super) async fn locate_ssi_file(jail: &BodyJail, doc_uri: &str, spec: &str) -> Option<PathBuf> {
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
