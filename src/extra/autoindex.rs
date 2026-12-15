//! Автоиндекс каталога: HTML/JSON, размеры, даты и случайный индексный файл.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hyper::StatusCode;
use ring::rand::{SecureRandom, SystemRandom};

use super::{Extra, IndexFormat, Listed};

/// Один обычный файл каталога. Пустой каталог — 403. Путь наружу не берётся.
pub async fn random_regular(base: &Path, dir: &Path) -> Result<PathBuf, StatusCode> {
    let base = tokio::fs::canonicalize(base)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let dir = tokio::fs::canonicalize(dir)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if !dir.starts_with(&base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let mut files = Vec::new();
    while let Some(entry) = rd.next_entry().await.map_err(|_| StatusCode::FORBIDDEN)? {
        let raw_name = entry.file_name();
        let Some(name) = raw_name.to_str() else {
            continue;
        };
        if name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            continue;
        }
        let Ok(real) = tokio::fs::canonicalize(entry.path()).await else {
            continue;
        };
        if real.starts_with(&base) && real.is_file() {
            files.push(real);
        }
    }
    if files.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    let index = pick(files.len());
    Ok(files.swap_remove(index))
}

fn pick(len: usize) -> usize {
    if len <= 1 {
        return 0;
    }
    let mut buf = [0u8; 8];
    if SystemRandom::new().fill(&mut buf).is_err() {
        return 0;
    }
    (u64::from_le_bytes(buf) % len as u64) as usize
}

pub async fn autoindex(
    base: &Path,
    dir: &Path,
    uri: &str,
    spec: &Extra,
) -> Result<Listed, StatusCode> {
    let base = tokio::fs::canonicalize(base)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let dir = tokio::fs::canonicalize(dir)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if !dir.starts_with(&base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let mut rows = Vec::new();
    while let Some(entry) = rd.next_entry().await.map_err(|_| StatusCode::FORBIDDEN)? {
        let raw_name = entry.file_name();
        let Some(name) = raw_name.to_str() else {
            continue;
        };
        if name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            continue;
        }
        let Ok(meta) = entry.metadata().await else {
            continue;
        };
        let real = tokio::fs::canonicalize(entry.path()).await.ok();
        let outside = real.as_ref().is_some_and(|path| !path.starts_with(&base));
        rows.push(Row {
            name: name.to_string(),
            dir: meta.is_dir(),
            len: meta.len(),
            modified: meta.modified().ok(),
            outside,
        });
    }
    rows.sort_by(|left, right| left.name.cmp(&right.name));
    let at_root = dir == base;
    let shown = if uri.is_empty() { "/" } else { uri };
    if spec.format == IndexFormat::Json {
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        let body = serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string());
        return Ok(Listed {
            content_type: "application/json",
            body,
        });
    }
    Ok(Listed {
        content_type: "text/html; charset=utf-8",
        body: html_index(shown, &rows, spec, at_root),
    })
}

struct Row {
    name: String,
    dir: bool,
    len: u64,
    modified: Option<SystemTime>,
    outside: bool,
}

fn html_index(uri: &str, rows: &[Row], spec: &Extra, at_root: bool) -> String {
    let title = escape(uri);
    let mut out = String::new();
    out.push_str("<html>\n<head><title>Index of ");
    out.push_str(&title);
    out.push_str("</title></head>\n<body>\n<h1>Index of ");
    out.push_str(&title);
    out.push_str("</h1><hr><pre>\n");
    if !at_root {
        out.push_str("<a href=\"../\">../</a>\n");
    }
    for row in rows {
        push_row(&mut out, row, spec);
    }
    out.push_str("</pre><hr></body>\n</html>\n");
    out
}

fn push_row(out: &mut String, row: &Row, spec: &Extra) {
    let label = if row.dir {
        format!("{}/", row.name)
    } else {
        row.name.clone()
    };
    let safe = href_name(&row.name);
    if let Some(href) = safe.filter(|_| !row.outside) {
        let href = if row.dir { format!("{href}/") } else { href };
        out.push_str("<a href=\"");
        out.push_str(&escape(&href));
        out.push_str("\">");
        out.push_str(&escape(&label));
        out.push_str("</a>");
    } else {
        out.push_str(&escape(&label));
    }
    out.push(' ');
    out.push_str(&stamp(row.modified, spec.localtime));
    out.push(' ');
    if row.dir {
        out.push('-');
    } else if spec.exact_size {
        out.push_str(&row.len.to_string());
    } else {
        out.push_str(&human_size(row.len));
    }
    out.push('\n');
}

fn href_name(name: &str) -> Option<String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains(['/', '\\', ':', '\0'])
    {
        return None;
    }
    let mut out = String::new();
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    Some(out)
}

pub(crate) fn human_size(len: u64) -> String {
    const K: u64 = 1024;
    const M: u64 = 1024 * 1024;
    const G: u64 = 1024 * 1024 * 1024;
    if len < K {
        len.to_string()
    } else if len < M {
        format!("{}K", len.div_ceil(K))
    } else if len < G {
        format!("{}M", len.div_ceil(M))
    } else {
        format!("{}G", len.div_ceil(G))
    }
}

pub(crate) fn stamp(modified: Option<SystemTime>, local: bool) -> String {
    let Some(modified) = modified else {
        return "-".to_string();
    };
    let secs = modified
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0);
    let utc =
        time::OffsetDateTime::from_unix_timestamp(secs).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let shown = if local {
        time::UtcOffset::local_offset_at(utc)
            .map(|offset| utc.to_offset(offset))
            .unwrap_or(utc)
    } else {
        utc
    };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = MONTHS[usize::from(u8::from(shown.month()) - 1)];
    format!(
        "{:02}-{month}-{} {:02}:{:02}",
        shown.day(),
        shown.year(),
        shown.hour(),
        shown.minute()
    )
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}
