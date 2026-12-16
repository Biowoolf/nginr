//! Автоиндекс каталога: HTML/JSON/XML, размеры, даты и случайный индексный файл.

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
            file: meta.is_file(),
            len: meta.len(),
            modified: meta.modified().ok(),
            outside,
        });
    }
    // ngx_cmp_entries: каталоги первыми, затем побайтовое сравнение имён.
    rows.sort_by(|left, right| {
        right
            .dir
            .cmp(&left.dir)
            .then_with(|| left.name.cmp(&right.name))
    });
    let at_root = dir == base;
    let shown = if uri.is_empty() { "/" } else { uri };
    // JSON/XML всегда отдают UTC и точные размеры: autoindex_localtime и
    // autoindex_exact_size влияют только на HTML, как в nginx.
    let listed = match spec.format {
        IndexFormat::Json => Listed {
            content_type: "application/json",
            body: json_index(&rows),
        },
        IndexFormat::Xml => Listed {
            content_type: "text/xml; charset=utf-8",
            body: xml_index(&rows),
        },
        IndexFormat::Html => Listed {
            content_type: "text/html; charset=utf-8",
            body: html_index(shown, &rows, spec, at_root),
        },
    };
    Ok(listed)
}

struct Row {
    name: String,
    dir: bool,
    file: bool,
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

/// Тело JSON по ngx_http_autoindex_json (без JSONP): `\r\n` между записями,
/// запятая после каждой, кроме последней; size только у обычных файлов.
fn json_index(rows: &[Row]) -> String {
    let mut out = String::from("[");
    for row in rows {
        out.push_str("\r\n{ \"name\":\"");
        out.push_str(&escape_json(&row.name));
        out.push_str("\", \"type\":\"");
        out.push_str(entry_kind(row));
        out.push_str("\", \"mtime\":\"");
        out.push_str(&http_date(row.modified));
        if row.file {
            out.push_str("\", \"size\":");
            out.push_str(&row.len.to_string());
        } else {
            out.push('"');
        }
        out.push_str(" },");
    }
    if !rows.is_empty() {
        out.pop();
    }
    out.push_str("\r\n]");
    out
}

/// Тело XML по ngx_http_autoindex_xml: теги `directory`/`file`/`other`,
/// mtime в UTC, size только у обычных файлов.
fn xml_index(rows: &[Row]) -> String {
    let mut out = String::from("<?xml version=\"1.0\"?>\r\n<list>\r\n");
    for row in rows {
        let kind = entry_kind(row);
        out.push('<');
        out.push_str(kind);
        out.push_str(" mtime=\"");
        out.push_str(&xml_date(row.modified));
        if row.file {
            out.push_str("\" size=\"");
            out.push_str(&row.len.to_string());
        }
        out.push_str("\">");
        out.push_str(&escape(&row.name));
        out.push_str("</");
        out.push_str(kind);
        out.push_str(">\r\n");
    }
    out.push_str("</list>\r\n");
    out
}

fn entry_kind(row: &Row) -> &'static str {
    if row.dir {
        "directory"
    } else if row.file {
        "file"
    } else {
        "other"
    }
}

/// HTTP-дата по ngx_http_time (`%s, %02d %s %4d %02d:%02d:%02d GMT`), всегда UTC.
fn http_date(modified: Option<SystemTime>) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let utc = epoch_utc(modified);
    let weekday = WEEKDAYS[usize::from(utc.weekday().number_days_from_sunday())];
    let month = MONTHS[usize::from(u8::from(utc.month()) - 1)];
    format!(
        "{weekday}, {:02} {month} {} {:02}:{:02}:{:02} GMT",
        utc.day(),
        utc.year(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// XML-дата `%4d-%02d-%02dT%02d:%02d:%02dZ`, всегда UTC.
fn xml_date(modified: Option<SystemTime>) -> String {
    let utc = epoch_utc(modified);
    format!(
        "{}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

fn epoch_utc(modified: Option<SystemTime>) -> time::OffsetDateTime {
    let secs = modified
        .and_then(|modified| modified.duration_since(UNIX_EPOCH).ok())
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0);
    time::OffsetDateTime::from_unix_timestamp(secs).unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

/// Побайтовый экранинг по ngx_escape_json: `\` и `"` — с обратным слэшем,
/// управляющие — короткими сущностями или `\u00XX` (заглавные hex).
fn escape_json(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '\\' | '"' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ch if ch <= '\u{1f}' => out.push_str(&format!("\\u00{:02X}", u32::from(ch))),
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// 2020-01-02 03:04:05 UTC, четверг — фиксированный instant для рендеров.
    fn fixed() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_577_934_245)
    }

    fn row(name: &str, dir: bool, file: bool, len: u64) -> Row {
        Row {
            name: name.to_string(),
            dir,
            file,
            len,
            modified: Some(fixed()),
            outside: false,
        }
    }

    #[test]
    fn json_index_matches_nginx_bytes() {
        let rows = vec![
            row("d", true, false, 4096),
            row("f.txt", false, true, 1536),
            row("p", false, false, 0),
        ];
        let expected = concat!(
            "[\r\n",
            "{ \"name\":\"d\", \"type\":\"directory\", ",
            "\"mtime\":\"Thu, 02 Jan 2020 03:04:05 GMT\" },\r\n",
            "{ \"name\":\"f.txt\", \"type\":\"file\", ",
            "\"mtime\":\"Thu, 02 Jan 2020 03:04:05 GMT\", \"size\":1536 },\r\n",
            "{ \"name\":\"p\", \"type\":\"other\", ",
            "\"mtime\":\"Thu, 02 Jan 2020 03:04:05 GMT\" }\r\n",
            "]"
        );
        assert_eq!(json_index(&rows), expected);
        assert_eq!(json_index(&[]), "[\r\n]");
    }

    #[test]
    fn json_index_escapes_like_ngx_escape_json() {
        let rows = vec![row("a\"b\\c\n\u{1}", false, true, 1)];
        let body = json_index(&rows);
        assert!(
            body.contains("\"name\":\"a\\\"b\\\\c\\n\\u0001\""),
            "{body}"
        );
    }

    #[test]
    fn xml_index_matches_nginx_bytes() {
        let rows = vec![
            row("d", true, false, 4096),
            row("f.txt", false, true, 1536),
            row("p", false, false, 0),
        ];
        let expected = concat!(
            "<?xml version=\"1.0\"?>\r\n<list>\r\n",
            "<directory mtime=\"2020-01-02T03:04:05Z\">d</directory>\r\n",
            "<file mtime=\"2020-01-02T03:04:05Z\" size=\"1536\">f.txt</file>\r\n",
            "<other mtime=\"2020-01-02T03:04:05Z\">p</other>\r\n",
            "</list>\r\n"
        );
        assert_eq!(xml_index(&rows), expected);
        assert_eq!(
            xml_index(&[]),
            "<?xml version=\"1.0\"?>\r\n<list>\r\n</list>\r\n"
        );
    }

    #[test]
    fn xml_index_escapes_html_entities() {
        let rows = vec![row("a<b>&\"c\"", false, true, 1)];
        let body = xml_index(&rows);
        assert!(
            body.contains(">a&lt;b&gt;&amp;&quot;c&quot;</file>"),
            "{body}"
        );
    }

    #[test]
    fn json_and_xml_dates_are_utc_regardless_of_localtime() {
        assert_eq!(http_date(Some(fixed())), "Thu, 02 Jan 2020 03:04:05 GMT");
        assert_eq!(xml_date(Some(fixed())), "2020-01-02T03:04:05Z");
        assert_eq!(http_date(None), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(xml_date(None), "1970-01-01T00:00:00Z");
    }
}
