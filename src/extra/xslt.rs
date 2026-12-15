//! XSLT (`xslt`, `xslt_param`, `xslt_string_param`, `xslt_types`) без внешних ресурсов.

use std::path::{Path, PathBuf};

use oxixml_infoset::{AtomicValue, Tree};
use oxixml_xslt::{Parameters, Stylesheet};

use crate::trace;
use crate::vars;

use super::span::trace_len;
use super::Extra;

#[derive(Debug)]
pub(crate) struct XsltOut {
    pub content_type: String,
    pub body: String,
}

#[derive(Debug)]
pub(crate) enum XsltFail {
    Outside,
    Bad,
}

/// Раскрывает параметры стиля. Неизвестный `$` уже отвергнут при запуске.
pub(crate) fn xslt_values(
    spec: &Extra,
    mut req: Option<&mut vars::Req<'_>>,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(spec.xslt_params.len());
    for param in &spec.xslt_params {
        let value = if let Some(req) = req.as_mut() {
            req.expand(&param.value).unwrap_or_default()
        } else {
            param.value.as_static().unwrap_or("").to_string()
        };
        out.push((param.name.clone(), value));
    }
    out
}

/// Преобразование без резолвера: чужой файл и сеть отсюда не открываются.
#[cfg(test)]
pub(crate) fn transform_xml(
    sheet_dir: &Path,
    sheet: &str,
    doc: &str,
    params: &[(String, String)],
) -> Result<XsltOut, XsltFail> {
    transform_xml_observed(sheet_dir, sheet, doc, params, None)
}

/// Вариант для `spawn_blocking` с захватом `CURRENT` до перехода в
/// блокирующий поток.
pub(crate) async fn transform_xml_blocking(
    sheet_dir: PathBuf,
    sheet: String,
    doc: String,
    params: Vec<(String, String)>,
) -> Result<Result<XsltOut, XsltFail>, tokio::task::JoinError> {
    let parent = trace::current();
    tokio::task::spawn_blocking(move || {
        transform_xml_observed(&sheet_dir, &sheet, &doc, &params, parent.as_ref())
    })
    .await
}

fn transform_xml_observed(
    sheet_dir: &Path,
    sheet: &str,
    doc: &str,
    params: &[(String, String)],
    parent: Option<&trace::TraceContext>,
) -> Result<XsltOut, XsltFail> {
    let mut span = match parent {
        Some(parent) => {
            trace::start_child_with(parent, "http.xslt_transform", trace::SpanKind::Internal)
        }
        None => trace::start_child("http.xslt_transform", trace::SpanKind::Internal),
    };
    let recording = span.is_recording();
    if recording {
        span.set_i64("in_bytes", trace_len(doc.len()));
        span.set_i64("stylesheet_bytes", trace_len(sheet.len()));
        span.set_i64("params_count", trace_len(params.len()));
    }
    let result = transform_xml_core(sheet_dir, sheet, doc, params);
    match &result {
        Ok(out) => {
            if recording {
                span.set_i64("out_bytes", trace_len(out.body.len()));
            }
            span.finish_with("complete");
        }
        Err(fail) => {
            if recording {
                span.set_i64("out_bytes", 0);
                span.record_error(xslt_fail_kind(fail));
            }
            span.finish_with("error");
        }
    }
    result
}

fn xslt_fail_kind(fail: &XsltFail) -> &'static str {
    match fail {
        XsltFail::Outside => "outside",
        XsltFail::Bad => "bad",
    }
}

fn transform_xml_core(
    sheet_dir: &Path,
    sheet: &str,
    doc: &str,
    params: &[(String, String)],
) -> Result<XsltOut, XsltFail> {
    let sheet = sheet.strip_prefix('\u{feff}').unwrap_or(sheet);
    let doc = doc.strip_prefix('\u{feff}').unwrap_or(doc);
    if xml_asks_outside(sheet) || xml_asks_outside(doc) || stylesheet_outside(sheet, sheet_dir) {
        return Err(XsltFail::Outside);
    }
    let compiled = Stylesheet::compile_str(sheet).map_err(|_| XsltFail::Bad)?;
    let source = Tree::parse_str(doc).map_err(|_| XsltFail::Bad)?;
    let mut parameters = Parameters::new().with_step_limit(100_000);
    for (name, value) in params {
        parameters = parameters.with_parameter(name.as_str(), AtomicValue::string(value.as_str()));
    }
    let result = compiled
        .transform_with(&source.root(), &parameters)
        .map_err(|_| XsltFail::Bad)?;
    let content_type = media_type(result.output_properties().effective_media_type());
    Ok(XsltOut {
        content_type,
        body: result.into_string(),
    })
}

fn media_type(raw: &str) -> String {
    let base = raw.split(';').next().unwrap_or("").trim();
    let ok = !base.is_empty()
        && base.len() <= 64
        && base
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+'));
    if ok {
        base.to_ascii_lowercase()
    } else {
        "text/xml".to_string()
    }
}

fn xml_asks_outside(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 9 < bytes.len() {
        if (bytes[index..].starts_with(b"<!DOCTYPE") || bytes[index..].starts_with(b"<!ENTITY"))
            && decl_is_external(&bytes[index..])
        {
            return true;
        }
        index += 1;
    }
    false
}

fn decl_is_external(bytes: &[u8]) -> bool {
    let mut quote = 0u8;
    let mut depth = 0i32;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
            index += 1;
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            quote = byte;
            index += 1;
            continue;
        }
        if byte == b'[' {
            depth += 1;
            index += 1;
            continue;
        }
        if byte == b']' {
            depth -= 1;
            index += 1;
            continue;
        }
        if byte == b'>' && depth <= 0 {
            return false;
        }
        if keyword_at(bytes, index, b"SYSTEM") || keyword_at(bytes, index, b"PUBLIC") {
            return true;
        }
        index += 1;
    }
    false
}

fn keyword_at(bytes: &[u8], index: usize, word: &[u8]) -> bool {
    let end = index + word.len();
    if end > bytes.len() || &bytes[index..end] != word {
        return false;
    }
    let before = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
    let after = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    before && after
}

fn stylesheet_outside(sheet: &str, dir: &Path) -> bool {
    if calls_outside(sheet) {
        return true;
    }
    module_hrefs(sheet)
        .into_iter()
        .any(|href| same_directory_file(dir, href).is_none())
}

fn calls_outside(sheet: &str) -> bool {
    let bytes = sheet.as_bytes();
    let names: [&[u8]; 4] = [b"document", b"doc", b"unparsed-text", b"collection"];
    let mut index = 0;
    while index < bytes.len() {
        if names.iter().any(|name| call_at(bytes, index, name)) {
            return true;
        }
        index += 1;
    }
    false
}

fn call_at(bytes: &[u8], index: usize, word: &[u8]) -> bool {
    if index > 0 {
        let prev = bytes[index - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' {
            return false;
        }
    }
    let end = index + word.len();
    if end > bytes.len() || &bytes[index..end] != word {
        return false;
    }
    if end < bytes.len() {
        let next = bytes[end];
        if next.is_ascii_alphanumeric() || next == b'_' || next == b'-' {
            return false;
        }
    }
    let mut cursor = end;
    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    cursor < bytes.len() && bytes[cursor] == b'('
}

fn module_hrefs(sheet: &str) -> Vec<&str> {
    let bytes = sheet.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'<' {
            if let Some((href, next)) = include_at(sheet, index) {
                out.push(href);
                index = next;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn include_at(sheet: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = sheet.as_bytes();
    let mut index = start + 1;
    if index < bytes.len() && matches!(bytes[index], b'/' | b'!' | b'?') {
        return None;
    }
    let name_at = index;
    while index < bytes.len() && name_byte(bytes[index]) {
        index += 1;
    }
    if index == name_at {
        return None;
    }
    let name = &sheet[name_at..index];
    let local = name.rsplit(':').next().unwrap_or(name);
    if local != "include" && local != "import" {
        return None;
    }
    let tag_end = tag_end_at(bytes, index)?;
    let href = attr_value(&sheet[index..tag_end], "href")?;
    Some((href, tag_end))
}

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.')
}

fn tag_end_at(bytes: &[u8], mut index: usize) -> Option<usize> {
    let mut quote = 0u8;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'"' || byte == b'\'' {
            quote = byte;
        } else if byte == b'>' {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn attr_value<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if attr_name_at(bytes, index, name.as_bytes()) {
            index += name.len();
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index >= bytes.len() || bytes[index] != b'=' {
                return None;
            }
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index >= bytes.len() {
                return None;
            }
            let quote = bytes[index];
            if quote != b'"' && quote != b'\'' {
                return None;
            }
            let value_at = index + 1;
            let end = tag[value_at..].find(quote as char)? + value_at;
            return Some(&tag[value_at..end]);
        }
        index += 1;
    }
    None
}

fn attr_name_at(bytes: &[u8], index: usize, name: &[u8]) -> bool {
    let end = index + name.len();
    if end > bytes.len() || &bytes[index..end] != name {
        return false;
    }
    let before = index == 0 || !name_byte(bytes[index - 1]);
    let after = end == bytes.len() || bytes[end].is_ascii_whitespace() || bytes[end] == b'=';
    before && after
}

fn same_directory_file(dir: &Path, href: &str) -> Option<PathBuf> {
    if href.is_empty() || href.contains("://") || href.bytes().any(|byte| byte == 0) {
        return None;
    }
    let path = Path::new(href);
    if path.is_absolute() {
        return None;
    }
    if path.components().any(|item| {
        matches!(
            item,
            std::path::Component::ParentDir | std::path::Component::RootDir
        )
    }) {
        return None;
    }
    let mut names = path
        .components()
        .filter(|item| !matches!(item, std::path::Component::CurDir));
    let std::path::Component::Normal(name) = names.next()? else {
        return None;
    };
    if names.next().is_some() {
        return None;
    }
    let name = name.to_str()?;
    if name.contains([':', '\\', '/']) {
        return None;
    }
    Some(dir.join(name))
}
