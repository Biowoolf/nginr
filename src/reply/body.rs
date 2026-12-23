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

use super::charset;
use super::files::insert_side;
use super::ssi::ssi_bytes;
use super::util::{attr_i64, content_length, full_body, set_len};
use super::OutMeta;

pub(super) async fn edit_body(
    response: Response<RespBody>,
    meta: &OutMeta<'_>,
    edit: &BodyEdit,
    max_body: u64,
) -> Response<RespBody> {
    let want_sub = !edit.sub_filters.is_empty();
    let want_add = addition_configured(edit);
    let want_charset = charset::configured(edit);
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
    let head = *meta.method == Method::HEAD;
    // nginx решает про charset в header-фазе; NGINR умеет перекодировать только
    // уже буферизованное тело, поэтому при реальной перекодировке с неизвестной
    // или слишком большой длиной отказываемся от фильтра целиком (заголовок не
    // переписываем, иначе тело оказалось бы помечено чужой кодировкой).
    // HEAD тела не несёт: заголовок переписываем, тело не трогаем.
    let mut charset_plan = charset::plan(response.status(), response.headers(), edit);
    if let Some(plan) = &charset_plan {
        let bufferable = plan.recode.is_none()
            || head
            || initial_len == Some(0)
            || initial_len.is_some_and(|size| size < max_body);
        if !bufferable {
            charset_plan = None;
        }
    }
    if let Some(plan) = &charset_plan {
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, plan.header.clone());
    }
    let charset_recode = charset_plan.as_ref().and_then(|plan| plan.recode);
    let kind = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let len = content_length(response.headers());
    let small = len.is_some_and(|size| size < max_body);
    let want_sub = !edit.sub_filters.is_empty();
    // nginx `ngx_http_sub_header_filter`: фильтр включается, если пары заданы,
    // Content-Length не ноль и тип содержимого подходит. Заголовки-валидаторы
    // меняются сразу в header filter, ещё до того как стало известно, была ли
    // хоть одна замена в теле.
    let sub_eligible = want_sub && len != Some(0) && media_ok(&kind, &edit.sub_types);
    if sub_eligible {
        apply_sub_filter_headers(response.headers_mut(), edit.sub_last_modified);
    }
    let scan_sub = !head && sub_eligible && small;
    // nginx `ngx_http_ssi_header_filter`: валидаторы меняются в header-фазе,
    // если SSI включён, длина не ноль и тип содержимого подходит. HEAD и
    // слишком большое тело фильтр заголовков тоже затрагивают; само тело
    // сканируется только когда `scan_ssi`.
    let ssi_eligible = edit.ssi && len != Some(0) && media_ok(&kind, &edit.ssi_types);
    if ssi_eligible {
        apply_sub_filter_headers(response.headers_mut(), edit.ssi_last_modified);
    }
    let scan_ssi = !head && ssi_eligible && small;
    let scan_charset = charset_recode.is_some() && !head && len != Some(0) && small;
    // nginx `ngx_http_addition_header_filter`: вставки применяются только к
    // ответу 200 основного запроса, если задан непустой before/after и
    // Content-Type подходит под addition_types (text/html входит всегда).
    let add_eligible = response.status() == hyper::StatusCode::OK
        && addition_configured(edit)
        && media_ok(&kind, &edit.addition_types);
    if add_eligible {
        // Как и в nginx, заголовки меняются в header filter до чтения вставок:
        // фильтр включается и тогда, когда файл вставки не найден.
        //
        // `ngx_http_addition_header_filter` вызывает
        // ngx_http_clear_content_length(), но финальный
        // ngx_http_header_filter Content-Length не пересчитывает: у GET
        // HTTP/1.1 длину забирает chunked filter (Transfer-Encoding: chunked),
        // а HEAD этот filter пропускает. NGINR, как и для остальных фильтров
        // тела, вместо этого пересчитывает точный Content-Length по фактически
        // собранному телу (`bump_length`/`glue`/`set_len` ниже); прежний bump
        // для HEAD сохраняется.
        apply_addition_filter_headers(response.headers_mut());
    }
    if span.is_recording() {
        span.set_bool("scan_sub", scan_sub);
        span.set_bool("scan_ssi", scan_ssi);
        span.set_bool("head", head);
    }
    let before_uri = if add_eligible {
        addition_side_uri(edit.before.as_deref(), edit.before_template.as_ref(), edit)
    } else {
        None
    };
    let after_uri = if add_eligible {
        addition_side_uri(edit.after.as_deref(), edit.after_template.as_ref(), edit)
    } else {
        None
    };
    let prefix = insert_side(before_uri.as_deref(), "prefix", edit, max_body, span).await;
    let suffix = insert_side(after_uri.as_deref(), "suffix", edit, max_body, span).await;
    if head {
        span.set_bool("buffered", false);
        let response = bump_length(response, prefix.len(), suffix.len());
        let out_len = content_length(response.headers());
        return (response, "complete", initial_len, out_len);
    }
    if !scan_sub && !scan_ssi && !scan_charset {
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
        let mut sub_span = span.start_child("body.sub_filter", trace::SpanKind::Internal);
        let before = bytes.len();
        let recording = sub_span.is_recording();
        let (next, replacements, occurrences) =
            substitute(&bytes, &edit.sub_filters, edit.sub_once, recording);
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
    // Перекодируем результат SSI/sub_filter: обе правки работают с исходным
    // UTF-8, а в провод уходит уже целевая кодировка.
    if let (true, Some(recode)) = (scan_charset, charset_recode) {
        bytes = charset::convert(&bytes, recode, &edit.charset_maps);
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
    if base.is_empty() {
        return false;
    }
    base.eq_ignore_ascii_case("text/html")
        || types.iter().any(|item| item == "*")
        || types.iter().any(|item| item.eq_ignore_ascii_case(base))
}

/// `sub_filter` header filter: off/default удаляет Last-Modified и ETag,
/// on сохраняет Last-Modified и переводит strong ETag в weak (nginx
/// `ngx_http_weak_etag`), как бы ни закончилась замена в теле.
fn apply_sub_filter_headers(headers: &mut HeaderMap, keep_last_modified: bool) {
    if !keep_last_modified {
        headers.remove(header::LAST_MODIFIED);
        headers.remove(header::ETAG);
        return;
    }
    weaken_etags(headers);
}

/// `ngx_http_weak_etag`: strong ETag в кавычках получает префикс `W/`, уже
/// weak остаётся как есть, ETag не в кавычках (или пустой) удаляется.
fn weaken_etags(headers: &mut HeaderMap) {
    let values: Vec<HeaderValue> = headers.get_all(header::ETAG).iter().cloned().collect();
    if values.is_empty() {
        return;
    }
    headers.remove(header::ETAG);
    for value in values {
        let bytes = value.as_bytes();
        if bytes.len() > 2 && bytes.starts_with(b"W/") {
            headers.append(header::ETAG, value);
            continue;
        }
        // ngx_http_weak_etag: ETag не в кавычках (например, мусор от
        // upstream) не ослабляется, а удаляется.
        if bytes.first() != Some(&b'"') {
            continue;
        }
        let mut weak = Vec::with_capacity(bytes.len() + 2);
        weak.extend_from_slice(b"W/");
        weak.extend_from_slice(bytes);
        if let Ok(weak) = HeaderValue::from_bytes(&weak) {
            headers.append(header::ETAG, weak);
        }
    }
}

/// `ngx_http_addition_header_filter`: clear Accept-Ranges и weak ETag.
/// Content-Length не удаляется: NGINR пересчитывает его ниже по фактически
/// собранному телу (см. комментарий в `edit_body_inner`).
fn apply_addition_filter_headers(headers: &mut HeaderMap) {
    headers.remove(header::ACCEPT_RANGES);
    weaken_etags(headers);
}

/// В nginx пустое значение `before_body`/`after_body` (`len == 0`) не включает
/// addition filter; `Option::Some("")` в `BodyEdit` ведёт себя так же.
/// Шаблон с `$` включает фильтр даже если литеральный слот пуст: URI станет
/// известен только после раскрытия на запрос.
fn addition_configured(edit: &BodyEdit) -> bool {
    addition_side_configured(edit.before.as_deref(), edit.before_template.as_ref())
        || addition_side_configured(edit.after.as_deref(), edit.after_template.as_ref())
}

fn addition_side_configured(
    literal: Option<&str>,
    template: Option<&crate::vars::Template>,
) -> bool {
    template.is_some() || literal.is_some_and(|uri| !uri.is_empty())
}

/// Литеральный URI или раскрытый шаблон. Небезопасный результат (не `/…`,
/// схема, выход из корня) дальше отсекает `locate_uri` как промах файла.
fn addition_side_uri(
    literal: Option<&str>,
    template: Option<&crate::vars::Template>,
    edit: &BodyEdit,
) -> Option<String> {
    if let Some(template) = template {
        let captures = Default::default();
        return Some(
            template
                .expand_with(|name| addition_request_variable(edit, name), &captures)
                .unwrap_or_default(),
        );
    }
    literal.map(str::to_string)
}

/// Переменные, доступные `add_before_body`/`add_after_body` из снимка
/// `BodyEdit.ssi_request`. Неизвестные имена раскрываются в пустую строку.
fn addition_request_variable(edit: &BodyEdit, name: &str) -> String {
    let snap = &edit.ssi_request;
    match name {
        "uri" | "document_uri" => snap.uri.clone(),
        "args" | "query_string" => snap.args.clone(),
        "request_uri" => snap.request_uri.clone(),
        "request_method" => snap.method.clone(),
        "document_root" => snap.document_root.clone(),
        _ => {
            let Some(suffix) = name.strip_prefix("http_") else {
                return String::new();
            };
            let normalize = |byte: u8| {
                if byte == b'-' {
                    b'_'
                } else {
                    byte.to_ascii_lowercase()
                }
            };
            let wanted: Vec<u8> = suffix.bytes().map(normalize).collect();
            let mut out = String::new();
            for (key, value) in &snap.headers {
                if key.len() != wanted.len() {
                    continue;
                }
                if !key
                    .bytes()
                    .zip(wanted.iter())
                    .all(|(byte, want)| normalize(byte) == *want)
                {
                    continue;
                }
                if !out.is_empty() {
                    out.push_str(", ");
                }
                out.push_str(value);
            }
            out
        }
    }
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
        trailers: None,
    }
    .boxed();
    Response::from_parts(parts, body)
}
fn substitute(
    body: &[u8],
    filters: &[crate::config::SubFilter],
    once: bool,
    count_all: bool,
) -> (Vec<u8>, usize, usize) {
    let mut usable: Vec<(&[u8], &[u8])> = Vec::with_capacity(filters.len());
    for filter in filters {
        let Some(search) = filter.search.as_static() else {
            continue;
        };
        let Some(replacement) = filter.replacement.as_static() else {
            continue;
        };
        // Раскрытый шаблон поиска может оказаться пустым: nginx dynamic
        // branch пропускает такой фильтр целиком (и не считает его в once).
        if search.is_empty() {
            continue;
        }
        usable.push((search.as_bytes(), replacement.as_bytes()));
    }
    if usable.is_empty() {
        return (body.to_vec(), 0, 0);
    }
    let (next, replacements) = scan_replace(body, &usable, once);
    let occurrences = if once && count_all {
        scan_replace(body, &usable, false).1
    } else {
        replacements
    };
    (next, replacements, occurrences)
}

/// Один лево-правый проход по исходному телу, как в `ngx_http_sub_parse`:
/// в каждой позиции проверяются все пары в порядке конфигурации, побеждает
/// первая совпавшая. Замена не сканируется повторно. При `once` каждая пара
/// применяется не более одного раза (nginx ведёт `ctx->sub[i].data`).
fn scan_replace(body: &[u8], filters: &[(&[u8], &[u8])], once: bool) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(body.len());
    let mut applied = vec![false; filters.len()];
    let mut remaining = filters.len();
    let mut replacements = 0usize;
    let mut index = 0usize;
    while index < body.len() {
        if once && remaining == 0 {
            out.extend_from_slice(&body[index..]);
            break;
        }
        let mut chosen = None;
        for (slot, (search, _)) in filters.iter().enumerate() {
            if once && applied[slot] {
                continue;
            }
            if index + search.len() > body.len() {
                continue;
            }
            if body[index..index + search.len()].eq_ignore_ascii_case(search) {
                chosen = Some(slot);
                break;
            }
        }
        let Some(slot) = chosen else {
            out.push(body[index]);
            index += 1;
            continue;
        };
        let (search, replacement) = filters[slot];
        out.extend_from_slice(replacement);
        index += search.len();
        replacements += 1;
        if once && !applied[slot] {
            applied[slot] = true;
            remaining -= 1;
        }
    }
    (out, replacements)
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
    trailers: Option<HeaderMap>,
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
                        Err(frame) => {
                            if let Ok(map) = frame.into_trailers() {
                                this.trailers = Some(map);
                            }
                            this.phase = GluePhase::Suffix;
                        }
                    },
                },
                GluePhase::Suffix => {
                    if this.suffix.is_empty() {
                        this.phase = GluePhase::Done;
                        if let Some(map) = this.trailers.take() {
                            return Poll::Ready(Some(Ok(Frame::trailers(map))));
                        }
                        return Poll::Ready(None);
                    }
                    let data = std::mem::take(&mut this.suffix);
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                GluePhase::Done => return Poll::Ready(None),
            }
        }
    }
}
