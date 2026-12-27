use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use futures_util::stream::Stream;
use futures_util::TryStreamExt;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::{header, HeaderMap, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio_util::io::ReaderStream;

use crate::config::{
    DisableSymlinks, FileBase, Files, GzipStatic, HttpCore, IfModifiedSince, Location,
    LocationKind, Reply, TryItem,
};
use crate::extra;
use crate::reply::{self, Ranges};
use crate::trace;
use crate::vars;

use super::media::media_response;
use super::{
    empty_body, empty_full, prefix_matches, text_response, RespBody, StaticStreamSlot, H2_CHUNK,
    SMALL_FILE, STREAM_FILE_CHUNK,
};

pub(super) static ROOTS: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashMap<PathBuf, std::sync::Arc<PathBuf>>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

#[cfg(unix)]
static ROOT_DIRS: std::sync::LazyLock<
    std::sync::RwLock<std::collections::HashMap<PathBuf, std::sync::Arc<std::fs::File>>>,
> = std::sync::LazyLock::new(|| std::sync::RwLock::new(std::collections::HashMap::new()));

/// Кэш мелких файлов: дескриптор, метаданные и уже прочитанное тело.
/// `small_file_cache_valid off` сверяет inode, mtime и `disable_symlinks`
/// на каждом попадании. Иначе сверка не чаще заданного окна, по умолчанию 500 мс.
static SMALL_CACHE: std::sync::LazyLock<std::sync::RwLock<SmallCache>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(SmallCache::new()));

const SMALL_CACHE_CAP: usize = 1024;

#[derive(Clone, Eq, PartialEq, Hash)]
struct SmallKey {
    base: PathBuf,
    path: PathBuf,
    mode: u8,
    from: Option<PathBuf>,
}

#[derive(Clone)]
struct SmallStamp {
    len: u64,
    modified: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[derive(Clone)]
struct ReadyHeaders {
    content_type: header::HeaderValue,
    content_length: header::HeaderValue,
    last_modified: header::HeaderValue,
    etag: Option<header::HeaderValue>,
    etag_on: bool,
}

#[derive(Clone)]
struct SmallHit {
    file: Arc<std::fs::File>,
    meta: std::fs::Metadata,
    body: Bytes,
    stamp: SmallStamp,
    headers: ReadyHeaders,
    checked_at: Instant,
}

struct SmallCache {
    map: std::collections::HashMap<SmallKey, SmallHit>,
}

impl SmallCache {
    fn new() -> Self {
        Self {
            map: std::collections::HashMap::new(),
        }
    }
}

#[derive(Clone, Copy)]
struct OpenHints {
    preread_candidate: bool,
}

fn open_hints(reply: &Reply, headers: &HeaderMap, head: bool) -> OpenHints {
    OpenHints {
        preread_candidate: !head
            && headers.get(header::RANGE).is_none()
            && !gzip_static_may_serve(reply, headers),
    }
}

fn should_preread_hints(hints: OpenHints, len: u64) -> bool {
    // Мелкий файл отдаём из уже прочитанного буфера и при `sendfile on`:
    // ядерный путь для 1 КиБ дороже одного чтения и ломает keep-alive RPS.
    hints.preread_candidate && len > 0 && len <= SMALL_FILE
}

pub(super) fn mapped_path(
    base: &FileBase,
    kind: &LocationKind,
    decoded: &str,
) -> Result<String, StatusCode> {
    match base {
        FileBase::Root(_) => Ok(decoded.to_string()),
        FileBase::Alias(_) => match kind {
            LocationKind::Regex { .. } => Err(StatusCode::INTERNAL_SERVER_ERROR),
            LocationKind::Exact(path) => {
                // Обычно exact-URI совпадает с путём location и даёт `/`;
                // после try_files r->uri может быть `path + candidate`, как в
                // nginx alias-location (`alias` = длина имени location).
                match decoded.strip_prefix(path.as_str()) {
                    Some("") | None => Ok("/".to_string()),
                    Some(rest) if rest.starts_with('/') => Ok(rest.to_string()),
                    // exact "/" + alias: nginx склеивает имя location ("/")
                    // с относительным путём файла, поэтому остаток без
                    // ведущего слеша — это путь внутри alias.
                    Some(rest) => Ok(format!("/{rest}")),
                }
            }
            LocationKind::Prefix { path, .. } => {
                Ok(strip_location_prefix(path, decoded).to_string())
            }
        },
    }
}

pub(super) fn strip_location_prefix<'a>(prefix: &str, path: &'a str) -> &'a str {
    if prefix == "/" {
        return path;
    }
    if path == prefix {
        return "/";
    }
    path.strip_prefix(prefix).unwrap_or("/")
}

pub(super) struct FileRead<'a> {
    pub(super) head: bool,
    pub(super) query: Option<&'a str>,
    pub(super) max_body: u64,
    pub(super) xslt: &'a [(String, String)],
}

pub(super) async fn static_answer(
    location: &Location,
    target_uri: &str,
    read: FileRead<'_>,
    headers: &HeaderMap,
    https: bool,
    live: &extra::Live,
    reply: &Reply,
) -> Response<RespBody> {
    let head = read.head;
    let referer = match headers.get(header::REFERER) {
        None => None,
        Some(value) => Some(value.to_str().unwrap_or("")),
    };
    if extra::referer_blocked(&location.extra, referer) {
        return text_response(StatusCode::FORBIDDEN);
    }
    if location.extra.stub_status {
        return page_response(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            extra::stub_body(live),
            head,
        );
    }
    let path = if let Some(secret) = &location.extra.secure {
        match extra::unlock_uri(target_uri, secret) {
            Ok(path) => path,
            Err(()) => return text_response(StatusCode::FORBIDDEN),
        }
    } else {
        target_uri.to_string()
    };
    let Some(files) = &location.files else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut relative = match mapped_path(&files.base, &location.kind, &path) {
        Ok(relative) => relative,
        Err(status) => return error_response(files, status, head, reply, headers).await,
    };
    // Совместимость: exact-location не перенаправляется на `path/` (такой URI
    // уже не попал бы в него). Если его URI отображается на каталог, отдаём
    // первый существующий index статически, как это делал прежний runtime.
    if matches!(location.kind, LocationKind::Exact(_)) && !path.ends_with('/') {
        if let Ok(base) = cached_root(files.base.path()).await {
            if let Ok(directory) = join_decoded(&base, &relative) {
                if existing_dir_checked(&reply.core, &base, &directory)
                    .await
                    .unwrap_or(false)
                {
                    for name in &files.index {
                        if name.starts_with('/') {
                            continue;
                        }
                        let candidate_uri = format!("{}/{}", path.trim_end_matches('/'), name);
                        let Ok(candidate_rel) =
                            mapped_path(&files.base, &location.kind, &candidate_uri)
                        else {
                            continue;
                        };
                        let Ok(candidate) = join_decoded(&base, &candidate_rel) else {
                            continue;
                        };
                        if existing_file_checked(&reply.core, &base, &candidate)
                            .await
                            .unwrap_or(None)
                            .is_some()
                        {
                            relative = candidate_rel;
                            break;
                        }
                    }
                }
            }
        }
    }
    let response = open_mapped(
        files,
        &relative,
        &location.extra,
        &path,
        read,
        reply,
        headers,
    )
    .await;
    stamp_userid(response, &location.extra, https, headers)
}

pub(super) async fn open_mapped(
    files: &Files,
    relative: &str,
    spec: &extra::Extra,
    uri: &str,
    read: FileRead<'_>,
    reply: &Reply,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let mut open = trace::start_child("static.open", trace::SpanKind::Internal);
    if open.is_recording() {
        open.set_str("url.path", relative.to_string());
    }
    let response = open_mapped_inner(files, relative, spec, uri, read, reply, headers).await;
    let status = response.status();
    if open.is_recording() {
        open.set_i64("http.response.status_code", i64::from(status.as_u16()));
        if let Some(len) = response
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<i64>().ok())
        {
            open.set_i64("http.response.body.size", len);
        }
        if status == StatusCode::NOT_FOUND {
            open.record_error("not_found");
        } else if status.is_server_error() {
            open.record_error("static_open");
        } else if status.is_client_error() {
            open.record_error("bad_request");
        } else {
            open.set_bool("static.found", true);
        }
    }
    open.finish();
    response
}

pub(super) async fn open_mapped_inner(
    files: &Files,
    relative: &str,
    spec: &extra::Extra,
    uri: &str,
    read: FileRead<'_>,
    reply: &Reply,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let FileRead {
        head,
        query,
        max_body,
        xslt,
    } = read;
    let base = match cached_root(files.base.path()).await {
        Ok(base) => base,
        Err(()) => return error_response(files, StatusCode::NOT_FOUND, head, reply, headers).await,
    };
    let candidate = match join_decoded(&base, relative) {
        Ok(path) => Arc::new(path),
        Err(status) => return error_response(files, status, head, reply, headers).await,
    };
    let mapped = match map_static(
        reply,
        Arc::clone(&base),
        Arc::clone(&candidate),
        !relative.ends_with('/'),
        open_hints(reply, headers, head),
        spec,
        query,
    )
    .await
    {
        Ok(mapped) => mapped,
        Err(status) => return error_response(files, status, head, reply, headers).await,
    };
    match mapped {
        MappedStatic::Missing => {
            error_response(files, StatusCode::NOT_FOUND, head, reply, headers).await
        }
        MappedStatic::Dir => {
            if spec.random_index {
                return match extra::random_regular(&base, &candidate).await {
                    Ok(path) => {
                        file_response(&base, path, head, StatusCode::OK, reply, headers).await
                    }
                    Err(status) => text_response(status),
                };
            }
            if spec.autoindex {
                return match extra::autoindex(&base, &candidate, uri, query, spec).await {
                    Ok(page) => page_response(StatusCode::OK, page.content_type, page.body, head),
                    Err(status) => error_response(files, status, head, reply, headers).await,
                };
            }
            // Каталог существует, но index не найден (index-модуль вернул
            // NGX_DECLINED): nginx отдаёт 403, если autoindex выключен.
            error_response(files, StatusCode::FORBIDDEN, head, reply, headers).await
        }
        MappedStatic::File(opened) => {
            if let Some(response) =
                media_response(&base, &reply.core, &opened.path, spec, query, head).await
            {
                return response;
            }
            if spec.image != extra::ImageFilter::Off {
                return filtered_file(&base, &reply.core, &opened.path, spec, head, max_body).await;
            }
            let content_kind = content_type(&opened.path, &reply.types);
            if !spec.xslt.is_empty() && type_matches(content_kind, &spec.xslt_types) {
                return transformed_file(
                    &base,
                    &opened.path,
                    spec,
                    xslt,
                    head,
                    max_body,
                    reply,
                    headers,
                )
                .await;
            }
            file_response_opened(&base, *opened, head, StatusCode::OK, reply, headers).await
        }
    }
}

pub(super) fn stamp_userid(
    mut response: Response<RespBody>,
    spec: &extra::Extra,
    https: bool,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok());
    let Some(value) = extra::userid_cookie(&spec.userid, https, cookie) else {
        return response;
    };
    if let Ok(value) = header::HeaderValue::from_str(&value) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    if let Some(p3p) = spec.userid.p3p.as_deref() {
        if let Ok(value) = header::HeaderValue::from_str(p3p) {
            response
                .headers_mut()
                .insert(header::HeaderName::from_static("p3p"), value);
        }
    }
    response
}

pub(super) fn empty_status(status: StatusCode) -> Response<RespBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from_static("0"),
    );
    response
}

pub(super) fn page_response(
    status: StatusCode,
    content_type: &'static str,
    body: String,
    head: bool,
) -> Response<RespBody> {
    let bytes = Bytes::from(body);
    let len = bytes.len();
    let payload = if head { Bytes::new() } else { bytes };
    let mut response = Response::new(empty_full(payload));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

/// Решение precontent/контент-фазы ROUTE-03.
pub(super) enum PreContent {
    /// Продолжить с обработчиком location; `uri` — URI после try_files.
    Proceed { uri: String },
    /// Внутренний redirect (новый поиск location, rewrite и access).
    Redirect { uri: String, args: String },
    /// Завершить запрос кодом (error_page обслуживается вызывающим).
    Error(StatusCode),
}

pub(super) enum TryFilesResult {
    Status(StatusCode),
    Redirect { uri: String, args: String },
    File(String),
    Dir(String),
}

/// Раскрыть переменные nginx в элементе try_files через тот же runtime, что
/// `rewrite`/`fastcgi_param`. `$fastcgi_script_name`/`$fastcgi_path_info` видят
/// fastcgi_split_path_info текущего location (важно для Debian snippet с
/// `try_files $fastcgi_script_name =404;`).
pub(super) fn try_text(text: &str, req: &mut vars::Req<'_>) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len() + req.uri.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'$' {
            let Some(ch) = text[at..].chars().next() else {
                break;
            };
            out.push(ch);
            at += ch.len_utf8();
            continue;
        }
        let rest = &text[at + 1..];
        let name_len = rest
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            .count();
        let name = &rest[..name_len];
        if name.is_empty() {
            out.push('$');
            at += 1;
            continue;
        }
        out.push_str(&req.get(name));
        at += 1 + name_len;
    }
    out
}

/// Перевести кандидата try_files (абсолютный URI-путь) в URI и путь
/// относительно `root`/`alias`. Для root URI и путь совпадают; alias
/// отрезает префикс location, а кандидат вне префикса приклеивается к нему
/// так, чтобы повторное `mapped_path` дало тот же файл.
pub(super) fn try_candidate_mapping(
    base: &FileBase,
    kind: &LocationKind,
    candidate: &str,
) -> (String, String) {
    match base {
        FileBase::Root(_) => (candidate.to_string(), candidate.to_string()),
        FileBase::Alias(_) => match kind {
            LocationKind::Prefix { path, .. } => {
                if prefix_matches(path, candidate) {
                    (
                        candidate.to_string(),
                        strip_location_prefix(path, candidate).to_string(),
                    )
                } else {
                    let joined = format!(
                        "{}/{}",
                        path.trim_end_matches('/'),
                        candidate.trim_start_matches('/')
                    );
                    let uri = if joined.starts_with('/') {
                        joined
                    } else {
                        format!("/{joined}")
                    };
                    let relative = strip_location_prefix(path, &uri).to_string();
                    (uri, relative)
                }
            }
            LocationKind::Exact(path) => {
                let uri = format!("{}{}", path.trim_end_matches('/'), candidate);
                let uri = if uri.is_empty() { "/".to_string() } else { uri };
                let relative = if let Some(rest) = uri.strip_prefix(path.as_str()) {
                    if rest.is_empty() {
                        "/".to_string()
                    } else if rest.starts_with('/') {
                        rest.to_string()
                    } else {
                        "/".to_string()
                    }
                } else {
                    "/".to_string()
                };
                (uri, relative)
            }
            // alias у regex-location отклоняется парсером.
            LocationKind::Regex { .. } => (candidate.to_string(), candidate.to_string()),
        },
    }
}

pub(super) async fn resolve_try_files(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    req: &mut vars::Req<'_>,
) -> Result<TryFilesResult, StatusCode> {
    let uri = req.uri.clone();
    // Если корень не существует/недоступен, ни один кандидат не совпадает,
    // но последний fallback (URI/код) всё равно должен сработать.
    let base = cached_root(files.base.path()).await.ok();
    for item in &files.try_files {
        match item {
            TryItem::Status(code) => {
                return Ok(TryFilesResult::Status(
                    StatusCode::from_u16(*code).unwrap_or(StatusCode::NOT_FOUND),
                ));
            }
            TryItem::Fallback(template) => {
                let expanded = try_text(template, req);
                let (path, query) = match expanded.split_once('?') {
                    Some((path, query)) => (path, Some(query)),
                    None => (expanded.as_str(), None),
                };
                if !path.starts_with('/')
                    || path.contains(['\\', '\0'])
                    || path.split('/').any(|part| part == "." || part == "..")
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                // Как ngx_http_split_args: параметры fallback-URI заменяют
                // исходные args целиком; без `?` они очищаются. Сохранить
                // исходные можно только явным `?$args`.
                let args = query.unwrap_or("").to_string();
                return Ok(TryFilesResult::Redirect {
                    uri: path.to_string(),
                    args,
                });
            }
            TryItem::Uri | TryItem::UriDir => {
                let Some(base) = &base else {
                    continue;
                };
                let relative = mapped_path(&files.base, kind, &uri)?;
                let candidate = join_decoded(base, &relative)?;
                let found = if matches!(item, TryItem::Uri) {
                    existing_file_checked(core, base, &candidate)
                        .await?
                        .is_some()
                } else {
                    existing_dir_checked(core, base, &candidate).await?
                };
                if !found {
                    continue;
                }
                return Ok(if matches!(item, TryItem::Uri) {
                    TryFilesResult::File(uri.clone())
                } else {
                    TryFilesResult::Dir(uri.clone())
                });
            }
            TryItem::File(template) | TryItem::FileDir(template) => {
                let expanded = try_text(template, req);
                if !expanded.starts_with('/') {
                    continue;
                }
                let (new_uri, relative) = try_candidate_mapping(&files.base, kind, &expanded);
                let Some(base) = &base else {
                    continue;
                };
                let candidate = join_decoded(base, &relative)?;
                let found = if matches!(item, TryItem::File(_)) {
                    existing_file_checked(core, base, &candidate)
                        .await?
                        .is_some()
                } else {
                    existing_dir_checked(core, base, &candidate).await?
                };
                if !found {
                    continue;
                }
                return Ok(if matches!(item, TryItem::File(_)) {
                    TryFilesResult::File(new_uri)
                } else {
                    TryFilesResult::Dir(new_uri)
                });
            }
        }
    }
    Err(StatusCode::NOT_FOUND)
}

/// Index-модуль: ищет кандидатов только для URI, заканчивающегося `/`.
/// Возвращает URI для внутреннего redirect (авторские args сохраняются) или
/// None, если ни один индекс не найден.
pub(super) async fn resolve_index(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    uri: &str,
) -> Result<Option<String>, StatusCode> {
    let current = if uri.is_empty() { "/" } else { uri };
    let base = cached_root(files.base.path()).await.ok();
    let mut dir_checked = false;
    for name in &files.index {
        if name.starts_with('/') {
            // nginx: абсолютный index — сразу internal redirect, без stat.
            return Ok(Some(name.clone()));
        }
        let Some(base) = &base else {
            return Err(StatusCode::NOT_FOUND);
        };
        if !dir_checked {
            let relative = mapped_path(&files.base, kind, current)?;
            let directory = join_decoded(base, &relative)?;
            if !existing_dir_checked(core, base, &directory).await? {
                return Err(StatusCode::NOT_FOUND);
            }
            dir_checked = true;
        }
        let candidate_uri = format!("{current}{name}");
        let relative = mapped_path(&files.base, kind, &candidate_uri)?;
        let candidate = join_decoded(base, &relative)?;
        if existing_file_checked(core, base, &candidate)
            .await?
            .is_some()
        {
            return Ok(Some(candidate_uri));
        }
    }
    Ok(None)
}

pub(super) async fn directory_exists(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    uri: &str,
) -> Result<bool, StatusCode> {
    let Ok(base) = cached_root(files.base.path()).await else {
        return Ok(false);
    };
    let relative = mapped_path(&files.base, kind, uri)?;
    let candidate = join_decoded(&base, &relative)?;
    existing_dir_checked(core, &base, &candidate).await
}

/// Precontent-фаза: try_files, затем index. Index-модуль nginx — content-фазовый
/// обработчик, поэтому он работает только там, где нет собственного content
/// handler'а (proxy/grpc/app): для app-location'ов индекс подставляет
/// `fastcgi_index`/само приложение (например, `/folder/` + fastcgi_index).
pub(super) async fn precontent(
    files: &Files,
    kind: &LocationKind,
    core: &HttpCore,
    is_static: bool,
    random_index: bool,
    allow_index: bool,
    req: &mut vars::Req<'_>,
) -> Result<PreContent, StatusCode> {
    let mut current = req.uri.clone();
    let args = req.args.clone();
    let mut tried_dir = false;
    if !files.try_files.is_empty() {
        match resolve_try_files(files, kind, core, req).await? {
            TryFilesResult::Status(code) => return Ok(PreContent::Error(code)),
            TryFilesResult::Redirect { uri, args } => {
                return Ok(PreContent::Redirect { uri, args });
            }
            TryFilesResult::File(new_uri) => {
                return Ok(PreContent::Proceed { uri: new_uri });
            }
            TryFilesResult::Dir(new_uri) => {
                current = new_uri;
                tried_dir = true;
            }
        }
    }
    let trailing = current.is_empty() || current.ends_with('/');
    if is_static && allow_index && !random_index && trailing && !files.index.is_empty() {
        if let Some(new_uri) = resolve_index(files, kind, core, &current).await? {
            return Ok(PreContent::Redirect {
                uri: new_uri,
                args: args.to_string(),
            });
        }
    }
    // Каталог без завершающего `/`: для статического location nginx отдаёт
    // внешний 301. Здесь сохраняем прежнее поведение (сервис индекса) через
    // внутренний redirect; exact-location не перенаправляем — его URI не
    // должен попадать в другой location (обрабатывается в static_answer).
    let exact = matches!(kind, LocationKind::Exact(_));
    if (is_static || tried_dir)
        && !exact
        && !current.is_empty()
        && !current.ends_with('/')
        && directory_exists(files, kind, core, &current).await?
    {
        return Ok(PreContent::Redirect {
            uri: format!("{current}/"),
            args: args.to_string(),
        });
    }
    Ok(PreContent::Proceed { uri: current })
}

pub(super) const ERROR_PAGE_MAX_HOPS: u8 = 10;

pub(super) async fn error_response(
    files: &Files,
    status: StatusCode,
    head: bool,
    reply: &Reply,
    headers: &HeaderMap,
) -> Response<RespBody> {
    let mut status = status;
    let mut hops: u8 = 0;
    let mut recursion = reply.core.recursive_error_pages;
    loop {
        if let Some(page) = files.error_page.get(&status.as_u16()) {
            if let Ok(base) = cached_root(files.base.path()).await {
                if let Ok(candidate) = join_decoded(&base, page) {
                    if let Ok(Some(path)) =
                        existing_file_checked(&reply.core, &base, &candidate).await
                    {
                        return file_response(&base, path, head, status, reply, headers).await;
                    }
                }
            }
            if !recursion {
                // Без recursive_error_pages — прежнее поведение: исходный
                // статус и стандартное текстовое тело.
                return text_response(status);
            }
            hops = hops.saturating_add(1);
            if hops > ERROR_PAGE_MAX_HOPS {
                if status == StatusCode::INTERNAL_SERVER_ERROR {
                    return text_response(StatusCode::INTERNAL_SERVER_ERROR);
                }
                // Как исчерпание внутренних redirect'ов nginx: последняя
                // попытка отдать error_page 500, дальше — голый 500.
                status = StatusCode::INTERNAL_SERVER_ERROR;
                recursion = false;
                continue;
            }
            // Цель error_page не открылась: nginx получает 404 на внутреннем
            // redirect'е, и при recursive_error_pages on этот 404 снова идёт
            // через таблицу error_page.
            status = StatusCode::NOT_FOUND;
        } else {
            return text_response(status);
        }
    }
}

pub(super) async fn filtered_file(
    base: &Path,
    core: &HttpCore,
    path: &Path,
    spec: &extra::Extra,
    head: bool,
    max_body: u64,
) -> Response<RespBody> {
    let bytes = match read_capped_under(core, base, path, max_body).await {
        Ok(bytes) => bytes,
        Err(status) => return text_response(status),
    };
    let mode = spec.image;
    let encode = extra::ImageEncode {
        jpeg_quality: spec.jpeg_quality,
        webp_quality: spec.webp_quality,
        interlace: spec.image_interlace,
        transparency: spec.image_transparency,
    };
    let outcome = extra::filter_image_blocking(bytes, mode, encode).await;
    match outcome {
        Ok(Ok(extra::ImageOut::Empty)) => empty_status(StatusCode::NO_CONTENT),
        Ok(Ok(extra::ImageOut::Bytes { content_type, body })) => {
            bytes_response(StatusCode::OK, content_type, body, head)
        }
        Ok(Err(_)) => text_response(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        Err(_) => text_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn transformed_file(
    base: &Path,
    path: &Path,
    spec: &extra::Extra,
    params: &[(String, String)],
    head: bool,
    max_body: u64,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Response<RespBody> {
    if spec.xslt.is_empty() {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let meta = match tokio::fs::metadata(path).await {
        Ok(meta) => meta,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let modified = file_mtime(&meta);
    let len = meta.len();
    // not_modified идёт в nginx раньше xslt: 304/412 считаются по исходному
    // файлу до преобразования. 304 не проходит через xslt body filter и
    // сохраняет сильные исходные валидаторы.
    if let Some(status) = xslt_conditional_status(reply, request_headers, modified, len) {
        if status == StatusCode::NOT_MODIFIED {
            return not_modified_response(reply, modified, len);
        }
        return text_response(status);
    }
    // Для HEAD nginx отправляет заголовки до body filter: XSLT не выполняется,
    // Content-Type/Length и валидаторы остаются от исходного файла.
    if head {
        let mut response = Response::new(empty_body());
        *response.status_mut() = StatusCode::OK;
        let headers = response.headers_mut();
        if let Ok(value) = header::HeaderValue::from_str(content_type(path, &reply.types)) {
            headers.insert(header::CONTENT_TYPE, value);
        }
        if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
            headers.insert(header::CONTENT_LENGTH, value);
        }
        set_static_validators(headers, reply, StatusCode::OK, modified, len);
        return response;
    }
    let doc = match read_capped_under(&reply.core, base, path, max_body).await {
        Ok(bytes) => bytes,
        Err(status) => return text_response(status),
    };
    let Ok(mut doc) = String::from_utf8(doc) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut last = None;
    for sheet_path in &spec.xslt {
        let sheet = match read_capped(sheet_path, STYLESHEET_CAP).await {
            Ok(bytes) => bytes,
            Err(_) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
        };
        let Ok(sheet) = String::from_utf8(sheet) else {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        let dir = sheet_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let outcome = match spec.xml_entities.clone() {
            Some(entities) => {
                extra::transform_xml_blocking_with_entities(
                    dir,
                    sheet,
                    doc.clone(),
                    params.to_vec(),
                    Some(entities),
                )
                .await
            }
            None => extra::transform_xml_blocking(dir, sheet, doc.clone(), params.to_vec()).await,
        };
        match outcome {
            Ok(Ok(out)) => {
                doc = out.body.clone();
                last = Some(out);
            }
            Ok(Err(_)) | Err(_) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
    let Some(out) = last else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut response = bytes_response(
        StatusCode::OK,
        &out.content_type,
        out.body.into_bytes(),
        false,
    );
    set_xslt_validators(response.headers_mut(), spec, reply, modified, len);
    response
}

/// Условия запроса для XSLT-ответа по исходному файлу, как в
/// `ngx_http_not_modified_filter_module` (он выполняется до xslt-фильтра).
pub(super) fn xslt_conditional_status(
    reply: &Reply,
    headers: &HeaderMap,
    modified: i64,
    len: u64,
) -> Option<StatusCode> {
    if headers.contains_key(header::IF_UNMODIFIED_SINCE) {
        let ius = headers
            .get(header::IF_UNMODIFIED_SINCE)
            .and_then(|value| value.to_str().ok())
            .and_then(reply::parse_http_date)
            .unwrap_or(-1);
        if ius < modified {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    }
    if let Some(value) = headers.get(header::IF_MATCH) {
        let etag = reply.core.etag.then(|| static_etag(modified, len));
        if !etag_matches(value, etag.as_deref(), false) {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    }

    let ims_present = headers.contains_key(header::IF_MODIFIED_SINCE);
    let inm_present = headers.contains_key(header::IF_NONE_MATCH);
    if !ims_present && !inm_present {
        return None;
    }
    if ims_present && xslt_if_modified(reply, headers, modified) {
        return None;
    }
    if let Some(value) = headers.get(header::IF_NONE_MATCH) {
        let etag = reply.core.etag.then(|| static_etag(modified, len));
        if !etag_matches(value, etag.as_deref(), true) {
            return None;
        }
    }
    Some(StatusCode::NOT_MODIFIED)
}

pub(super) fn xslt_if_modified(reply: &Reply, headers: &HeaderMap, modified: i64) -> bool {
    if matches!(reply.core.if_modified_since, IfModifiedSince::Off) {
        return true;
    }
    let ims = headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(|value| value.to_str().ok())
        .and_then(reply::parse_http_date)
        .unwrap_or(-1);
    if ims == modified {
        return false;
    }
    matches!(reply.core.if_modified_since, IfModifiedSince::Exact) || ims < modified
}

/// Проверка `If-Match`/`If-None-Match` по алгоритму nginx: при weak
/// сравниваются теги без `W/`, при strong — строки целиком.
pub(super) fn etag_matches(value: &header::HeaderValue, etag: Option<&str>, weak: bool) -> bool {
    let Ok(list) = value.to_str() else {
        return false;
    };
    let bytes = list.as_bytes();
    if bytes == b"*" {
        return true;
    }
    let Some(mut etag) = etag else {
        return false;
    };
    if weak {
        etag = etag.strip_prefix("W/").unwrap_or(etag);
    }
    let wanted = etag.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        if weak && bytes.len() - start > 2 && bytes.get(start..start + 2) == Some(b"W/".as_slice())
        {
            start += 2;
        }
        if wanted.len() > bytes.len() - start {
            return false;
        }
        if bytes.get(start..start + wanted.len()) != Some(wanted) {
            start = skip_etag(bytes, start);
            continue;
        }
        start += wanted.len();
        while start < bytes.len() && matches!(bytes[start], b' ' | b'\t') {
            start += 1;
        }
        if start == bytes.len() || bytes[start] == b',' {
            return true;
        }
        start = skip_etag(bytes, start);
    }
    false
}

pub(super) fn skip_etag(bytes: &[u8], mut start: usize) -> usize {
    while start < bytes.len() && bytes[start] != b',' {
        start += 1;
    }
    while start < bytes.len() && matches!(bytes[start], b' ' | b'\t' | b',') {
        start += 1;
    }
    start
}

/// `xslt_last_modified off` очищает оба валидатора; `on` оставляет
/// Last-Modified и ослабляет ETag до `W/"..."`, как nginx.
pub(super) fn set_xslt_validators(
    headers: &mut HeaderMap,
    spec: &extra::Extra,
    reply: &Reply,
    modified: i64,
    len: u64,
) {
    if !spec.xslt_last_modified {
        headers.remove(header::LAST_MODIFIED);
        headers.remove(header::ETAG);
        return;
    }
    if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
        headers.insert(header::LAST_MODIFIED, value);
    }
    if reply.core.etag {
        if let Ok(value) =
            header::HeaderValue::from_str(&format!("W/{}", static_etag(modified, len)))
        {
            headers.insert(header::ETAG, value);
        }
    } else {
        headers.remove(header::ETAG);
    }
}

pub(super) fn type_matches(header_value: &str, types: &[String]) -> bool {
    let base = header_value.split(';').next().unwrap_or("").trim();
    types.iter().any(|item| item.eq_ignore_ascii_case(base))
}

pub(super) const STYLESHEET_CAP: u64 = 1024 * 1024;

pub(super) async fn read_capped_under(
    core: &HttpCore,
    base: &Path,
    path: &Path,
    max_body: u64,
) -> Result<Vec<u8>, StatusCode> {
    let mut file = open_under(core, base, path).await?;
    read_open_capped(&mut file, max_body).await
}

pub(super) async fn read_capped(path: &Path, max_body: u64) -> Result<Vec<u8>, StatusCode> {
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    read_open_capped(&mut file, max_body).await
}

async fn read_open_capped(
    file: &mut tokio::fs::File,
    max_body: u64,
) -> Result<Vec<u8>, StatusCode> {
    let len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if len > max_body {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = match file.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) => {
                tracing::error!(%err, "файл не открыт");
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
        };
        if buf.len() as u64 + read as u64 > max_body {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        buf.extend_from_slice(&chunk[..read]);
    }
    Ok(buf)
}

pub(super) fn bytes_response(
    status: StatusCode,
    content_type: &str,
    body: Vec<u8>,
    head: bool,
) -> Response<RespBody> {
    let len = body.len();
    let payload = if head {
        Bytes::new()
    } else {
        Bytes::from(body)
    };
    let mut response = Response::new(empty_full(payload));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if let Ok(value) = header::HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

/// Прикрепить `static.stream` к успешному файловому ответу: завершится он
/// только вместе с `AccessBody`, когда станут известны фактические байты.
/// Для ошибочного ответа (файл не доехал до тела) спан закрывается сразу.
pub(super) fn attach_static_stream(
    mut stream: trace::Span,
    mut response: Response<RespBody>,
    range: Option<(u64, u64)>,
    gzip: bool,
) -> Response<RespBody> {
    let status = response.status();
    // Файл мог быть прочитан и для error_page с кодом 4xx: тело у него есть
    // и байты считает AccessBody. 5xx здесь — ошибка чтения/проверки файла,
    // до фактической отдачи такого тела дело не дошло.
    let transfer = !status.is_server_error();
    if transfer {
        if stream.is_recording() {
            stream.set_i64("http.response.status_code", i64::from(status.as_u16()));
            if let Some((start, end)) = range {
                stream.set_i64("range.start", i64::try_from(start).unwrap_or(i64::MAX));
                stream.set_i64("range.end", i64::try_from(end).unwrap_or(i64::MAX));
            }
            if gzip {
                stream.set_str("content.encoding", "gzip".to_string());
            }
            response
                .extensions_mut()
                .insert(StaticStreamSlot::new(stream));
        }
    } else {
        if stream.is_recording() {
            stream.set_i64("http.response.status_code", i64::from(status.as_u16()));
            stream.record_error("static_stream");
        }
        stream.finish();
    }
    response
}

/// mtime файла в секундах Unix epoch (как `time_t` в nginx).
pub(crate) fn file_mtime(meta: &std::fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mtime()
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}

/// ETag статики в формате nginx: `"<mtime в hex>-<длина в hex>"`.
pub(crate) fn static_etag(modified: i64, len: u64) -> String {
    format!("\"{modified:x}-{len:x}\"")
}

pub(super) fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    for value in headers.get_all(header::IF_NONE_MATCH).iter() {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for token in text.split(',') {
            let token = token.trim();
            if token == "*" {
                return true;
            }
            let tag = token.strip_prefix("W/").unwrap_or(token);
            if tag == etag {
                return true;
            }
        }
    }
    false
}

/// Семантика `ngx_http_not_modified_filter_module` для static 200-ответа.
/// Сначала IMS (если он есть и говорит «изменён» — полный ответ, даже при
/// совпавшем If-None-Match), затем weak-сравнение If-None-Match с ETag.
pub(super) fn is_not_modified(
    reply: &Reply,
    request_headers: &HeaderMap,
    modified: i64,
    len: u64,
) -> bool {
    let ims_present = request_headers.contains_key(header::IF_MODIFIED_SINCE);
    let inm_present = request_headers.contains_key(header::IF_NONE_MATCH);
    if !ims_present && !inm_present {
        return false;
    }
    if ims_present {
        let ims = request_headers
            .get(header::IF_MODIFIED_SINCE)
            .and_then(|value| value.to_str().ok())
            .and_then(reply::parse_http_date);
        let changed = match (reply.core.if_modified_since, ims) {
            (IfModifiedSince::Off, _) => true,
            (IfModifiedSince::Exact, Some(ims)) => ims != modified,
            (IfModifiedSince::Before, Some(ims)) => ims < modified,
            (_, None) => true,
        };
        if changed {
            return false;
        }
    }
    if inm_present {
        if !reply.core.etag {
            return false;
        }
        if !if_none_match_matches(request_headers, &static_etag(modified, len)) {
            return false;
        }
    }
    true
}

pub(super) fn set_static_validators(
    headers: &mut HeaderMap,
    reply: &Reply,
    status: StatusCode,
    modified: i64,
    len: u64,
) {
    // Как header filter nginx: Last-Modified только у 200/206/304.
    if matches!(
        status,
        StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
    ) {
        if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
            headers.insert(header::LAST_MODIFIED, value);
        }
    }
    if reply.core.etag {
        if let Ok(value) = header::HeaderValue::from_str(&static_etag(modified, len)) {
            headers.insert(header::ETAG, value);
        }
    }
}

pub(super) fn not_modified_response(reply: &Reply, modified: i64, len: u64) -> Response<RespBody> {
    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    set_static_validators(
        response.headers_mut(),
        reply,
        StatusCode::NOT_MODIFIED,
        modified,
        len,
    );
    response
}

/// Ответ `empty_gif`: точные 43 байта image/gif, Last-Modified из nginx и
/// отсутствие ETag. Условные заголовки обрабатываются как
/// `ngx_http_not_modified_filter_module` (у empty_gif он не отключён).
pub(super) fn empty_gif_response(
    head: bool,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Response<RespBody> {
    let modified = extra::EMPTY_GIF_MODIFIED;
    let parsed_date = |name: header::HeaderName| {
        request_headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .and_then(reply::parse_http_date)
    };
    if request_headers.contains_key(header::IF_UNMODIFIED_SINCE) {
        let iums = parsed_date(header::IF_UNMODIFIED_SINCE).unwrap_or(-1);
        if iums < modified {
            return text_response(StatusCode::PRECONDITION_FAILED);
        }
    }
    if let Some(value) = request_headers.get(header::IF_MATCH) {
        if value.as_bytes() != b"*" {
            return text_response(StatusCode::PRECONDITION_FAILED);
        }
    }
    let full = || {
        let mut response =
            bytes_response(StatusCode::OK, "image/gif", extra::EMPTY_GIF.to_vec(), head);
        if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
            response.headers_mut().insert(header::LAST_MODIFIED, value);
        }
        response
    };
    let has_ims = request_headers.contains_key(header::IF_MODIFIED_SINCE);
    let has_inm = request_headers.contains_key(header::IF_NONE_MATCH);
    if !has_ims && !has_inm {
        return full();
    }
    if has_ims {
        let parsed = parsed_date(header::IF_MODIFIED_SINCE).unwrap_or(-1);
        let changed = match reply.core.if_modified_since {
            IfModifiedSince::Off => true,
            IfModifiedSince::Exact => parsed != modified,
            IfModifiedSince::Before => parsed < modified,
        };
        if changed {
            return full();
        }
    }
    if has_inm {
        let star = request_headers
            .get(header::IF_NONE_MATCH)
            .is_some_and(|value| value.as_bytes() == b"*");
        if !star {
            return full();
        }
    }
    let mut response = Response::new(empty_body());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    if let Ok(value) = header::HeaderValue::from_str(&reply::http_date(modified)) {
        response.headers_mut().insert(header::LAST_MODIFIED, value);
    }
    response
}

struct OpenedReady {
    path: PathBuf,
    file: Option<std::fs::File>,
    meta: std::fs::Metadata,
    body: Option<Bytes>,
    ready_headers: Option<ReadyHeaders>,
}

enum MappedStatic {
    Missing,
    Dir,
    File(Box<OpenedReady>),
}

fn trace_child(parent: Option<&trace::TraceContext>, name: &'static str) -> trace::Span {
    match parent {
        Some(parent) => trace::start_child_with(parent, name, trace::SpanKind::Internal),
        None => trace::start_child(name, trace::SpanKind::Internal),
    }
}

async fn blocking_fs<T, F>(work: F) -> Result<T, StatusCode>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, StatusCode> + Send + 'static,
{
    if tokio::runtime::Handle::try_current()
        .map(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        .unwrap_or(false)
    {
        // Короткий локальный syscall на worker дешевле, чем `block_in_place`:
        // тот на каждый вызов отдаёт ядро через `spawn_blocking` и под нагрузкой
        // раздувает пул до сотен потоков.
        return work();
    }
    match tokio::task::spawn_blocking(work).await {
        Ok(result) => result,
        Err(err) => {
            tracing::error!(%err, "файловая задача");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

fn gzip_static_may_serve(reply: &Reply, headers: &HeaderMap) -> bool {
    match reply.gzip_static {
        GzipStatic::Off => false,
        GzipStatic::On => reply::accepts_gzip(headers),
        GzipStatic::Always => true,
    }
}

fn small_mode(mode: DisableSymlinks) -> u8 {
    match mode {
        DisableSymlinks::Off => 0,
        DisableSymlinks::On => 1,
        DisableSymlinks::IfNotOwner => 2,
    }
}

fn small_key(core: &HttpCore, base: &Path, path: &Path) -> SmallKey {
    SmallKey {
        base: base.to_path_buf(),
        path: path.to_path_buf(),
        mode: small_mode(core.disable_symlinks),
        from: core.disable_symlinks_from.clone(),
    }
}

fn small_stamp(meta: &std::fs::Metadata) -> SmallStamp {
    SmallStamp {
        len: meta.len(),
        modified: file_mtime(meta),
        #[cfg(unix)]
        mtime_nsec: {
            use std::os::unix::fs::MetadataExt;
            meta.mtime_nsec()
        },
        #[cfg(unix)]
        dev: {
            use std::os::unix::fs::MetadataExt;
            meta.dev()
        },
        #[cfg(unix)]
        ino: {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        },
    }
}

fn stamp_matches(left: &SmallStamp, right: &SmallStamp) -> bool {
    let same = left.len == right.len && left.modified == right.modified;
    #[cfg(unix)]
    {
        same && left.mtime_nsec == right.mtime_nsec
            && left.dev == right.dev
            && left.ino == right.ino
    }
    #[cfg(not(unix))]
    {
        same
    }
}

fn small_cache_hit(
    core: &HttpCore,
    base: &Path,
    path: &Path,
    hints: OpenHints,
    special: bool,
) -> Option<OpenedReady> {
    if special || !hints.preread_candidate {
        return None;
    }
    let key = small_key(core, base, path);
    let cached = {
        let guard = SMALL_CACHE.read().unwrap_or_else(|err| err.into_inner());
        guard.map.get(&key)?.clone()
    };
    if small_cache_within_valid(core, &cached) {
        return Some(OpenedReady {
            path: path.to_path_buf(),
            file: None,
            meta: cached.meta,
            body: Some(cached.body),
            ready_headers: Some(cached.headers),
        });
    }
    if !small_cache_fresh(core, base, path, &cached) {
        let mut guard = SMALL_CACHE.write().unwrap_or_else(|err| err.into_inner());
        guard.map.remove(&key);
        return None;
    }
    {
        let mut guard = SMALL_CACHE.write().unwrap_or_else(|err| err.into_inner());
        if let Some(entry) = guard.map.get_mut(&key) {
            entry.checked_at = Instant::now();
        }
    }
    Some(OpenedReady {
        path: path.to_path_buf(),
        file: None,
        meta: cached.meta,
        body: Some(cached.body),
        ready_headers: Some(cached.headers),
    })
}

pub(crate) fn forget_small_path(path: &Path) {
    let mut guard = SMALL_CACHE.write().unwrap_or_else(|err| err.into_inner());
    guard.map.retain(|key, _| key.path != path);
}

fn small_cache_within_valid(core: &HttpCore, cached: &SmallHit) -> bool {
    core.small_file_cache_valid
        .is_some_and(|valid| cached.checked_at.elapsed() < valid)
}

fn small_cache_fresh(core: &HttpCore, base: &Path, path: &Path, cached: &SmallHit) -> bool {
    if core.disable_symlinks != DisableSymlinks::Off {
        match resolve_under_checked_sync(core, base, path) {
            Ok(Some((_, kind))) if kind.is_file() => {}
            _ => return false,
        }
        let checked = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(_) => return false,
        };
        if checked.file_type().is_symlink() || !checked.is_file() {
            return false;
        }
        if !stamp_matches(&cached.stamp, &small_stamp(&checked)) {
            return false;
        }
        return same_opened_sync(cached.file.as_ref(), &cached.meta, path, &checked);
    }
    let current = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(_) => return false,
    };
    if !current.is_file() {
        return false;
    }
    if !stamp_matches(&cached.stamp, &small_stamp(&current)) {
        return false;
    }
    #[cfg(windows)]
    {
        same_opened_sync(cached.file.as_ref(), &cached.meta, path, &current)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

fn opened_file_mut(opened: &mut OpenedReady) -> Result<&mut std::fs::File, StatusCode> {
    opened
        .file
        .as_mut()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn build_ready_headers(
    path: &Path,
    meta: &std::fs::Metadata,
    types: &crate::config::ContentTypes,
    etag_on: bool,
) -> ReadyHeaders {
    let content_type = header::HeaderValue::from_str(content_type(path, types))
        .unwrap_or_else(|_| header::HeaderValue::from_static("application/octet-stream"));
    let content_length = header::HeaderValue::from_str(&meta.len().to_string())
        .unwrap_or_else(|_| header::HeaderValue::from_static("0"));
    let modified = file_mtime(meta);
    let last_modified = header::HeaderValue::from_str(&reply::http_date(modified))
        .unwrap_or_else(|_| header::HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"));
    let etag = if etag_on {
        header::HeaderValue::from_str(&static_etag(modified, meta.len())).ok()
    } else {
        None
    };
    ReadyHeaders {
        content_type,
        content_length,
        last_modified,
        etag,
        etag_on,
    }
}

fn small_cache_store(
    core: &HttpCore,
    base: &Path,
    path: &Path,
    opened: &OpenedReady,
    types: &crate::config::ContentTypes,
) {
    let Some(body) = opened.body.as_ref() else {
        return;
    };
    let Some(file) = opened.file.as_ref() else {
        return;
    };
    let Ok(file) = file.try_clone() else {
        return;
    };
    let key = small_key(core, base, path);
    let hit = SmallHit {
        file: Arc::new(file),
        meta: opened.meta.clone(),
        body: body.clone(),
        stamp: small_stamp(&opened.meta),
        headers: build_ready_headers(path, &opened.meta, types, core.etag),
        checked_at: Instant::now(),
    };
    let mut guard = SMALL_CACHE.write().unwrap_or_else(|err| err.into_inner());
    if guard.map.len() >= SMALL_CACHE_CAP && !guard.map.contains_key(&key) {
        guard.map.clear();
    }
    guard.map.insert(key, hit);
}

fn read_small(file: &mut std::fs::File, len: u64) -> Result<Bytes, StatusCode> {
    let size = usize::try_from(len).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    file.seek(SeekFrom::Start(0)).map_err(|err| {
        tracing::error!(%err, "файл не открыт");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    let mut buf = vec![0u8; size];
    file.read_exact(&mut buf).map_err(|err| {
        tracing::error!(%err, "файл не открыт");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Bytes::from(buf))
}

/// Открыть уже проверенный путь и убедиться, что дескриптор указывает на тот же
/// объект под корнем. Проверка до `open` оставляет окно: между ними файл можно
/// заменить ссылкой наружу.
pub(super) async fn open_under(
    core: &HttpCore,
    base: &Path,
    path: &Path,
) -> Result<tokio::fs::File, StatusCode> {
    let opened = open_ready(
        core,
        &crate::config::ContentTypes::default(),
        base,
        path,
        OpenHints {
            preread_candidate: false,
        },
    )
    .await?;
    let Some(file) = opened.file else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    Ok(tokio::fs::File::from_std(file))
}

async fn open_ready(
    core: &HttpCore,
    types: &crate::config::ContentTypes,
    base: &Path,
    path: &Path,
    hints: OpenHints,
) -> Result<OpenedReady, StatusCode> {
    let parent = trace::current();
    let core = core.clone();
    let types = types.clone();
    let base = Arc::new(base.to_path_buf());
    let path = path.to_path_buf();
    blocking_fs(move || {
        if let Some(mut hit) = small_cache_hit(&core, &base, &path, hints, false) {
            refresh_ready_headers(&mut hit, &types, core.etag);
            return Ok(hit);
        }
        let mut opened = open_verify_sync(parent.as_ref(), &core, &base, &path)?;
        if !opened.meta.is_file() {
            return Err(StatusCode::NOT_FOUND);
        }
        if should_preread_hints(hints, opened.meta.len()) {
            let len = opened.meta.len();
            opened.body = Some(read_small(opened_file_mut(&mut opened)?, len)?);
            opened.ready_headers =
                Some(build_ready_headers(&path, &opened.meta, &types, core.etag));
            small_cache_store(&core, &base, &path, &opened, &types);
        }
        Ok(opened)
    })
    .await
}

fn refresh_ready_headers(
    opened: &mut OpenedReady,
    types: &crate::config::ContentTypes,
    etag_on: bool,
) {
    let stale = opened.ready_headers.as_ref().is_none_or(|headers| {
        headers.etag_on != etag_on
            || headers.content_type.as_bytes() != content_type(&opened.path, types).as_bytes()
    });
    if stale {
        opened.ready_headers = Some(build_ready_headers(
            &opened.path,
            &opened.meta,
            types,
            etag_on,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn map_static(
    reply: &Reply,
    base: Arc<PathBuf>,
    candidate: Arc<PathBuf>,
    allow_open: bool,
    hints: OpenHints,
    spec: &extra::Extra,
    query: Option<&str>,
) -> Result<MappedStatic, StatusCode> {
    let parent = trace::current();
    let core = reply.core.clone();
    let types = reply.types.clone();
    let special = spec.flv
        || spec.mp4
        || spec.image != extra::ImageFilter::Off
        || !spec.xslt.is_empty()
        || query.and_then(extra::query_start).is_some();
    blocking_fs(move || {
        if allow_open {
            if let Some(mut hit) = small_cache_hit(&core, &base, &candidate, hints, special) {
                refresh_ready_headers(&mut hit, &types, core.etag);
                return Ok(MappedStatic::File(Box::new(hit)));
            }
        }
        if core.disable_symlinks == DisableSymlinks::Off {
            return map_static_open_sync(
                parent.as_ref(),
                &core,
                &types,
                &base,
                &candidate,
                allow_open,
                hints,
                special,
            );
        }
        let resolve = trace_child(parent.as_ref(), "static.resolve");
        let resolved = resolve_under_checked_sync(&core, &base, &candidate);
        resolve.finish();
        let (path, kind) = match resolved? {
            Some(found) => found,
            None => return Ok(MappedStatic::Missing),
        };
        if kind.is_dir() {
            return Ok(MappedStatic::Dir);
        }
        if !kind.is_file() || !allow_open {
            return Ok(MappedStatic::Missing);
        }
        let mut opened = open_verify_sync(parent.as_ref(), &core, &base, &path)?;
        if !special && should_preread_hints(hints, opened.meta.len()) {
            let len = opened.meta.len();
            opened.body = Some(read_small(opened_file_mut(&mut opened)?, len)?);
            opened.ready_headers = Some(build_ready_headers(
                &candidate,
                &opened.meta,
                &types,
                core.etag,
            ));
            small_cache_store(&core, &base, &candidate, &opened, &types);
        }
        Ok(MappedStatic::File(Box::new(opened)))
    })
    .await
}

#[allow(clippy::too_many_arguments)]
fn map_static_open_sync(
    parent: Option<&trace::TraceContext>,
    core: &HttpCore,
    types: &crate::config::ContentTypes,
    base: &Path,
    candidate: &Path,
    allow_open: bool,
    hints: OpenHints,
    special: bool,
) -> Result<MappedStatic, StatusCode> {
    if !candidate.starts_with(base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut opened = match open_follow_sync(parent, core, base, candidate) {
        Ok(opened) => opened,
        Err(status) => {
            // Windows не открывает каталог через `File::open`: тип берём с metadata.
            if std::fs::metadata(candidate)
                .map(|meta| meta.is_dir())
                .unwrap_or(false)
            {
                return Ok(MappedStatic::Dir);
            }
            if status == StatusCode::NOT_FOUND {
                return Ok(MappedStatic::Missing);
            }
            return Err(status);
        }
    };
    if opened.meta.is_dir() {
        return Ok(MappedStatic::Dir);
    }
    if !opened.meta.is_file() || !allow_open {
        return Ok(MappedStatic::Missing);
    }
    if !special && should_preread_hints(hints, opened.meta.len()) {
        let len = opened.meta.len();
        opened.body = Some(read_small(opened_file_mut(&mut opened)?, len)?);
        opened.ready_headers = Some(build_ready_headers(
            candidate,
            &opened.meta,
            types,
            core.etag,
        ));
        small_cache_store(core, base, candidate, &opened, types);
    }
    Ok(MappedStatic::File(Box::new(opened)))
}

fn open_file_sync(base: &Path, path: &Path) -> io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        if let Ok(relative) = path.strip_prefix(base) {
            let relative = if relative.as_os_str().is_empty() {
                Path::new(".")
            } else {
                relative
            };
            let dir = root_dir_sync(base)?;
            let fd = rustix::fs::openat(
                dir.as_ref(),
                relative,
                rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(io::Error::from)?;
            return Ok(std::fs::File::from(fd));
        }
    }
    let _ = base;
    std::fs::File::open(path)
}

#[cfg(unix)]
fn root_dir_sync(base: &Path) -> io::Result<std::sync::Arc<std::fs::File>> {
    {
        let guard = ROOT_DIRS.read().unwrap_or_else(|err| err.into_inner());
        if let Some(found) = guard.get(base) {
            return Ok(std::sync::Arc::clone(found));
        }
    }
    let fd = rustix::fs::open(
        base,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let opened = std::sync::Arc::new(std::fs::File::from(fd));
    let mut guard = ROOT_DIRS.write().unwrap_or_else(|err| err.into_inner());
    Ok(std::sync::Arc::clone(
        guard
            .entry(base.to_path_buf())
            .or_insert_with(|| std::sync::Arc::clone(&opened)),
    ))
}

fn open_follow_sync(
    parent: Option<&trace::TraceContext>,
    core: &HttpCore,
    base: &Path,
    path: &Path,
) -> Result<OpenedReady, StatusCode> {
    let file = match open_file_sync(base, path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(StatusCode::NOT_FOUND),
        Err(err) => {
            if std::fs::metadata(path)
                .map(|meta| meta.is_dir())
                .unwrap_or(false)
            {
                return Err(StatusCode::NOT_FOUND);
            }
            tracing::error!(%err, "файл не открыт");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let verify = trace_child(parent, "static.verify");
    let checked = verify_opened_sync(&file, core, base, path);
    verify.finish();
    let meta = checked?;
    Ok(OpenedReady {
        path: path.to_path_buf(),
        file: Some(file),
        meta,
        body: None,
        ready_headers: None,
    })
}

fn open_verify_sync(
    parent: Option<&trace::TraceContext>,
    core: &HttpCore,
    base: &Path,
    path: &Path,
) -> Result<OpenedReady, StatusCode> {
    open_follow_sync(parent, core, base, path)
}

fn verify_opened_sync(
    file: &std::fs::File,
    core: &HttpCore,
    base: &Path,
    path: &Path,
) -> Result<std::fs::Metadata, StatusCode> {
    let opened = file.metadata().map_err(|err| {
        tracing::error!(%err, "файл не открыт");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    if core.disable_symlinks == DisableSymlinks::Off {
        // Как nginx при default: open следует по symlink, тип берётся с fstat.
        return Ok(opened);
    }
    if !opened.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }
    if !path_starts_with(path, base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    // `symlink_metadata` не следует по ссылке: если путь после `open`
    // подменили symlink наружу, имя больше не обычный файл.
    let checked_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(_) => return Err(StatusCode::NOT_FOUND),
    };
    if checked_meta.file_type().is_symlink()
        || !checked_meta.is_file()
        || !same_opened_sync(file, &opened, path, &checked_meta)
    {
        return Err(StatusCode::NOT_FOUND);
    }
    match resolve_under_checked_sync(core, base, path)? {
        Some((_, kind)) if kind.is_file() => Ok(opened),
        Some(_) => Err(StatusCode::NOT_FOUND),
        None => Err(StatusCode::NOT_FOUND),
    }
}

fn same_opened_sync(
    opened_file: &std::fs::File,
    opened_meta: &std::fs::Metadata,
    path: &Path,
    checked_meta: &std::fs::Metadata,
) -> bool {
    #[cfg(unix)]
    {
        let _ = (opened_file, path);
        use std::os::unix::fs::MetadataExt;
        opened_meta.dev() == checked_meta.dev() && opened_meta.ino() == checked_meta.ino()
    }
    #[cfg(windows)]
    {
        let _ = (opened_meta, checked_meta);
        let Ok(opened_std) = opened_file.try_clone() else {
            return false;
        };
        match (
            same_file::Handle::from_file(opened_std),
            same_file::Handle::from_path(path),
        ) {
            (Ok(opened), Ok(checked)) => opened == checked,
            _ => false,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (opened_file, path);
        opened_meta.len() == checked_meta.len()
            && opened_meta.modified().ok() == checked_meta.modified().ok()
    }
}

pub(super) async fn file_response(
    base: &Path,
    path: PathBuf,
    head: bool,
    status: StatusCode,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Response<RespBody> {
    let opened = match open_ready(
        &reply.core,
        &reply.types,
        base,
        &path,
        open_hints(reply, request_headers, head),
    )
    .await
    {
        Ok(opened) => opened,
        Err(status) => return text_response(status),
    };
    file_response_opened(base, opened, head, status, reply, request_headers).await
}

async fn file_response_opened(
    base: &Path,
    opened: OpenedReady,
    head: bool,
    status: StatusCode,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Response<RespBody> {
    let OpenedReady {
        path,
        file,
        meta,
        body,
        ready_headers,
    } = opened;
    let len = meta.len();
    let modified = file_mtime(&meta);
    let mut stream = trace::start_child("static.stream", trace::SpanKind::Internal);
    if stream.is_recording() {
        stream.set_i64("file.size", i64::try_from(len).unwrap_or(i64::MAX));
    }
    let range_text = request_headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok());
    if let Some(bytes) = body {
        if range_text.is_none() && reply.gzip_static == GzipStatic::Off {
            if status == StatusCode::OK && is_not_modified(reply, request_headers, modified, len) {
                let response = not_modified_response(reply, modified, len);
                return attach_static_stream(stream, response, None, false);
            }
            let payload = if head {
                empty_body()
            } else {
                empty_full(bytes)
            };
            let response = if let Some(ready) = ready_headers {
                response_from_ready(payload, status, ready)
            } else {
                let content_type = content_type(&path, &reply.types);
                let mut response = file_headers(payload, status, content_type, len, None);
                set_static_validators(response.headers_mut(), reply, status, modified, len);
                response
            };
            return attach_static_stream(stream, response, None, false);
        }
        let Some(file) = file else {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        return file_response_opened_rest(
            base,
            path,
            file,
            Some(bytes),
            head,
            status,
            reply,
            request_headers,
            stream,
            len,
            modified,
            range_text,
        )
        .await;
    }
    let Some(file) = file else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    file_response_opened_rest(
        base,
        path,
        file,
        None,
        head,
        status,
        reply,
        request_headers,
        stream,
        len,
        modified,
        range_text,
    )
    .await
}

fn response_from_ready(
    body: RespBody,
    status: StatusCode,
    ready: ReadyHeaders,
) -> Response<RespBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, ready.content_type);
    headers.insert(header::CONTENT_LENGTH, ready.content_length);
    if matches!(
        status,
        StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
    ) {
        headers.insert(header::LAST_MODIFIED, ready.last_modified);
    }
    if let Some(etag) = ready.etag {
        headers.insert(header::ETAG, etag);
    }
    response
}

#[allow(clippy::too_many_arguments)]
async fn file_response_opened_rest(
    base: &Path,
    path: PathBuf,
    file: std::fs::File,
    body: Option<Bytes>,
    head: bool,
    status: StatusCode,
    reply: &Reply,
    request_headers: &HeaderMap,
    mut stream: trace::Span,
    len: u64,
    modified: i64,
    range_text: Option<&str>,
) -> Response<RespBody> {
    if range_text.is_none() {
        if let Some(response) = static_gzip(base, &path, head, status, reply, request_headers).await
        {
            return attach_static_stream(stream, response, None, true);
        }
    }
    // Условные запросы проверяются до range/gzip-фильтров, как not_modified
    // header filter nginx; 304 не несёт тело, Content-Type/Length/Encoding.
    if status == StatusCode::OK && is_not_modified(reply, request_headers, modified, len) {
        let response = not_modified_response(reply, modified, len);
        return attach_static_stream(stream, response, None, false);
    }
    match reply::classify_range(range_text, len, reply.max_ranges) {
        Ranges::Unsatisfiable { len } => {
            if stream.is_recording() {
                stream.set_i64(
                    "http.response.status_code",
                    i64::from(StatusCode::RANGE_NOT_SATISFIABLE.as_u16()),
                );
                stream.record_error("range");
            }
            stream.finish();
            unsatisfiable(len)
        }
        Ranges::One { start, end } => {
            let mut response = ranged_file(file, base, &path, head, start, end, len, reply).await;
            set_static_validators(
                response.headers_mut(),
                reply,
                StatusCode::PARTIAL_CONTENT,
                modified,
                len,
            );
            attach_static_stream(stream, response, Some((start, end)), false)
        }
        Ranges::Absent | Ranges::Ignore => {
            let mut response = if let Some(bytes) = body {
                let content_type = content_type(&path, &reply.types);
                let payload = if head {
                    empty_body()
                } else {
                    empty_full(bytes)
                };
                file_headers(payload, status, content_type, len, None)
            } else {
                stream_file(file, base, &path, head, status, len, reply).await
            };
            set_static_validators(response.headers_mut(), reply, status, modified, len);
            attach_static_stream(stream, response, None, false)
        }
    }
}

pub(super) async fn static_gzip(
    base: &Path,
    path: &Path,
    head: bool,
    status: StatusCode,
    reply: &Reply,
    request_headers: &HeaderMap,
) -> Option<Response<RespBody>> {
    let serve = match reply.gzip_static {
        GzipStatic::Off => return None,
        GzipStatic::On => reply::accepts_gzip(request_headers),
        GzipStatic::Always => true,
    };
    if !serve {
        return None;
    }
    let mut gz_name = path.as_os_str().to_os_string();
    gz_name.push(".gz");
    let gz_path = PathBuf::from(gz_name);
    let real = existing_file_checked(&reply.core, base, &gz_path)
        .await
        .ok()
        .flatten()?;
    let file = open_under(&reply.core, base, &real).await.ok()?;
    let file = file.into_std().await;
    let meta = file.metadata().ok()?;
    let len = meta.len();
    let modified = file_mtime(&meta);
    // gzip_static отдаёт `.gz`, поэтому Last-Modified/ETag — от него (nginx).
    let mut response =
        if status == StatusCode::OK && is_not_modified(reply, request_headers, modified, len) {
            not_modified_response(reply, modified, len)
        } else {
            let mut response = stream_file(file, base, path, head, status, len, reply).await;
            response.headers_mut().insert(
                header::CONTENT_ENCODING,
                header::HeaderValue::from_static("gzip"),
            );
            if reply.gzip.vary {
                reply::add_vary(response.headers_mut());
            }
            response
        };
    let current_status = response.status();
    set_static_validators(response.headers_mut(), reply, current_status, modified, len);
    Some(response)
}

pub(super) async fn stream_file(
    file: std::fs::File,
    base: &Path,
    path: &Path,
    head: bool,
    status: StatusCode,
    len: u64,
    reply: &Reply,
) -> Response<RespBody> {
    let content_type = content_type(path, &reply.types);
    if super::sendfile::eligible(reply, head, len) {
        let response = file_headers(empty_body(), status, content_type, len, None);
        return super::sendfile::attach(
            response,
            base,
            path,
            0,
            len,
            reply.core.sendfile_max_chunk,
        );
    }
    let body = match ready_body(file, len, head).await {
        Ok(body) => body,
        Err(()) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    file_headers(body, status, content_type, len, None)
}

pub(super) async fn ready_body(
    mut file: std::fs::File,
    len: u64,
    head: bool,
) -> Result<RespBody, ()> {
    if head || len == 0 {
        return Ok(empty_body());
    }
    if len > SMALL_FILE {
        return Ok(StreamBody::new(read_std_body(file).map_ok(Frame::data)).boxed());
    }
    let size = usize::try_from(len).map_err(|_| ())?;
    let mut buf = vec![0u8; size];
    file.read_exact(&mut buf).map_err(|_| ())?;
    Ok(empty_full(Bytes::from(buf)))
}

pub(super) async fn cached_root(path: &Path) -> Result<std::sync::Arc<PathBuf>, ()> {
    {
        let guard = ROOTS.read().unwrap_or_else(|err| err.into_inner());
        if let Some(found) = guard.get(path) {
            return Ok(std::sync::Arc::clone(found));
        }
    }
    let real = tokio::fs::canonicalize(path).await.map_err(|_| ())?;
    let mut guard = ROOTS.write().unwrap_or_else(|err| err.into_inner());
    Ok(std::sync::Arc::clone(
        guard
            .entry(path.to_path_buf())
            .or_insert_with(|| std::sync::Arc::new(real)),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn ranged_file(
    mut file: std::fs::File,
    base: &Path,
    path: &Path,
    head: bool,
    start: u64,
    end: u64,
    total: u64,
    reply: &Reply,
) -> Response<RespBody> {
    let count = end - start + 1;
    if let Err(err) = file.seek(SeekFrom::Start(start)) {
        tracing::error!(%err, "файл не открыт");
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let content_type = content_type(path, &reply.types);
    if super::sendfile::eligible(reply, head, count) {
        let content_range = format!("bytes {start}-{end}/{total}");
        let response = file_headers(
            empty_body(),
            StatusCode::PARTIAL_CONTENT,
            content_type,
            count,
            Some(content_range),
        );
        return super::sendfile::attach(
            response,
            base,
            path,
            start,
            count,
            reply.core.sendfile_max_chunk,
        );
    }
    let body = if head {
        empty_body()
    } else if count <= SMALL_FILE {
        match ready_body(file, count, false).await {
            Ok(body) => body,
            Err(()) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
        }
    } else {
        StreamBody::new(read_std_body_limited(file, count).map_ok(Frame::data)).boxed()
    };
    let content_range = format!("bytes {start}-{end}/{total}");
    file_headers(
        body,
        StatusCode::PARTIAL_CONTENT,
        content_type,
        count,
        Some(content_range),
    )
}

pub(super) fn file_headers(
    body: RespBody,
    status: StatusCode,
    content_type: &str,
    len: u64,
    content_range: Option<String>,
) -> Response<RespBody> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    if let Ok(value) = header::HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    if let Some(value) = content_range {
        if let Ok(value) = header::HeaderValue::from_str(&value) {
            headers.insert(header::CONTENT_RANGE, value);
        }
    }
    response
}

pub(super) fn unsatisfiable(len: u64) -> Response<RespBody> {
    let mut response = text_response(StatusCode::RANGE_NOT_SATISFIABLE);
    if let Ok(value) = header::HeaderValue::from_str(&format!("bytes */{len}")) {
        response.headers_mut().insert(header::CONTENT_RANGE, value);
    }
    response
}

/// Поток готового файла: читает крупными порциями, а отдаёт куски не больше
/// `chunk` байт. `Bytes::split_to` делит буфер без копирования данных.
pub(super) struct FileChunks<R> {
    reader: ReaderStream<R>,
    pending: Bytes,
    chunk: usize,
}

impl<R: AsyncRead + Unpin> FileChunks<R> {
    pub(super) fn new(reader: R, read_size: usize, chunk: usize) -> Self {
        Self {
            reader: ReaderStream::with_capacity(reader, read_size),
            pending: Bytes::new(),
            chunk,
        }
    }
}

impl<R: AsyncRead + Unpin> Stream for FileChunks<R> {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = this.chunk.min(this.pending.len());
                return Poll::Ready(Some(Ok(this.pending.split_to(n))));
            }
            match Pin::new(&mut this.reader).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    this.pending = bytes;
                }
            }
        }
    }
}

/// Потоковое чтение уже готового файла. В HTTP/2 файл читается порциями
/// `max(STREAM_FILE_CHUNK, http2_chunk_size)`, а тело нарезается на куски по
/// `http2_chunk_size` из H2_CHUNK без копирования. HTTP/1.1 (plain и TLS) и
/// HTTP/3 читают и отдают порциями STREAM_FILE_CHUNK.
pub(super) fn read_body<R: AsyncRead + Unpin>(reader: R) -> FileChunks<R> {
    match H2_CHUNK.try_with(|chunk| *chunk) {
        Ok(chunk) if chunk > 0 => FileChunks::new(reader, chunk.max(STREAM_FILE_CHUNK), chunk),
        _ => FileChunks::new(reader, STREAM_FILE_CHUNK, STREAM_FILE_CHUNK),
    }
}

fn stream_sizes() -> (usize, usize) {
    match H2_CHUNK.try_with(|chunk| *chunk) {
        Ok(chunk) if chunk > 0 => (chunk.max(STREAM_FILE_CHUNK), chunk),
        _ => (STREAM_FILE_CHUNK, STREAM_FILE_CHUNK),
    }
}

fn read_std_body(file: std::fs::File) -> StdFileChunks {
    let (read_size, chunk) = stream_sizes();
    StdFileChunks::new(file, read_size, chunk, None)
}

fn read_std_body_limited(file: std::fs::File, limit: u64) -> StdFileChunks {
    let (read_size, chunk) = stream_sizes();
    StdFileChunks::new(file, read_size, chunk, Some(limit))
}

/// Поток обычного файла без `tokio::fs`: чтение идёт синхронно порциями
/// `read_size`, наружу уходят куски не больше `chunk`.
struct StdFileChunks {
    file: std::fs::File,
    pending: Bytes,
    read_size: usize,
    chunk: usize,
    left: Option<u64>,
    done: bool,
}

impl StdFileChunks {
    fn new(file: std::fs::File, read_size: usize, chunk: usize, left: Option<u64>) -> Self {
        Self {
            file,
            pending: Bytes::new(),
            read_size,
            chunk,
            left,
            done: false,
        }
    }
}

impl Stream for StdFileChunks {
    type Item = io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = this.chunk.min(this.pending.len());
                return Poll::Ready(Some(Ok(this.pending.split_to(n))));
            }
            if this.done {
                return Poll::Ready(None);
            }
            let mut want = this.read_size;
            if let Some(left) = this.left {
                if left == 0 {
                    this.done = true;
                    continue;
                }
                want = want.min(usize::try_from(left).unwrap_or(usize::MAX));
            }
            let mut buf = vec![0u8; want];
            match this.file.read(&mut buf) {
                Ok(0) => {
                    this.done = true;
                }
                Ok(n) => {
                    if let Some(left) = this.left.as_mut() {
                        *left = left.saturating_sub(n as u64);
                    }
                    buf.truncate(n);
                    this.pending = Bytes::from(buf);
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => {}
                Err(err) => return Poll::Ready(Some(Err(err))),
            }
        }
    }
}

/// Content-Type из таблицы `types`/`default_type`, унаследованной выбранным
/// location (вместе со встроенной таблицей). Последнее расширение пути,
/// регистр не важен; файл без расширения и неизвестное расширение получают
/// `default_type` либо встроенный `application/octet-stream`.
pub(super) fn content_type<'a>(path: &Path, types: &'a crate::config::ContentTypes) -> &'a str {
    types.for_path(path)
}

pub(super) fn join_decoded(base: &Path, decoded: &str) -> Result<PathBuf, StatusCode> {
    if decoded.as_bytes().contains(&0) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut out = base.to_path_buf();
    for comp in decoded.split(['/', '\\']) {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." || comp.contains([':', '\0']) {
            return Err(StatusCode::BAD_REQUEST);
        }
        out.push(comp);
    }
    Ok(out)
}

#[cfg(test)]
pub(super) async fn existing_file(
    base: &Path,
    candidate: &Path,
) -> Result<Option<PathBuf>, StatusCode> {
    existing_file_checked(&HttpCore::default(), base, candidate).await
}

pub(super) async fn existing_file_checked(
    core: &HttpCore,
    base: &Path,
    candidate: &Path,
) -> Result<Option<PathBuf>, StatusCode> {
    match resolve_under_checked(core, base, candidate).await? {
        Some((path, kind)) if kind.is_file() => Ok(Some(path)),
        _ => Ok(None),
    }
}

pub(super) async fn existing_dir_checked(
    core: &HttpCore,
    base: &Path,
    candidate: &Path,
) -> Result<bool, StatusCode> {
    match resolve_under_checked(core, base, candidate).await? {
        Some((_, kind)) if kind.is_dir() => Ok(true),
        _ => Ok(false),
    }
}

/// Windows `canonicalize` возвращает путь с префиксом `\\?\`. Сравнение
/// префиксов `from=` и корня должно видеть тот же путь без этого префикса.
fn comparable_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.as_os_str().to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            if let Some(unc) = rest.strip_prefix(r"UNC\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn path_starts_with(path: &Path, prefix: &Path) -> bool {
    comparable_path(path).starts_with(comparable_path(prefix))
}

/// `from=` сравнивается с путём запроса, в котором последний компонент ещё
/// не раскрыт. `canonicalize(from)` следует по самой ссылке и ломает префикс.
pub(super) async fn resolve_under_checked(
    core: &HttpCore,
    base: &Path,
    candidate: &Path,
) -> Result<Option<(PathBuf, std::fs::FileType)>, StatusCode> {
    let core = core.clone();
    let base = base.to_path_buf();
    let candidate = candidate.to_path_buf();
    blocking_fs(move || resolve_under_checked_sync(&core, &base, &candidate)).await
}

fn resolve_from_prefix_sync(from: &Path) -> Option<PathBuf> {
    if let (Some(parent), Some(name)) = (from.parent(), from.file_name()) {
        if let Ok(real_parent) = std::fs::canonicalize(parent) {
            return Some(real_parent.join(name));
        }
    }
    std::fs::canonicalize(from).ok()
}

fn resolve_under_checked_sync(
    core: &HttpCore,
    base: &Path,
    candidate: &Path,
) -> Result<Option<(PathBuf, std::fs::FileType)>, StatusCode> {
    if !candidate.starts_with(base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if core.disable_symlinks == DisableSymlinks::Off {
        return match std::fs::metadata(candidate) {
            Ok(meta) => Ok(Some((candidate.to_path_buf(), meta.file_type()))),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(_) => Ok(None),
        };
    }
    let relative = candidate
        .strip_prefix(base)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    // from= действует, только если путь начинается с этого префикса; иначе
    // проверяются все компоненты (ngx_http_set_disable_symlinks).
    let from = match (&core.disable_symlinks_from, core.disable_symlinks) {
        (Some(from), mode) if mode != DisableSymlinks::Off => {
            if path_starts_with(candidate, from) {
                Some(from.clone())
            } else {
                match resolve_from_prefix_sync(from) {
                    Some(real) if path_starts_with(candidate, &real) => Some(real),
                    _ => None,
                }
            }
        }
        _ => None,
    };
    let mut current = base.to_path_buf();
    let mut kind = None;
    for comp in relative.components() {
        match comp {
            std::path::Component::Normal(part) => current.push(part),
            std::path::Component::CurDir => continue,
            _ => return Err(StatusCode::BAD_REQUEST),
        }
        // Компоненты до from= включительно не проверяются.
        let skip = from
            .as_ref()
            .is_some_and(|start| path_starts_with(start, current.as_path()));
        let check = core.disable_symlinks != DisableSymlinks::Off && !skip;
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if check {
                    match core.disable_symlinks {
                        DisableSymlinks::On => return Err(StatusCode::FORBIDDEN),
                        DisableSymlinks::IfNotOwner => {
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::MetadataExt;
                                let link_uid = meta.uid();
                                let Ok(real) = std::fs::canonicalize(&current) else {
                                    return Ok(None);
                                };
                                let Ok(target) = std::fs::metadata(&real) else {
                                    return Ok(None);
                                };
                                if link_uid != target.uid() {
                                    return Err(StatusCode::FORBIDDEN);
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                let _ = &meta;
                                return Err(StatusCode::FORBIDDEN);
                            }
                        }
                        DisableSymlinks::Off => {}
                    }
                }
                let real = match std::fs::canonicalize(&current) {
                    Ok(real) => real,
                    Err(_) => return Ok(None),
                };
                if !path_starts_with(&real, base) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let meta = match std::fs::symlink_metadata(&real) {
                    Ok(meta) => meta,
                    Err(_) => return Ok(None),
                };
                current = real;
                kind = Some(meta.file_type());
            }
            Ok(meta) => kind = Some(meta.file_type()),
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Ok(None),
        }
    }
    if let Some(kind) = kind {
        return Ok(Some((current, kind)));
    }
    match std::fs::symlink_metadata(&current) {
        Ok(meta) => Ok(Some((current, meta.file_type()))),
        Err(_) => Ok(None),
    }
}

#[cfg(all(test, windows))]
mod prefix_tests {
    use super::{comparable_path, path_starts_with};
    use std::path::Path;

    #[test]
    fn windows_verbatim_prefix_matches_config_from_path() {
        let candidate = Path::new(r"\\?\C:\www\from\child.txt");
        let from = Path::new(r"C:\www\from");
        assert!(path_starts_with(candidate, from));
        assert_eq!(
            comparable_path(candidate),
            Path::new(r"C:\www\from\child.txt")
        );
        assert!(!path_starts_with(candidate, Path::new(r"C:\www\other")));
    }
}
