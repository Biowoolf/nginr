//! WebDAV: PUT/DELETE/MKCOL/COPY/MOVE/PROPFIND в jail каталога.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use hyper::StatusCode;
use oxixml_infoset::{NodeKind, NodeRef, Tree, XdmNode};
use ring::rand::{SecureRandom, SystemRandom};

use crate::config::ContentTypes;

/// Права создаваемых WebDAV файлов и каталогов (`dav_access`).
///
/// Значение хранит только биты `rwxrwxrwx`. В nginx `dav_access` допускает
/// лишь `r`/`rw` (для user/group/all); каталоги получают x для каждого
/// класса, у которого есть r (`ngx_dir_access`: `a | (a & 0444) >> 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DavAccess(u16);

impl Default for DavAccess {
    fn default() -> Self {
        Self(0o600)
    }
}

impl DavAccess {
    /// Режим новых обычных файлов (PUT).
    pub const fn file_mode(self) -> u32 {
        self.0 as u32
    }

    /// Режим новых каталогов (MKCOL и create_full_put_path).
    pub const fn dir_mode(self) -> u32 {
        let mode = self.file_mode();
        mode | ((mode & 0o444) >> 2)
    }

    /// Разбор `dav_access`: 1..3 аргумента `user:`, `group:`, `all:` с
    /// правами ровно `r` или `rw`, как в `ngx_conf_set_access_slot`.
    pub fn parse(args: &[String]) -> Result<Self, ()> {
        if args.is_empty() || args.len() > 3 {
            return Err(());
        }
        let mut access = 0u32;
        // nginx стартует с 0600 и сбрасывает user в ноль только при явном
        // аргументе user:...; group/all без user сохраняют user:rw.
        let mut user = 0o600u32;
        for arg in args {
            let (shift, rights, is_user) = if let Some(rest) = arg.strip_prefix("user:") {
                (6, rest, true)
            } else if let Some(rest) = arg.strip_prefix("group:") {
                (3, rest, false)
            } else if let Some(rest) = arg.strip_prefix("all:") {
                (0, rest, false)
            } else {
                return Err(());
            };
            let bits = match rights {
                "rw" => 6u32,
                "r" => 4u32,
                _ => return Err(()),
            };
            if is_user {
                user = 0;
            }
            access |= bits << shift;
        }
        Ok(Self((access | user) as u16))
    }
}

pub fn propfind_depth(value: Option<&str>) -> Option<u8> {
    match value.map(str::trim) {
        Some("0") => Some(0),
        Some("1") => Some(1),
        _ => None,
    }
}

/// Абсолютный URL этого хоста или абсолютный путь. `..` и чужой хост — ошибка.
pub fn destination_path(raw: &str, host: Option<&str>) -> Result<String, ()> {
    let raw = raw.trim();
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(());
    }
    let path = if let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        let slash = rest.find('/').ok_or(())?;
        let dest_host = &rest[..slash];
        if dest_host.is_empty() || dest_host.contains('@') || dest_host.contains('\\') {
            return Err(());
        }
        let want = host.ok_or(())?;
        if !host_eq(dest_host, want) {
            return Err(());
        }
        let path = &rest[slash..];
        path.split(['?', '#']).next().unwrap_or(path)
    } else if raw.starts_with('/') && !raw.starts_with("//") {
        raw.split(['?', '#']).next().unwrap_or(raw)
    } else {
        return Err(());
    };
    let decoded = percent_decode_path(path)?;
    if !decoded.starts_with('/') || decoded.as_bytes().contains(&0) {
        return Err(());
    }
    for seg in decoded.split(['/', '\\']) {
        if seg == ".." || seg.contains(':') {
            return Err(());
        }
    }
    Ok(decoded)
}

/// Временный файл в каталоге назначения. Пока `commit` не прошёл, назначение не тронуто.
pub struct PendingPut {
    temp: PathBuf,
    dest: PathBuf,
    fresh: bool,
    done: bool,
    access: DavAccess,
}

impl PendingPut {
    pub fn temp_path(&self) -> &Path {
        &self.temp
    }

    pub async fn commit(mut self) -> Result<bool, StatusCode> {
        // nginx chmod-ит временный файл тела перед rename: mode применяется
        // ко всем PUT (включая замену существующего файла), а сам временный
        // файл до этого остаётся доступным для записи.
        set_access(&self.temp, self.access.file_mode())
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        replace_file(&self.temp, &self.dest).await?;
        crate::http::forget_small_path(&self.dest);
        self.done = true;
        Ok(self.fresh)
    }
}

impl Drop for PendingPut {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

pub async fn begin_put(
    root: &Path,
    relative: &str,
    create_parents: bool,
    access: DavAccess,
) -> Result<PendingPut, StatusCode> {
    let base = canonical_root(root).await?;
    let spot = walk(&base, relative, create_parents, access).await?;
    if let Ok(meta) = tokio::fs::symlink_metadata(&spot.full).await {
        if meta.is_dir() {
            return Err(StatusCode::CONFLICT);
        }
    }
    let fresh = tokio::fs::symlink_metadata(&spot.full).await.is_err();
    let temp = temp_path(&spot.parent);
    let file = create_dav_file(&temp, 0o600)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    drop(file);
    Ok(PendingPut {
        temp,
        dest: spot.full,
        fresh,
        done: false,
        access,
    })
}

pub async fn delete_jailed(root: &Path, relative: &str, min_depth: u32) -> Result<(), StatusCode> {
    let base = canonical_root(root).await?;
    let parts = segments(relative).map_err(|_| StatusCode::BAD_REQUEST)?;
    if parts.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    let src = real_inside(&base, &parts).await?;
    if src.dir {
        let depth = u32::try_from(parts.len()).unwrap_or(u32::MAX);
        if depth <= min_depth {
            return Err(StatusCode::FORBIDDEN);
        }
        return match tokio::fs::remove_dir(&src.real).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::DirectoryNotEmpty => Err(StatusCode::CONFLICT),
            Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
        };
    }
    tokio::fs::remove_file(&src.real)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    crate::http::forget_small_path(&src.real);
    Ok(())
}

pub async fn mkcol_jailed(
    root: &Path,
    relative: &str,
    access: DavAccess,
) -> Result<(), StatusCode> {
    let base = canonical_root(root).await?;
    let spot = walk(&base, relative, false, access).await?;
    if tokio::fs::symlink_metadata(&spot.full).await.is_ok() {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    tokio::fs::create_dir(&spot.full)
        .await
        .map_err(|_| StatusCode::CONFLICT)?;
    set_access(&spot.full, access.dir_mode())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let real = tokio::fs::canonicalize(&spot.full)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !real.starts_with(&base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

pub async fn copy_jailed(root: &Path, from_rel: &str, dest_rel: &str) -> Result<bool, StatusCode> {
    let base = canonical_root(root).await?;
    let from_parts = segments(from_rel).map_err(|_| StatusCode::BAD_REQUEST)?;
    let src = real_inside(&base, &from_parts).await?;
    if src.dir {
        return Err(StatusCode::FORBIDDEN);
    }
    let spot = walk(&base, dest_rel, false, DavAccess::default()).await?;
    if same_place(&src.real, &spot.full).await {
        return Ok(false);
    }
    if path_is_dir(&spot.full).await? {
        return Err(StatusCode::CONFLICT);
    }
    let fresh = tokio::fs::symlink_metadata(&spot.full).await.is_err();
    stream_copy(&src.real, &spot.parent, &spot.full).await?;
    crate::http::forget_small_path(&spot.full);
    Ok(fresh)
}

pub async fn move_jailed(root: &Path, from_rel: &str, dest_rel: &str) -> Result<bool, StatusCode> {
    let base = canonical_root(root).await?;
    let from_parts = segments(from_rel).map_err(|_| StatusCode::BAD_REQUEST)?;
    let src = real_inside(&base, &from_parts).await?;
    let spot = walk(&base, dest_rel, false, DavAccess::default()).await?;
    if same_place(&src.real, &spot.full).await {
        return Ok(false);
    }
    if src.dir {
        if tokio::fs::symlink_metadata(&spot.full).await.is_ok() {
            return Err(StatusCode::CONFLICT);
        }
        tokio::fs::rename(&src.real, &spot.full)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        crate::http::forget_small_path(&src.real);
        crate::http::forget_small_path(&spot.full);
        return Ok(true);
    }
    if path_is_dir(&spot.full).await? {
        return Err(StatusCode::CONFLICT);
    }
    let fresh = tokio::fs::symlink_metadata(&spot.full).await.is_err();
    if fresh && tokio::fs::rename(&src.real, &spot.full).await.is_ok() {
        crate::http::forget_small_path(&src.real);
        crate::http::forget_small_path(&spot.full);
        return Ok(true);
    }
    stream_copy(&src.real, &spot.parent, &spot.full).await?;
    if !same_place(&src.real, &spot.full).await {
        tokio::fs::remove_file(&src.real)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    crate::http::forget_small_path(&src.real);
    crate::http::forget_small_path(&spot.full);
    Ok(fresh)
}

/// Тело PROPFIND, которое мы готовы разобрать. Больше — 413: запрос
/// маленький по стандартным клиентам, а разбор XML не должен становиться
/// дешёвым способом занять память/CPU.
const PROPFIND_MAX_BODY: usize = 64 * 1024;
/// Предел числа запрошенных свойств в одном `prop`/`include`.
const PROPFIND_MAX_PROPERTIES: usize = 64;
/// Предел вложенности тегов до вызова XML-парсера.
const PROPFIND_MAX_XML_DEPTH: usize = 16;
const DAV_NAMESPACE: &str = "DAV:";

/// Живые свойства, которые мы реально можем отдать из метаданных файла.
/// Пользовательских (`dead`) свойств и блокировок нет: supportedlock и
/// lockdiscovery всегда пусты, что честно говорит клиенту об их отсутствии.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiveProperty {
    DisplayName,
    ResourceType,
    ContentLength,
    LastModified,
    ContentType,
    Etag,
    CreationDate,
    SupportedLock,
    LockDiscovery,
}

impl LiveProperty {
    const ALL: [Self; 9] = [
        Self::DisplayName,
        Self::ResourceType,
        Self::ContentLength,
        Self::LastModified,
        Self::ContentType,
        Self::Etag,
        Self::CreationDate,
        Self::SupportedLock,
        Self::LockDiscovery,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::DisplayName => "displayname",
            Self::ResourceType => "resourcetype",
            Self::ContentLength => "getcontentlength",
            Self::LastModified => "getlastmodified",
            Self::ContentType => "getcontenttype",
            Self::Etag => "getetag",
            Self::CreationDate => "creationdate",
            Self::SupportedLock => "supportedlock",
            Self::LockDiscovery => "lockdiscovery",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|prop| prop.name() == name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PropName {
    namespace: Option<String>,
    local: String,
}

impl PropName {
    fn dav(local: &str) -> Self {
        Self {
            namespace: Some(DAV_NAMESPACE.to_string()),
            local: local.to_string(),
        }
    }

    fn live(&self) -> Option<LiveProperty> {
        if self.namespace.as_deref() != Some(DAV_NAMESPACE) {
            return None;
        }
        LiveProperty::from_name(&self.local)
    }
}

fn node_prop_name(node: &NodeRef) -> Option<PropName> {
    let name = node.node_name()?;
    Some(PropName {
        namespace: name
            .namespace()
            .filter(|namespace| !namespace.is_empty())
            .map(str::to_string),
        local: name.local_name().to_string(),
    })
}

fn element_children(node: &NodeRef) -> Vec<NodeRef> {
    node.children()
        .into_iter()
        .filter(|child| child.node_kind() == NodeKind::Element)
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
enum PropertyRequest {
    /// allprop: все живые свойства; `include` — дополнительные имена.
    AllProp(Vec<PropName>),
    /// propname: только имена свойств, без значений.
    PropName,
    /// prop: ровно запрошенные свойства; неизвестные получат 404-propstat.
    Props(Vec<PropName>),
}

/// Разбор тела PROPFIND по RFC 4918: пустое тело — allprop, иначе ровно один
/// из allprop (с необязательным include), propname или prop. Всё остальное —
/// 400: мы не угадываем намерения повреждённого запроса.
fn parse_propfind_request(body: &[u8]) -> Result<PropertyRequest, StatusCode> {
    if body.len() > PROPFIND_MAX_BODY {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let text = std::str::from_utf8(body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if text.trim().is_empty() {
        return Ok(PropertyRequest::AllProp(Vec::new()));
    }
    if xml_too_deep_or_has_doctype(text) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let tree = Tree::parse_str(text).map_err(|_| StatusCode::BAD_REQUEST)?;
    let root = tree.document_element().ok_or(StatusCode::BAD_REQUEST)?;
    if node_prop_name(&root) != Some(PropName::dav("propfind")) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let selectors = element_children(&root);
    let Some(first) = selectors.first() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let Some(first_name) = node_prop_name(first) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if first_name.namespace.as_deref() != Some(DAV_NAMESPACE) {
        return Err(StatusCode::BAD_REQUEST);
    }
    match first_name.local.as_str() {
        "allprop" => {
            // RFC 4918: include — сосед allprop внутри propfind, а не его
            // дочерний элемент.
            if !element_children(first).is_empty() || selectors.len() > 2 {
                return Err(StatusCode::BAD_REQUEST);
            }
            let mut include = Vec::new();
            if let Some(second) = selectors.get(1) {
                if node_prop_name(second) != Some(PropName::dav("include")) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                collect_prop_names(second, &mut include)?;
            }
            dedup(&mut include);
            Ok(PropertyRequest::AllProp(include))
        }
        "propname" => {
            if selectors.len() != 1 || !element_children(first).is_empty() {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(PropertyRequest::PropName)
        }
        "prop" => {
            if selectors.len() != 1 {
                return Err(StatusCode::BAD_REQUEST);
            }
            let mut props = Vec::new();
            collect_prop_names(first, &mut props)?;
            dedup(&mut props);
            Ok(PropertyRequest::Props(props))
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn collect_prop_names(container: &NodeRef, out: &mut Vec<PropName>) -> Result<(), StatusCode> {
    for child in element_children(container) {
        if out.len() >= PROPFIND_MAX_PROPERTIES {
            return Err(StatusCode::BAD_REQUEST);
        }
        out.push(node_prop_name(&child).ok_or(StatusCode::BAD_REQUEST)?);
    }
    Ok(())
}

fn dedup(names: &mut Vec<PropName>) {
    let mut unique = Vec::with_capacity(names.len());
    for name in names.drain(..) {
        if !unique.contains(&name) {
            unique.push(name);
        }
    }
    *names = unique;
}

/// Дешёвая проверка до полного XML-парсера: глубокая вложенность не должна
/// ронять стек, а DOCTYPE/сущности в PROPFIND не нужны и только расширяют
/// поверхность разбора. Комментарии, CDATA и processing instructions
/// пропускаются как обычный текст.
fn xml_too_deep_or_has_doctype(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        let rest = &text[index..];
        if let Some(after) = rest.strip_prefix("<!--") {
            match after.find("-->") {
                Some(end) => index += 4 + end + 3,
                None => return true,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            match after.find("]]>") {
                Some(end) => index += 9 + end + 3,
                None => return true,
            }
            continue;
        }
        if let Some(after) = rest.strip_prefix("<?") {
            match after.find("?>") {
                Some(end) => index += 2 + end + 2,
                None => return true,
            }
            continue;
        }
        if rest.starts_with("<!") {
            return true;
        }
        let mut cursor = index + 1;
        let mut quote = None;
        while cursor < bytes.len() {
            let byte = bytes[cursor];
            if let Some(expected) = quote {
                if byte == expected {
                    quote = None;
                }
            } else if byte == b'"' || byte == b'\'' {
                quote = Some(byte);
            } else if byte == b'>' {
                break;
            }
            cursor += 1;
        }
        if cursor >= bytes.len() {
            return true;
        }
        if bytes.get(index + 1) == Some(&b'/') {
            depth = depth.saturating_sub(1);
        } else {
            let mut tail = cursor;
            while tail > index + 1 && bytes[tail - 1].is_ascii_whitespace() {
                tail -= 1;
            }
            if tail <= index + 1 || bytes[tail - 1] != b'/' {
                depth += 1;
                if depth > PROPFIND_MAX_XML_DEPTH {
                    return true;
                }
            }
        }
        index = cursor + 1;
    }
    false
}

#[cfg(test)]
pub async fn propfind_xml(root: &Path, relative: &str, depth: u8) -> Result<String, StatusCode> {
    let types = ContentTypes::default();
    propfind_xml_inner(
        root,
        relative,
        depth,
        &PropertyRequest::AllProp(Vec::new()),
        true,
        &types,
    )
    .await
}

/// PROPFIND с телом запроса: allprop (в том числе пустое тело), propname или
/// prop. Разбор ограничен [`PROPFIND_MAX_BODY`] и числом имён свойств.
///
/// `etag_enabled` — `reply.core.etag`: при `etag off` getetag недоступен, как
/// и заголовок ETag у статического GET. `types` — унаследованная таблица
/// `types`/`default_type`; для getcontenttype файла берётся её результат,
/// для каталога всегда `httpd/unix-directory`.
pub async fn propfind_xml_body(
    root: &Path,
    relative: &str,
    depth: u8,
    body: &[u8],
    etag_enabled: bool,
    types: &ContentTypes,
) -> Result<String, StatusCode> {
    if depth > 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    let request = parse_propfind_request(body)?;
    propfind_xml_inner(root, relative, depth, &request, etag_enabled, types).await
}

async fn propfind_xml_inner(
    root: &Path,
    relative: &str,
    depth: u8,
    request: &PropertyRequest,
    etag_enabled: bool,
    types: &ContentTypes,
) -> Result<String, StatusCode> {
    if depth > 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    let base = canonical_root(root).await?;
    let parts = segments(relative).map_err(|_| StatusCode::BAD_REQUEST)?;
    let src = real_inside(&base, &parts).await?;
    let leaf = if parts.is_empty() {
        String::new()
    } else {
        src.real
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| *name != "." && *name != ".." && !name.contains(['/', '\\', ':', '\0']))
            .unwrap_or("")
            .to_string()
    };
    let content_type = if src.dir {
        "httpd/unix-directory".to_string()
    } else {
        types.for_path(&src.real).to_string()
    };
    let etag = if etag_enabled && !src.dir {
        Some(crate::http::static_etag(src.mtime, src.len))
    } else {
        None
    };
    let mut rows = vec![PropRow {
        href: if parts.is_empty() {
            "/".to_string()
        } else {
            encode_href(&parts, &leaf)
        },
        name: if leaf.is_empty() {
            "/".to_string()
        } else {
            leaf
        },
        dir: src.dir,
        size: if src.dir { 0 } else { src.len },
        modified: src.modified,
        created: src.created,
        content_type,
        etag,
    }];
    if depth == 1 && src.dir {
        let mut dir = tokio::fs::read_dir(&src.real)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        while rows.len() < 1024 {
            let Some(entry) = dir
                .next_entry()
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            else {
                break;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name == "." || name == ".." || name.contains(['/', '\\', ':', '\0']) {
                continue;
            }
            let child = src.real.join(&name);
            let Ok(meta) = tokio::fs::symlink_metadata(&child).await else {
                continue;
            };
            let is_file = meta.file_type().is_file();
            let size = if is_file { meta.len() } else { 0 };
            let etag = if etag_enabled && is_file {
                Some(crate::http::static_etag(
                    crate::http::file_mtime(&meta),
                    size,
                ))
            } else {
                None
            };
            let content_type = if meta.is_dir() {
                "httpd/unix-directory".to_string()
            } else {
                types.for_path(&child).to_string()
            };
            rows.push(PropRow {
                href: encode_href(&parts, &name),
                name,
                dir: meta.is_dir(),
                size,
                modified: meta.modified().ok(),
                created: meta.created().ok(),
                content_type,
                etag,
            });
        }
    }
    Ok(render_propfind(&rows, request))
}

struct PropRow {
    href: String,
    name: String,
    dir: bool,
    size: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    content_type: String,
    etag: Option<String>,
}

impl PropRow {
    /// Готовое содержимое живого свойства (уже с XML-экранированием, кроме
    /// resourcetype, где это вложенный `<D:collection/>`). `None` — свойства
    /// у этого ресурса нет, и явный запрос получит 404-propstat.
    fn property_value_xml(&self, property: LiveProperty) -> Option<String> {
        match property {
            LiveProperty::DisplayName => Some(xml_escape(&self.name)),
            LiveProperty::ResourceType => Some(if self.dir {
                "<D:collection/>".to_string()
            } else {
                String::new()
            }),
            LiveProperty::ContentLength => Some(self.size.to_string()),
            LiveProperty::LastModified => self.modified.map(http_date),
            LiveProperty::ContentType => Some(xml_escape(&self.content_type)),
            LiveProperty::Etag => self.etag.as_deref().map(xml_escape),
            LiveProperty::CreationDate => self.created.map(iso8601_date),
            // Блокировок в реализации нет: пустые значения — правдивый ответ.
            LiveProperty::SupportedLock | LiveProperty::LockDiscovery => Some(String::new()),
        }
    }
}

fn render_propfind(rows: &[PropRow], request: &PropertyRequest) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    for row in rows {
        out.push_str("<D:response><D:href>");
        out.push_str(&xml_escape(&row.href));
        out.push_str("</D:href>");
        let mut found: Vec<LiveProperty> = Vec::new();
        let mut missing: Vec<PropName> = Vec::new();
        match request {
            PropertyRequest::PropName => {
                for property in LiveProperty::ALL {
                    if row.property_value_xml(property).is_some() {
                        found.push(property);
                    }
                }
            }
            PropertyRequest::AllProp(include) => {
                for property in LiveProperty::ALL {
                    if row.property_value_xml(property).is_some() {
                        found.push(property);
                    }
                }
                for name in include {
                    if let Some(property) = name.live() {
                        if !found.contains(&property) {
                            if row.property_value_xml(property).is_some() {
                                found.push(property);
                            } else {
                                missing.push(name.clone());
                            }
                        }
                    } else {
                        missing.push(name.clone());
                    }
                }
            }
            PropertyRequest::Props(props) => {
                for name in props {
                    if let Some(property) = name.live() {
                        if row.property_value_xml(property).is_some() {
                            found.push(property);
                        } else {
                            missing.push(name.clone());
                        }
                    } else {
                        missing.push(name.clone());
                    }
                }
            }
        }
        if !found.is_empty() {
            out.push_str("<D:propstat><D:prop>");
            for property in found {
                if matches!(request, PropertyRequest::PropName) {
                    out.push_str("<D:");
                    out.push_str(property.name());
                    out.push_str("/>");
                } else if let Some(value) = row.property_value_xml(property) {
                    out.push_str("<D:");
                    out.push_str(property.name());
                    out.push('>');
                    out.push_str(&value);
                    out.push_str("</D:");
                    out.push_str(property.name());
                    out.push('>');
                }
            }
            out.push_str("</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>");
        }
        if !missing.is_empty() {
            out.push_str("<D:propstat><D:prop>");
            let mut namespaces = 0usize;
            for name in &missing {
                render_missing_property(&mut out, name, &mut namespaces);
            }
            out.push_str("</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>");
        }
        out.push_str("</D:response>\n");
    }
    out.push_str("</D:multistatus>\n");
    out
}

fn render_missing_property(out: &mut String, name: &PropName, namespaces: &mut usize) {
    if name.namespace.as_deref() == Some(DAV_NAMESPACE) {
        out.push_str("<D:");
        out.push_str(&name.local);
        out.push_str("/>");
        return;
    }
    if let Some(namespace) = &name.namespace {
        let prefix = format!("ns{}", *namespaces);
        *namespaces += 1;
        out.push('<');
        out.push_str(&prefix);
        out.push(':');
        out.push_str(&name.local);
        out.push_str(" xmlns:");
        out.push_str(&prefix);
        out.push_str("=\"");
        out.push_str(&xml_escape(namespace));
        out.push_str("\"/>");
        return;
    }
    out.push('<');
    out.push_str(&name.local);
    out.push_str("/>");
}

fn http_date(when: SystemTime) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let timestamp = unix_seconds(when);
    let date = time::OffsetDateTime::from_unix_timestamp(timestamp)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let weekday = WEEKDAYS[usize::from(date.weekday().number_from_monday() % 7)];
    let month = MONTHS[usize::from(date.month() as u8 - 1)];
    format!(
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        date.day(),
        date.year(),
        date.hour(),
        date.minute(),
        date.second()
    )
}

fn iso8601_date(when: SystemTime) -> String {
    let timestamp = unix_seconds(when);
    let date = time::OffsetDateTime::from_unix_timestamp(timestamp)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        date.year(),
        date.month() as u8,
        date.day(),
        date.hour(),
        date.minute(),
        date.second()
    )
}

/// Секунды UTC, прижатые к диапазону, который умеет HTTP-дата/ISO-8601.
fn unix_seconds(when: SystemTime) -> i64 {
    const MAX_SECONDS: i64 = 253_402_300_799;
    let seconds = match when.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_secs()).unwrap_or(MAX_SECONDS),
        Err(error) => -i64::try_from(error.duration().as_secs()).unwrap_or(MAX_SECONDS),
    };
    seconds.clamp(0, MAX_SECONDS)
}

fn xml_escape(text: &str) -> String {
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

fn encode_href(parts: &[String], leaf: &str) -> String {
    let mut names: Vec<&str> = parts.iter().map(String::as_str).collect();
    if parts.is_empty() {
        if leaf.is_empty() {
            return "/".to_string();
        }
        names.push(leaf);
    } else if !leaf.is_empty() && names.last().copied() != Some(leaf) {
        names.push(leaf);
    }
    let mut out = String::from("/");
    for (index, seg) in names.iter().enumerate() {
        if index > 0 {
            out.push('/');
        }
        for byte in seg.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(byte as char);
            } else {
                out.push('%');
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 15) as usize] as char);
            }
        }
    }
    out
}

struct Spot {
    parent: PathBuf,
    full: PathBuf,
}

struct RealFile {
    real: PathBuf,
    dir: bool,
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    /// mtime в секундах так же, как его считает статический GET для ETag.
    mtime: i64,
}

async fn canonical_root(root: &Path) -> Result<PathBuf, StatusCode> {
    tokio::fs::canonicalize(root)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)
}

fn segments(relative: &str) -> Result<Vec<String>, ()> {
    if relative.as_bytes().contains(&0) {
        return Err(());
    }
    let mut out = Vec::new();
    for seg in relative.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return Err(());
        }
        out.push(seg.to_string());
    }
    Ok(out)
}

async fn walk(
    base: &Path,
    relative: &str,
    create_parents: bool,
    access: DavAccess,
) -> Result<Spot, StatusCode> {
    let parts = segments(relative).map_err(|_| StatusCode::BAD_REQUEST)?;
    let Some((name, dirs)) = parts.split_last() else {
        return Err(StatusCode::CONFLICT);
    };
    let mut current = base.to_path_buf();
    for dir in dirs {
        let next = current.join(dir);
        match tokio::fs::symlink_metadata(&next).await {
            Ok(_) => {
                let real = tokio::fs::canonicalize(&next)
                    .await
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if !inside(base, &real) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let meta = tokio::fs::metadata(&real)
                    .await
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if !meta.is_dir() {
                    return Err(StatusCode::CONFLICT);
                }
                current = real;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create_parents {
                    return Err(StatusCode::CONFLICT);
                }
                tokio::fs::create_dir(&next)
                    .await
                    .map_err(|_| StatusCode::CONFLICT)?;
                set_access(&next, access.dir_mode())
                    .await
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                let real = tokio::fs::canonicalize(&next)
                    .await
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if !inside(base, &real) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                current = real;
            }
            Err(_) => return Err(StatusCode::FORBIDDEN),
        }
    }
    Ok(Spot {
        full: current.join(name),
        parent: current,
    })
}

async fn real_inside(base: &Path, parts: &[String]) -> Result<RealFile, StatusCode> {
    let mut full = base.to_path_buf();
    for part in parts {
        full.push(part);
    }
    let real = match tokio::fs::canonicalize(&full).await {
        Ok(real) => real,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(StatusCode::NOT_FOUND),
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    };
    if !inside(base, &real) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let meta = tokio::fs::metadata(&real)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(RealFile {
        real,
        dir: meta.is_dir(),
        len: meta.len(),
        modified: meta.modified().ok(),
        created: meta.created().ok(),
        mtime: crate::http::file_mtime(&meta),
    })
}

fn inside(base: &Path, path: &Path) -> bool {
    path.starts_with(base)
}

async fn path_is_dir(path: &Path) -> Result<bool, StatusCode> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Ok(false),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn same_place(src: &Path, dest: &Path) -> bool {
    match tokio::fs::canonicalize(dest).await {
        Ok(real) => real == src,
        Err(_) => false,
    }
}

async fn stream_copy(src: &Path, parent: &Path, dest: &Path) -> Result<(), StatusCode> {
    let temp = temp_path(parent);
    let copied = async {
        let mut input = tokio::fs::File::open(src)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut output = tokio::fs::File::create(&temp)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        tokio::io::copy(&mut input, &mut output)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        output
            .sync_all()
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        drop(output);
        drop(input);
        replace_file(&temp, dest).await
    }
    .await;
    if copied.is_err() {
        let _ = tokio::fs::remove_file(&temp).await;
    }
    copied
}

async fn create_dav_file(path: &Path, mode: u32) -> std::io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        options.mode(mode);
    }
    let file = options.open(path).await?;
    // umask влияет на mode у open(2); chmod после создания фиксирует точный
    // режим. Файлы тела создаются приватно (0600), а dav_access применяется
    // к ним только в PendingPut::commit перед rename.
    set_access(path, mode).await?;
    Ok(file)
}

async fn set_access(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).await
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

async fn replace_file(temp: &Path, dest: &Path) -> Result<(), StatusCode> {
    if path_is_dir(dest).await? {
        return Err(StatusCode::CONFLICT);
    }
    if tokio::fs::rename(temp, dest).await.is_ok() {
        return Ok(());
    }
    if path_is_dir(dest).await? {
        return Err(StatusCode::CONFLICT);
    }
    if tokio::fs::symlink_metadata(dest).await.is_ok() {
        tokio::fs::remove_file(dest)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    tokio::fs::rename(temp, dest)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn temp_path(parent: &Path) -> PathBuf {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        bytes = TEMP_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    }
    let mut name = String::from(".nginr-");
    for byte in bytes {
        name.push(HEX[(byte >> 4) as usize] as char);
        name.push(HEX[(byte & 15) as usize] as char);
    }
    name.push_str(".part");
    parent.join(name)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn host_eq(dest_host: &str, request_host: &str) -> bool {
    let dest = if let Some(rest) = dest_host.strip_prefix('[') {
        rest.split_once(']')
            .map(|(name, _)| name)
            .unwrap_or(dest_host)
    } else {
        dest_host.split(':').next().unwrap_or(dest_host)
    };
    !dest.is_empty() && dest.eq_ignore_ascii_case(request_host)
}

fn percent_decode_path(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_val(bytes[index + 1])?;
            let lo = hex_val(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_val(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, UNIX_EPOCH};

    const ALLPROP: &str = r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;

    fn files() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("note & plan.txt"), b"hello").unwrap();
        fs::create_dir(dir.path().join("folder")).unwrap();
        dir
    }

    async fn propfind_body(
        root: &Path,
        relative: &str,
        depth: u8,
        body: &[u8],
    ) -> Result<String, StatusCode> {
        let types = ContentTypes::default();
        propfind_xml_body(root, relative, depth, body, true, &types).await
    }

    #[tokio::test]
    async fn propfind_allprop_reports_file_and_directory_live_properties() {
        let dir = files();
        let root = dir.path();
        let directory = propfind_xml(root, "", 0).await.unwrap();
        assert!(directory.contains("<D:href>/</D:href>"));
        assert!(directory.contains("<D:displayname>/</D:displayname>"));
        assert!(directory.contains("<D:resourcetype><D:collection/></D:resourcetype>"));
        assert!(directory.contains("<D:getcontentlength>0</D:getcontentlength>"));
        assert!(directory.contains("<D:getcontenttype>httpd/unix-directory</D:getcontenttype>"));
        assert!(directory.contains("<D:getlastmodified>"));
        assert!(directory.contains(" GMT</D:getlastmodified>"));
        assert!(directory.contains("<D:supportedlock></D:supportedlock>"));
        assert!(directory.contains("<D:lockdiscovery></D:lockdiscovery>"));

        let file = propfind_xml(root, "note & plan.txt", 0).await.unwrap();
        assert!(file.contains("<D:href>/note%20%26%20plan.txt</D:href>"));
        assert!(file.contains("<D:displayname>note &amp; plan.txt</D:displayname>"));
        assert!(file.contains("<D:resourcetype></D:resourcetype>"));
        assert!(!file.contains("<D:collection/>"));
        assert!(file.contains("<D:getcontentlength>5</D:getcontentlength>"));
        assert!(file.contains("<D:getcontenttype>text/plain; charset=utf-8</D:getcontenttype>"));
        assert!(file.contains("<D:getlastmodified>"));
        assert!(file.contains(" GMT</D:getlastmodified>"));
        assert!(file.contains("<D:supportedlock></D:supportedlock>"));
        assert!(file.contains("<D:lockdiscovery></D:lockdiscovery>"));
        if fs::metadata(root.join("note & plan.txt"))
            .unwrap()
            .created()
            .is_ok()
        {
            assert!(file.contains("<D:creationdate>"));
        }

        let folder = propfind_xml(root, "folder", 0).await.unwrap();
        assert!(folder.contains("<D:resourcetype><D:collection/></D:resourcetype>"));
        assert!(folder.contains("<D:getcontenttype>httpd/unix-directory</D:getcontenttype>"));
    }

    #[tokio::test]
    async fn propfind_depth_zero_lists_only_the_target_and_depth_one_its_children() {
        let dir = files();
        let root = dir.path();
        let zero = propfind_xml(root, "", 0).await.unwrap();
        assert_eq!(zero.matches("<D:response>").count(), 1);
        assert!(!zero.contains("note &amp; plan.txt"));
        assert!(!zero.contains("folder"));

        let one = propfind_xml(root, "", 1).await.unwrap();
        assert_eq!(one.matches("<D:response>").count(), 3);
        assert!(one.contains("<D:displayname>folder</D:displayname>"));
        assert!(one.contains("<D:displayname>note &amp; plan.txt</D:displayname>"));
        assert!(one.contains("<D:href>/folder</D:href>"));
        assert!(one.contains("<D:href>/note%20%26%20plan.txt</D:href>"));

        let file = propfind_xml(root, "note & plan.txt", 1).await.unwrap();
        assert_eq!(file.matches("<D:response>").count(), 1);
        assert!(file.contains("<D:getcontentlength>5</D:getcontentlength>"));

        assert_eq!(
            propfind_xml(root, "", 2).await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            propfind_body(root, "", 2, b"not xml").await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn propfind_body_selects_properties_and_groups_missing_ones() {
        let dir = files();
        let root = dir.path();
        let default = propfind_xml(root, "", 0).await.unwrap();
        assert_eq!(
            propfind_body(root, "", 0, ALLPROP.as_bytes())
                .await
                .unwrap(),
            default
        );
        assert_eq!(
            propfind_body(root, "", 0, b"  \r\n\t").await.unwrap(),
            default
        );

        let propname = r#"<D:propfind xmlns:D="DAV:"><D:propname/></D:propfind>"#;
        let names = propfind_body(root, "", 0, propname.as_bytes())
            .await
            .unwrap();
        assert!(names.contains("<D:displayname/>"));
        assert!(names.contains("<D:getcontentlength/>"));
        assert!(!names.contains("<D:getcontentlength>"));
        assert!(!names.contains("404 Not Found"));

        let selected = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:test"><D:prop><D:resourcetype/><D:getcontentlength/><D:getetag/><X:custom/></D:prop></D:propfind>"#;
        let xml = propfind_body(root, "", 0, selected.as_bytes())
            .await
            .unwrap();
        assert!(xml.contains("<D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype><D:getcontentlength>0</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>"));
        assert!(xml.contains("<D:propstat><D:prop><D:getetag/><ns0:custom xmlns:ns0=\"urn:test\"/></D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>"));
        assert!(!xml.contains("<D:displayname"));
        assert!(!xml.contains("<D:getlastmodified"));

        let include = r#"<D:propfind xmlns:D="DAV:" xmlns:X="urn:x"><D:allprop/><D:include><D:getetag/><X:extra/><D:getcontentlength/></D:include></D:propfind>"#;
        let xml = propfind_body(root, "note & plan.txt", 0, include.as_bytes())
            .await
            .unwrap();
        assert_eq!(
            xml.matches("<D:getcontentlength>5</D:getcontentlength>")
                .count(),
            1
        );
        let meta = fs::metadata(root.join("note & plan.txt")).unwrap();
        let etag = crate::http::static_etag(crate::http::file_mtime(&meta), meta.len());
        assert_eq!(xml.matches("<D:getetag>").count(), 1);
        assert!(xml.contains(&format!("<D:getetag>{}</D:getetag>", xml_escape(&etag))));
        assert!(!xml.contains("<D:getetag/>"));
        assert!(xml.contains("<ns0:extra xmlns:ns0=\"urn:x\"/>"));
        assert!(xml.contains("404 Not Found"));

        let empty_prop = r#"<D:propfind xmlns:D="DAV:"><D:prop/></D:propfind>"#;
        let xml = propfind_body(root, "", 0, empty_prop.as_bytes())
            .await
            .unwrap();
        assert_eq!(xml.matches("<D:response>").count(), 1);
        assert!(xml.contains("<D:href>/</D:href>"));
        assert!(!xml.contains("<D:propstat>"));
    }

    #[tokio::test]
    async fn propfind_rejects_bad_body_depth_and_missing_paths_without_leaving_xml() {
        let dir = files();
        let root = dir.path();
        let too_deep = format!(
            r#"<D:propfind xmlns:D="DAV:"><D:prop>{}x{}</D:prop></D:propfind>"#,
            "<D:x>".repeat(20),
            "</D:x>".repeat(20)
        );
        let too_many = format!(
            r#"<D:propfind xmlns:D="DAV:"><D:prop>{}</D:prop></D:propfind>"#,
            "<D:x/>".repeat(PROPFIND_MAX_PROPERTIES + 1)
        );
        let bad = [
            "<D:propfind".to_string(),
            r#"<propfind><allprop/></propfind>"#.to_string(),
            r#"<D:notpropfind xmlns:D="DAV:"><D:allprop/></D:notpropfind>"#.to_string(),
            r#"<D:propfind xmlns:D="DAV:"><D:allprop/><D:propname/></D:propfind>"#.to_string(),
            r#"<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/></D:prop><D:propname/></D:propfind>"#.to_string(),
            r#"<D:propfind xmlns:D="DAV:"><D:unknown/></D:propfind>"#.to_string(),
            r#"<D:propfind xmlns:D="DAV:"><D:propname><D:x/></D:propname></D:propfind>"#.to_string(),
            r#"<!DOCTYPE D:propfind [<!ENTITY x "y">]><D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#.to_string(),
            too_deep,
            too_many,
        ];
        for body in &bad {
            assert_eq!(
                propfind_body(root, "", 0, body.as_bytes())
                    .await
                    .unwrap_err(),
                StatusCode::BAD_REQUEST,
                "{body}"
            );
        }
        let oversized = vec![b' '; PROPFIND_MAX_BODY + 1];
        assert_eq!(
            propfind_body(root, "", 0, &oversized).await.unwrap_err(),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        assert_eq!(
            propfind_xml(root, "missing.txt", 0).await.unwrap_err(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            propfind_body(root, "missing.txt", 0, ALLPROP.as_bytes())
                .await
                .unwrap_err(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            propfind_body(root, "missing.txt", 0, b"<bad")
                .await
                .unwrap_err(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            propfind_xml(root, "../outside", 0).await.unwrap_err(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn propfind_escapes_names_and_formats_dates() {
        assert_eq!(xml_escape("<&>\"'"), "&lt;&amp;&gt;&quot;'");
        let when = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(http_date(when), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(iso8601_date(when), "1994-11-06T08:49:37Z");
    }

    #[tokio::test]
    async fn propfind_getetag_matches_static_get_and_tracks_size_mtime_and_etag_off() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = root.join("data.txt");
        fs::write(&path, b"hello").unwrap();
        let types = ContentTypes::default();
        let selected = r#"<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#;
        let etag_for = |path: &Path| {
            let meta = fs::metadata(path).unwrap();
            crate::http::static_etag(crate::http::file_mtime(&meta), meta.len())
        };

        let first = etag_for(&path);
        let first_xml = format!("<D:getetag>{}</D:getetag>", xml_escape(&first));
        let xml = propfind_xml_body(root, "data.txt", 0, selected.as_bytes(), true, &types)
            .await
            .unwrap();
        assert!(xml.contains(&first_xml), "{xml}");
        let all = propfind_xml_body(root, "data.txt", 0, ALLPROP.as_bytes(), true, &types)
            .await
            .unwrap();
        assert!(all.contains(&first_xml), "{all}");

        fs::write(&path, b"hello, world").unwrap();
        let second = etag_for(&path);
        assert_ne!(first, second);
        let xml = propfind_xml_body(root, "data.txt", 0, selected.as_bytes(), true, &types)
            .await
            .unwrap();
        assert!(
            xml.contains(&format!("<D:getetag>{}</D:getetag>", xml_escape(&second))),
            "{xml}"
        );

        let meta = fs::metadata(&path).unwrap();
        let later = meta.modified().unwrap() + Duration::from_secs(3600);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(later)
            .unwrap();
        let third = etag_for(&path);
        assert_ne!(second, third);
        let xml = propfind_xml_body(root, "data.txt", 0, selected.as_bytes(), true, &types)
            .await
            .unwrap();
        assert!(
            xml.contains(&format!("<D:getetag>{}</D:getetag>", xml_escape(&third))),
            "{xml}"
        );

        let off = propfind_xml_body(root, "data.txt", 0, selected.as_bytes(), false, &types)
            .await
            .unwrap();
        assert!(off.contains("<D:getetag/>"), "{off}");
        assert!(off.contains("HTTP/1.1 404 Not Found"), "{off}");
        assert!(!off.contains("<D:getetag>"), "{off}");
        let all_off = propfind_xml_body(root, "data.txt", 0, ALLPROP.as_bytes(), false, &types)
            .await
            .unwrap();
        assert!(!all_off.contains("<D:getetag"), "{all_off}");

        let directory = propfind_xml_body(root, "", 0, selected.as_bytes(), true, &types)
            .await
            .unwrap();
        assert!(directory.contains("<D:getetag/>"), "{directory}");
        assert!(directory.contains("404 Not Found"), "{directory}");
    }

    #[tokio::test]
    async fn propfind_getcontenttype_uses_configured_types_and_default_type() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("page.txt"), b"x").unwrap();
        fs::write(root.join("blob.unknown-ext"), b"x").unwrap();
        let mut types = ContentTypes::default();
        let _ = std::sync::Arc::make_mut(&mut types.map)
            .insert("txt".to_string(), "application/x-custom".to_string());
        types.default_type = Some("application/x-fallback".to_string());
        let selected =
            r#"<D:propfind xmlns:D="DAV:"><D:prop><D:getcontenttype/></D:prop></D:propfind>"#;

        let page = propfind_xml_body(root, "page.txt", 0, selected.as_bytes(), true, &types)
            .await
            .unwrap();
        assert!(
            page.contains("<D:getcontenttype>application/x-custom</D:getcontenttype>"),
            "{page}"
        );
        let unknown = propfind_xml_body(
            root,
            "blob.unknown-ext",
            0,
            selected.as_bytes(),
            true,
            &types,
        )
        .await
        .unwrap();
        assert!(
            unknown.contains("<D:getcontenttype>application/x-fallback</D:getcontenttype>"),
            "{unknown}"
        );
        let builtin_types = ContentTypes::default();
        let builtin = propfind_xml_body(
            root,
            "blob.unknown-ext",
            0,
            selected.as_bytes(),
            true,
            &builtin_types,
        )
        .await
        .unwrap();
        assert!(
            builtin.contains("<D:getcontenttype>application/octet-stream</D:getcontenttype>"),
            "{builtin}"
        );
        let directory = propfind_xml_body(root, "", 0, selected.as_bytes(), true, &types)
            .await
            .unwrap();
        assert!(
            directory.contains("<D:getcontenttype>httpd/unix-directory</D:getcontenttype>"),
            "{directory}"
        );
    }
}
