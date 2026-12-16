//! WebDAV: PUT/DELETE/MKCOL/COPY/MOVE/PROPFIND в jail каталога.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hyper::StatusCode;
use ring::rand::{SecureRandom, SystemRandom};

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
        .map(|_| ())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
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
        return Ok(true);
    }
    if path_is_dir(&spot.full).await? {
        return Err(StatusCode::CONFLICT);
    }
    let fresh = tokio::fs::symlink_metadata(&spot.full).await.is_err();
    if fresh && tokio::fs::rename(&src.real, &spot.full).await.is_ok() {
        return Ok(true);
    }
    stream_copy(&src.real, &spot.parent, &spot.full).await?;
    if !same_place(&src.real, &spot.full).await {
        tokio::fs::remove_file(&src.real)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok(fresh)
}

pub async fn propfind_xml(root: &Path, relative: &str, depth: u8) -> Result<String, StatusCode> {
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
        size: if src.dir { 0 } else { src.len },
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
            let size = if meta.file_type().is_file() {
                meta.len()
            } else {
                0
            };
            rows.push(PropRow {
                href: encode_href(&parts, &name),
                name,
                size,
            });
        }
    }
    Ok(render_propfind(&rows))
}

struct PropRow {
    href: String,
    name: String,
    size: u64,
}

fn render_propfind(rows: &[PropRow]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    for row in rows {
        out.push_str("<D:response><D:href>");
        out.push_str(&xml_escape(&row.href));
        out.push_str("</D:href><D:propstat><D:prop><D:displayname>");
        out.push_str(&xml_escape(&row.name));
        out.push_str("</D:displayname><D:getcontentlength>");
        out.push_str(&row.size.to_string());
        out.push_str(
            "</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\n",
        );
    }
    out.push_str("</D:multistatus>\n");
    out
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
