//! Общая буферизация входного тела клиента.
//!
//! Используется HTTP-core (дренаж/лимит для путей, которые не читают тело),
//! приложениями (`fastcgi`/`scgi`/`uwsgi`) и proxy request buffering. Пока
//! тело помещается в `client_body_buffer_size`, оно хранится в памяти; при
//! переполнении всё накопленное пишется во временный файл в
//! `client_body_temp_path`, который удаляется при успехе, ошибке, лимите,
//! таймауте и отмене будущего (обрыв клиента).
//!
//! Временные файлы создаются только с `create_new` и случайным именем
//! (16 случайных байт `ring::rand`), на Unix с правами 0600. Каталоги уровней
//! строятся из хвоста случайного имени; сама база канонизируется, а каждый
//! создаваемый подкаталог проверяется как настоящий каталог (не симлинк).
//!
//! `Expect: 100-continue`: hyper отправляет `100 Continue` только при первом
//! опросе тела. Поэтому объявленный слишком большой `Content-Length`
//! отвергается `413` до чтения и без `100 Continue`; когда тело действительно
//! читается (spill/replay, chunked-drain), `100 Continue` уходит до чтения.

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;

use crate::config::ClientBody;

/// Почему не удалось прочитать/дренировать тело клиента.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyError {
    Limit,
    Timeout,
    Io,
    /// Ошибка временного файла/каталога (temp unwritable, диск и т.п.).
    Storage,
}

/// Временный файл с автоматическим удалением.
#[derive(Debug)]
pub(crate) struct TempFile {
    path: PathBuf,
}

impl TempFile {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                // Windows не даёт удалить файл, пока закрывается дескриптор
                // параллельной задачи чтения/записи. Пробуем асинхронно.
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let path = self.path.clone();
                    handle.spawn(async move {
                        let mut delay = Duration::from_millis(10);
                        for _ in 0..80 {
                            match tokio::fs::remove_file(&path).await {
                                Ok(()) => return,
                                Err(error) if error.kind() == ErrorKind::NotFound => return,
                                Err(_) => {
                                    tokio::time::sleep(delay).await;
                                    delay = (delay * 2).min(Duration::from_secs(1));
                                }
                            }
                        }
                    });
                }
            }
        }
    }
}

/// Полностью сохранённое тело запроса.
#[derive(Clone)]
pub(crate) enum StoredBody {
    Memory(Bytes),
    Temp { file: Arc<TempFile>, len: u64 },
}

impl StoredBody {
    /// Превратить сохранённое тело в единый `Bytes`. Temp-файл читается
    /// целиком и удаляется после возврата (если на него больше никто не
    /// ссылается).
    pub(crate) async fn into_bytes(self) -> io::Result<Bytes> {
        match self {
            Self::Memory(bytes) => Ok(bytes),
            Self::Temp { file, len } => {
                let mut handle = tokio::fs::File::open(file.path()).await?;
                let mut output = vec![
                    0u8;
                    usize::try_from(len).map_err(|_| {
                        io::Error::new(ErrorKind::InvalidData, "слишком большое тело для памяти")
                    })?
                ];
                tokio::io::AsyncReadExt::read_exact(&mut handle, &mut output).await?;
                Ok(Bytes::from(output))
            }
        }
    }
}

fn random_hex(bytes: usize) -> io::Result<String> {
    use ring::rand::SecureRandom as _;
    use std::fmt::Write as _;
    let rng = ring::rand::SystemRandom::new();
    let mut raw = vec![0u8; bytes];
    rng.fill(&mut raw)
        .map_err(|_| io::Error::other("источник случайности недоступен"))?;
    let mut out = String::with_capacity(bytes * 2);
    for byte in raw {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

async fn ensure_dir(path: &Path) -> io::Result<()> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::other("temp-каталог является симлинком"));
            }
            if !meta.is_dir() {
                return Err(io::Error::other("temp-путь не каталог"));
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            // mode() есть только на Unix, на Windows builder не изменяется.
            #[allow(unused_mut)]
            let mut builder = tokio::fs::DirBuilder::new();
            #[cfg(unix)]
            builder.mode(0o700);
            match builder.create(path).await {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let meta = tokio::fs::symlink_metadata(path).await?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::other("temp-путь не каталог"));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn ensure_base_dir(path: &Path) -> io::Result<()> {
    let mut builder = tokio::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    match builder.create(path).await {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let meta = tokio::fs::symlink_metadata(path).await?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::other("temp-путь не каталог"));
    }
    Ok(())
}

async fn temp_dir(cfg: &ClientBody, name: &str) -> io::Result<PathBuf> {
    ensure_base_dir(&cfg.temp_path).await?;
    let mut dir = tokio::fs::canonicalize(&cfg.temp_path).await?;
    let meta = tokio::fs::symlink_metadata(&dir).await?;
    if !meta.is_dir() {
        return Err(io::Error::other("temp-путь не каталог"));
    }
    let digits: Vec<char> = name.chars().rev().collect();
    let mut at = 0usize;
    for level in &cfg.temp_levels {
        if *level == 0 || at + *level > digits.len() {
            return Err(io::Error::other(
                "некорректные уровни client_body_temp_path",
            ));
        }
        let part: String = digits[at..at + *level].iter().collect();
        at += *level;
        dir = dir.join(part);
        ensure_dir(&dir).await?;
    }
    Ok(dir)
}

async fn create_temp_file(cfg: &ClientBody) -> io::Result<(Arc<TempFile>, tokio::fs::File)> {
    for _ in 0..16 {
        let name = random_hex(16)?;
        let dir = temp_dir(cfg, &name).await?;
        let path = dir.join(format!("{name}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(file) => {
                let temp = Arc::new(TempFile { path });
                return Ok((temp, tokio::fs::File::from_std(file)));
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "не удалось создать уникальный temp-файл",
    ))
}

async fn write_spill(file: &mut tokio::fs::File, data: &[u8], chunk: usize) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let chunk = chunk.max(1);
    for part in data.chunks(chunk) {
        file.write_all(part).await?;
    }
    Ok(())
}

/// Прочитать тело клиента целиком в память до `cfg.buffer_size`, затем во
/// временный файл. Лимит `max` проверяется до добавления очередного кадра:
/// chunked-тело сверх лимита даёт `BodyError::Limit` без создания файла.
pub(crate) async fn buffer_request(
    mut incoming: Incoming,
    max: u64,
    cfg: &ClientBody,
    timeout: Duration,
) -> Result<(StoredBody, u64), BodyError> {
    let memory_limit = cfg.buffer_size;
    let write_chunk = 8 * 1024usize;
    let work = async {
        let mut memory: Vec<u8> = Vec::new();
        let mut total = 0u64;
        // Порядок объявлений важен: writer удаляется раньше temp-файла.
        let mut temp: Option<Arc<TempFile>> = None;
        let mut writer: Option<tokio::fs::File> = None;
        loop {
            let Some(next) = incoming.frame().await else {
                break;
            };
            let frame = next.map_err(|_| BodyError::Io)?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            let next_total = total.saturating_add(data.len() as u64);
            if next_total > max {
                return Err(BodyError::Limit);
            }
            total = next_total;
            if let Some(file) = writer.as_mut() {
                write_spill(file, &data, write_chunk)
                    .await
                    .map_err(|_| BodyError::Io)?;
            } else if memory.len() + data.len() <= memory_limit {
                memory.extend_from_slice(&data);
            } else {
                let (temp_file, mut file) = create_temp_file(cfg)
                    .await
                    .map_err(|_| BodyError::Storage)?;
                write_spill(&mut file, &memory, write_chunk)
                    .await
                    .map_err(|_| BodyError::Storage)?;
                write_spill(&mut file, &data, write_chunk)
                    .await
                    .map_err(|_| BodyError::Storage)?;
                memory = Vec::new();
                memory.shrink_to_fit();
                temp = Some(temp_file);
                writer = Some(file);
            }
        }
        if let Some(file) = writer.as_mut() {
            tokio::io::AsyncWriteExt::flush(file)
                .await
                .map_err(|_| BodyError::Storage)?;
        }
        drop(writer);
        match temp {
            Some(file) => Ok((StoredBody::Temp { file, len: total }, total)),
            None => Ok((StoredBody::Memory(Bytes::from(memory)), total)),
        }
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(result) => result,
        Err(_) => Err(BodyError::Timeout),
    }
}

/// Прочитать тело целиком и вернуть его в памяти (`Bytes`). Временный файл
/// используется только если тело больше `client_body_buffer_size`.
pub(crate) async fn collect(
    incoming: Incoming,
    max: u64,
    cfg: &ClientBody,
    timeout: Duration,
) -> Result<Bytes, BodyError> {
    let (stored, _) = buffer_request(incoming, max, cfg, timeout).await?;
    stored.into_bytes().await.map_err(|_| BodyError::Storage)
}

/// Дочитать и отбросить тело клиента, не удерживая его в памяти и не создавая
/// temp-файл. Лимит проверяется по фактически пришедшим байтам, поэтому
/// chunked-тело без Content-Length тоже даёт `Limit`.
pub(crate) async fn drain(
    mut incoming: Incoming,
    max: u64,
    timeout: Duration,
) -> Result<u64, BodyError> {
    let work = async {
        let mut total = 0u64;
        loop {
            let Some(next) = incoming.frame().await else {
                break;
            };
            let frame = next.map_err(|_| BodyError::Io)?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            total = total.saturating_add(data.len() as u64);
            if total > max {
                return Err(BodyError::Limit);
            }
        }
        Ok(total)
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(result) => result,
        Err(_) => Err(BodyError::Timeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_temp_path_is_unique_and_not_fixed() {
        let first = ClientBody::default();
        let second = ClientBody::default();
        assert_ne!(
            first.temp_path,
            std::env::temp_dir().join("nginr-client-temp")
        );
        assert_ne!(first.temp_path, second.temp_path);
        assert_eq!(
            first.temp_path.parent(),
            Some(std::env::temp_dir().as_path())
        );
        let name = first.temp_path.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("nginr-client-temp-"));
        assert!(name.len() > "nginr-client-temp-".len());
    }

    #[tokio::test]
    async fn spilled_temp_dir_is_private_and_file_is_removed() {
        let cfg = ClientBody::default();
        let (temp, file) = create_temp_file(&cfg).await.unwrap();
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::symlink_metadata(&cfg.temp_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "temp-каталог должен быть приватным");
        }
        let spilled = temp.path().to_path_buf();
        assert!(spilled.is_file());
        drop(temp);
        assert!(!spilled.exists(), "temp-файл не удалён");
        let _ = std::fs::remove_dir_all(&cfg.temp_path);
    }
}
