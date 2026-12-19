//! Temporary files for buffered FastCGI/SCGI/uWSGI replies that exceed the
//! in-memory `*_buffers` cap. Names end in `.tmp` and are removed when the
//! guard is dropped, including on error paths.

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// Spill settings copied from the location after merge.
#[derive(Clone, Debug)]
pub(crate) struct SpillCfg {
    pub memory: usize,
    pub max_temp: u64,
    pub write_size: usize,
    pub path: PathBuf,
    pub levels: Vec<usize>,
    /// Effective `*_busy_buffers_size`. Buffered send starts once the body
    /// reaches this size, the reply completes, or memory is full with temp
    /// files disabled.
    pub busy: usize,
}

impl SpillCfg {
    pub(super) fn allows_spill(&self) -> bool {
        self.max_temp > 0
    }

    /// nginx/proxy busy timing: start sending after `busy` body bytes, when
    /// the reply is complete, or when the memory cap is full and temp files
    /// are disabled.
    pub(super) fn should_start_send(&self, received: usize, complete: bool) -> bool {
        complete || received >= self.busy || (!self.allows_spill() && received >= self.memory)
    }

    /// Known `Content-Length` that cannot fit in memory or temp files.
    pub(super) fn rejects_known_length(&self, need: usize) -> bool {
        need > self.memory && (!self.allows_spill() || need as u64 > self.max_temp)
    }
}

/// Accumulates a buffered reply: stays in memory until `memory`, then writes
/// a temp file when `max_temp` allows it.
pub(super) struct ReplyStore {
    cfg: SpillCfg,
    memory: Vec<u8>,
    spill: Option<SpillFile>,
    len: usize,
}

struct SpillFile {
    _guard: TempGuard,
    file: tokio::fs::File,
}

struct TempGuard {
    path: PathBuf,
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => {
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

impl ReplyStore {
    pub(super) fn new(cfg: SpillCfg) -> Self {
        Self {
            cfg,
            memory: Vec::new(),
            spill: None,
            len: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// `body_len` is the reply body counted against `max_temp_file_size`.
    /// Before the body is known, pass the accumulated stdout/body length.
    pub(super) async fn push(&mut self, data: &[u8], body_len: usize) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        let next = self.len.saturating_add(data.len());
        if self.spill.is_none() && next <= self.cfg.memory {
            self.memory.extend_from_slice(data);
            self.len = next;
            return Ok(());
        }
        if !self.cfg.allows_spill() || body_len as u64 > self.cfg.max_temp {
            return Err(());
        }
        if self.spill.is_none() {
            self.open_spill().await?;
        }
        let spill = self.spill.as_mut().ok_or(())?;
        write_chunks(&mut spill.file, data, self.cfg.write_size)
            .await
            .map_err(|_| ())?;
        self.len = next;
        Ok(())
    }

    pub(super) async fn finish(mut self) -> Result<Vec<u8>, ()> {
        let Some(mut spill) = self.spill.take() else {
            return Ok(self.memory);
        };
        spill.file.flush().await.map_err(|_| ())?;
        spill
            .file
            .seek(std::io::SeekFrom::Start(0))
            .await
            .map_err(|_| ())?;
        let mut out = Vec::with_capacity(self.len);
        spill.file.read_to_end(&mut out).await.map_err(|_| ())?;
        drop(spill);
        Ok(out)
    }

    /// Copy the bytes accumulated so far without finishing the store. Used
    /// when busy send starts after a spill to a temp file.
    pub(super) async fn copy_all(&mut self) -> Result<Vec<u8>, ()> {
        let Some(spill) = self.spill.as_mut() else {
            return Ok(self.memory.clone());
        };
        spill.file.flush().await.map_err(|_| ())?;
        spill
            .file
            .seek(std::io::SeekFrom::Start(0))
            .await
            .map_err(|_| ())?;
        let mut out = Vec::with_capacity(self.len);
        spill.file.read_to_end(&mut out).await.map_err(|_| ())?;
        spill
            .file
            .seek(std::io::SeekFrom::End(0))
            .await
            .map_err(|_| ())?;
        Ok(out)
    }

    pub(super) fn spill_cfg(&self) -> &SpillCfg {
        &self.cfg
    }

    async fn open_spill(&mut self) -> Result<(), ()> {
        let (guard, mut file) = create_temp_file(&self.cfg.path, &self.cfg.levels)
            .await
            .map_err(|_| ())?;
        if !self.memory.is_empty() {
            write_chunks(&mut file, &self.memory, self.cfg.write_size)
                .await
                .map_err(|_| ())?;
            self.memory.clear();
        }
        self.spill = Some(SpillFile {
            _guard: guard,
            file,
        });
        Ok(())
    }
}

async fn write_chunks(file: &mut tokio::fs::File, data: &[u8], chunk: usize) -> io::Result<()> {
    let chunk = chunk.max(1);
    for part in data.chunks(chunk) {
        file.write_all(part).await?;
    }
    Ok(())
}

fn random_hex(bytes: usize) -> io::Result<String> {
    use ring::rand::SecureRandom as _;
    use std::fmt::Write as _;
    let rng = ring::rand::SystemRandom::new();
    let mut raw = vec![0u8; bytes];
    rng.fill(&mut raw)
        .map_err(|_| io::Error::other("random source unavailable"))?;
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
                return Err(io::Error::other("temp directory is a symlink"));
            }
            if !meta.is_dir() {
                return Err(io::Error::other("temp path is not a directory"));
            }
            Ok(())
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            match tokio::fs::create_dir(path).await {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
            let meta = tokio::fs::symlink_metadata(path).await?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::other("temp path is not a directory"));
            }
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn temp_dir(path: &Path, levels: &[usize], name: &str) -> io::Result<PathBuf> {
    tokio::fs::create_dir_all(path).await?;
    let mut dir = tokio::fs::canonicalize(path).await?;
    let meta = tokio::fs::symlink_metadata(&dir).await?;
    if !meta.is_dir() {
        return Err(io::Error::other("temp path is not a directory"));
    }
    let digits: Vec<char> = name.chars().rev().collect();
    let mut at = 0usize;
    for level in levels {
        if *level == 0 || at + *level > digits.len() {
            return Err(io::Error::other("invalid temp_path levels"));
        }
        let part: String = digits[at..at + *level].iter().collect();
        at += *level;
        dir = dir.join(part);
        ensure_dir(&dir).await?;
    }
    Ok(dir)
}

async fn create_temp_file(
    path: &Path,
    levels: &[usize],
) -> io::Result<(TempGuard, tokio::fs::File)> {
    for _ in 0..16 {
        let name = random_hex(16)?;
        let dir = temp_dir(path, levels, &name).await?;
        let file_path = dir.join(format!("{name}.tmp"));
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&file_path) {
            Ok(file) => {
                return Ok((
                    TempGuard { path: file_path },
                    tokio::fs::File::from_std(file),
                ));
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "could not create a unique temp file",
    ))
}
