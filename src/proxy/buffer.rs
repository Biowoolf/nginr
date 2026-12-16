//! Буферизация запросов и ответов обратного прокси.
//!
//! Модель повторяет `ngx_event_pipe`/`ngx_http_upstream` в упрощённом виде:
//! ответ читается из апстрима фоновой задачей в ограниченную память
//! (`proxy_buffers * size`), при переполнении данные уходят во временный файл
//! в `proxy_temp_path` (не больше `proxy_max_temp_file_size`, файл
//! переиспользуется циклически). Клиенту данные начинают отдаваться после
//! заполнения `proxy_busy_buffers_size`, при завершении ответа или когда
//! временные файлы запрещены и память заполнена — тогда апстрим
//! притормаживается до чтения клиентом.
//!
//! Тело запроса при `proxy_request_buffering on` читается целиком до
//! соединения с апстримом в те же ограниченные буферы; при переполнении
//! памяти оно пишется в `proxy_temp_path` (лимит — `client_max_body_size`,
//! как и в nginx, `proxy_max_temp_file_size` к телу запроса не относится).
//! Файл живёт, пока его держит незавершённая попытка/повтор.

use std::io::{self, SeekFrom};
use std::task::Waker;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

use super::*;

/// Действующие значения директив буферизации прокси. Значения уже
/// унаследованы/проверены парсером (nginx `ngx_http_proxy_merge_loc_conf`).
#[derive(Debug, Clone)]
pub struct ProxyBuffers {
    pub buffering: bool,
    pub request_buffering: bool,
    /// `proxy_buffer_size`: размер первого/заголовочного буфера и гранула
    /// буферов памяти ответа.
    pub buffer_size: usize,
    /// `proxy_buffers`: число буферов памяти.
    pub buffers: usize,
    /// Размер одного `proxy_buffers` (`proxy_buffers number size`).
    pub buffer_unit_size: usize,
    /// `proxy_busy_buffers_size`: сколько байт можно держать «занятыми» под
    /// отправку клиенту, пока апстрим ещё читается.
    pub busy_buffers_size: usize,
    /// `proxy_max_temp_file_size`; 0 — временные файлы запрещены.
    pub max_temp_file_size: u64,
    /// `proxy_temp_file_write_size`: размер порции записи/чтения temp-файла.
    pub temp_file_write_size: usize,
    /// `proxy_temp_path`: базовый каталог.
    pub temp_path: PathBuf,
    /// Уровни каталогов `proxy_temp_path` (1..=3 цифры каждый).
    pub temp_levels: Vec<usize>,
}

impl Default for ProxyBuffers {
    fn default() -> Self {
        Self {
            buffering: true,
            request_buffering: true,
            buffer_size: 4096,
            buffers: 8,
            buffer_unit_size: 4096,
            busy_buffers_size: 8192,
            max_temp_file_size: 1024 * 1024 * 1024,
            temp_file_write_size: 8192,
            temp_path: default_temp_path(),
            temp_levels: vec![1, 2],
        }
    }
}

impl ProxyBuffers {
    /// Предел памяти под буферы ответа/запроса: `proxy_buffers * size`.
    pub fn memory_limit(&self) -> usize {
        self.buffers.saturating_mul(self.buffer_unit_size).max(1)
    }
}

/// Префикс/каталог по умолчанию. В nginx это `proxy_temp` относительно
/// префикса сервера; у нас префикса нет, поэтому берётся каталог временных
/// файлов ОС. Явный `proxy_temp_path` всегда имеет приоритет.
pub fn default_temp_path() -> PathBuf {
    std::env::temp_dir().join("nginr-proxy-temp")
}

/// Временный файл с автоматическим удалением. Имя непредсказуемо (16
/// случайных байт `ring::rand`, hex), создаётся только `create_new`.
#[derive(Debug)]
pub(super) struct TempFile {
    path: PathBuf,
}

impl TempFile {
    pub(super) fn path(&self) -> &Path {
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
            match tokio::fs::create_dir(path).await {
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

/// Подготовить каталог для нового файла. Базовый путь — из конфигурации
/// администратора: он может быть относительным/содержать `..`, это не
/// пользовательский ввод. Подкаталоги уровней строятся только из случайного
/// hex-имени, проверяются на симлинки и создаются по одному.
pub(super) async fn temp_dir(path: &Path, levels: &[usize], name: &str) -> io::Result<PathBuf> {
    tokio::fs::create_dir_all(path).await?;
    let mut dir = tokio::fs::canonicalize(path).await?;
    let meta = tokio::fs::symlink_metadata(&dir).await?;
    if !meta.is_dir() {
        return Err(io::Error::other("temp-путь не каталог"));
    }
    let digits: Vec<char> = name.chars().rev().collect();
    let mut at = 0usize;
    for level in levels {
        if *level == 0 || at + *level > digits.len() {
            return Err(io::Error::other("некорректные уровни temp_path"));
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
) -> io::Result<(Arc<TempFile>, tokio::fs::File)> {
    for _ in 0..16 {
        let name = random_hex(16)?;
        let dir = temp_dir(path, levels, &name).await?;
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
    let chunk = chunk.max(1);
    for part in data.chunks(chunk) {
        file.write_all(part).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Тело запроса
// ---------------------------------------------------------------------------

/// Полностью сохранённое тело запроса для повторов (`proxy_next_upstream`).
#[derive(Clone)]
pub(super) enum Replay {
    Memory(Bytes),
    Temp { file: Arc<TempFile>, len: u64 },
}

/// Почему не удалось прочитать тело клиента при `proxy_request_buffering on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BufferFail {
    Limit,
    Timeout,
    Io,
}

/// Прочитать тело клиента целиком в память/временный файл.
///
/// Памяти отводится `proxy_buffers * proxy_buffer_size`; при превышении
/// остаток (вместе с уже накопленным) уходит в `proxy_temp_path`. Лимит
/// размера — только `max` (`client_max_body_size`).
pub(super) async fn buffer_request(
    mut incoming: Incoming,
    max: u64,
    cfg: &ProxyBuffers,
    client_body: &crate::config::ClientBody,
    limit: Duration,
) -> Result<(Replay, u64), BufferFail> {
    // В nginx тело запроса буферизуется по client_body_buffer_size /
    // client_body_temp_path, а не по proxy_buffers / proxy_temp_path.
    let memory_limit = client_body.buffer_size;
    let write_chunk = cfg.temp_file_write_size.max(1);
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
            let frame = next.map_err(|_| BufferFail::Io)?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            let next_total = total.saturating_add(data.len() as u64);
            if next_total > max {
                return Err(BufferFail::Limit);
            }
            total = next_total;
            if let Some(file) = writer.as_mut() {
                write_spill(file, &data, write_chunk)
                    .await
                    .map_err(|_| BufferFail::Io)?;
            } else if memory.len() + data.len() <= memory_limit {
                memory.extend_from_slice(&data);
            } else {
                let (temp_file, mut file) =
                    create_temp_file(&client_body.temp_path, &client_body.temp_levels)
                        .await
                        .map_err(|_| BufferFail::Io)?;
                write_spill(&mut file, &memory, write_chunk)
                    .await
                    .map_err(|_| BufferFail::Io)?;
                write_spill(&mut file, &data, write_chunk)
                    .await
                    .map_err(|_| BufferFail::Io)?;
                memory = Vec::new();
                memory.shrink_to_fit();
                temp = Some(temp_file);
                writer = Some(file);
            }
        }
        if let Some(file) = writer.as_mut() {
            file.flush().await.map_err(|_| BufferFail::Io)?;
        }
        drop(writer);
        match temp {
            Some(file) => Ok((Replay::Temp { file, len: total }, total)),
            None => Ok((Replay::Memory(Bytes::from(memory)), total)),
        }
    };
    match tokio::time::timeout(limit, work).await {
        Ok(result) => result,
        Err(_) => Err(BufferFail::Timeout),
    }
}

/// Потоковое чтение временного файла для одной попытки запроса. Каждому
/// повтору — свой канал/дескриптор с начала файла; канал ограничен, поэтому
/// файл читается не быстрее, чем его разбирает hyper.
pub(super) fn replay_stream(
    file: &Arc<TempFile>,
    len: u64,
    chunk: usize,
) -> mpsc::Receiver<Result<Bytes, BodyFail>> {
    let (tx, rx) = mpsc::channel(2);
    let path = file.path().to_path_buf();
    let chunk = chunk.max(1);
    tokio::spawn(async move {
        let mut handle = match tokio::fs::File::open(&path).await {
            Ok(handle) => handle,
            Err(_) => {
                let _ = tx.send(Err(BodyFail(FailKind::Reset))).await;
                return;
            }
        };
        let mut left = len;
        while left > 0 {
            let want = usize::try_from(left.min(chunk as u64)).unwrap_or(chunk);
            let mut buf = vec![0u8; want];
            if handle.read_exact(&mut buf).await.is_err() {
                let _ = tx.send(Err(BodyFail(FailKind::Reset))).await;
                return;
            }
            if tx.send(Ok(Bytes::from(buf))).await.is_err() {
                return;
            }
            left -= want as u64;
        }
    });
    rx
}

// ---------------------------------------------------------------------------
// Тело ответа
// ---------------------------------------------------------------------------

struct BufState {
    memory: VecDeque<Bytes>,
    memory_bytes: usize,
    received: u64,
    spilled: bool,
    _temp: Option<Arc<TempFile>>,
    file_written: u64,
    file_read: u64,
    reader: Option<mpsc::Receiver<Result<Bytes, io::Error>>>,
    complete: bool,
    error: Option<io::Error>,
    trailers: Vec<HeaderMap>,
    consumer_waker: Option<Waker>,
    started: bool,
    stall_no_spill: bool,
}

struct BufShared {
    state: Mutex<BufState>,
    /// Будит фоновую задачу, когда клиент освободил память/место в temp-файле.
    space: Notify,
    /// Будит задачу чтения temp-файла после записи/завершения.
    file_ready: Notify,
    cfg: ProxyBuffers,
}

impl BufShared {
    fn wake_consumer(&self) {
        let waker = {
            let mut state = self.state.lock().unwrap_or_else(|err| err.into_inner());
            state.consumer_waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct Spill {
    file: tokio::fs::File,
    #[allow(dead_code)]
    temp: Arc<TempFile>,
    capacity: u64,
}

enum Step {
    Stored,
    StartSpill(VecDeque<Bytes>),
    WriteFile,
    WaitSpace,
    WaitTempSpace,
}

async fn append_chunk(
    shared: &Arc<BufShared>,
    spill: &mut Option<Spill>,
    chunk: Bytes,
) -> io::Result<()> {
    let cfg = &shared.cfg;
    let memory_limit = cfg.memory_limit();
    let len = chunk.len();
    if len == 0 {
        return Ok(());
    }
    loop {
        let step = {
            let mut state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
            if let Some(active) = spill.as_ref() {
                if state.file_written.saturating_sub(state.file_read) + len as u64 > active.capacity
                {
                    Step::WaitTempSpace
                } else {
                    Step::WriteFile
                }
            } else if state.memory_bytes + len <= memory_limit {
                state.memory.push_back(chunk.clone());
                state.memory_bytes += len;
                state.received += len as u64;
                Step::Stored
            } else if cfg.max_temp_file_size > 0
                && state.memory_bytes as u64 + len as u64 <= cfg.max_temp_file_size
            {
                let taken: VecDeque<Bytes> = std::mem::take(&mut state.memory);
                state.memory_bytes = 0;
                state.spilled = true;
                Step::StartSpill(taken)
            } else {
                // Временный файл запрещён или уже не вмещает: как
                // ngx_event_pipe, притормаживаем апстрим и отдаём занятые
                // буферы клиенту.
                state.stall_no_spill = true;
                Step::WaitSpace
            }
        };
        match step {
            Step::Stored => {
                shared.wake_consumer();
                return Ok(());
            }
            Step::WaitSpace => {
                shared.wake_consumer();
                shared.space.notified().await;
            }
            Step::WaitTempSpace => {
                // permit у Notify сохраняется, если сигнал уже был.
                shared.space.notified().await;
            }
            Step::WriteFile => {
                let active = spill.as_mut().expect("WriteFile => spill");
                let written = {
                    let state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
                    state.file_written
                };
                let capacity = active.capacity.max(1);
                let mut offset = written;
                let mut rest = chunk;
                while !rest.is_empty() {
                    let phys = offset % capacity;
                    let room = (capacity - phys) as usize;
                    let take = rest.len().min(room);
                    let part = rest.split_to(take);
                    active.file.seek(SeekFrom::Start(phys)).await?;
                    active.file.write_all(&part).await?;
                    offset += take as u64;
                }
                {
                    let mut state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
                    state.file_written = offset;
                    state.received += len as u64;
                }
                shared.file_ready.notify_one();
                return Ok(());
            }
            Step::StartSpill(taken) => {
                let capacity = cfg.max_temp_file_size;
                let write_chunk = cfg.temp_file_write_size.max(1);
                let (temp, mut file) = create_temp_file(&cfg.temp_path, &cfg.temp_levels).await?;
                let mut written = 0u64;
                for part in taken.iter().chain(std::iter::once(&chunk)) {
                    write_spill(&mut file, part, write_chunk).await?;
                    written += part.len() as u64;
                }
                let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(2);
                {
                    let mut state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
                    state._temp = Some(Arc::clone(&temp));
                    state.file_written = written;
                    state.file_read = 0;
                    state.reader = Some(rx);
                    state.received += len as u64;
                }
                spawn_file_reader(
                    Arc::clone(shared),
                    Arc::clone(&temp),
                    capacity,
                    tx,
                    write_chunk,
                );
                *spill = Some(Spill {
                    file,
                    temp,
                    capacity: capacity.max(1),
                });
                shared.wake_consumer();
                shared.file_ready.notify_one();
                return Ok(());
            }
        }
    }
}

fn spawn_file_reader(
    shared: Arc<BufShared>,
    temp: Arc<TempFile>,
    capacity: u64,
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    chunk: usize,
) {
    let capacity = capacity.max(1);
    let chunk = chunk.max(1);
    let path = temp.path().to_path_buf();
    tokio::spawn(async move {
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(error) => {
                let _ = tx
                    .send(Err(io::Error::new(
                        error.kind(),
                        format!("temp open: {error}"),
                    )))
                    .await;
                return;
            }
        };
        let mut pos = 0u64;
        loop {
            let next = {
                let mut state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
                if pos < state.file_written {
                    Some((false, None))
                } else if let Some(error) = state.error.take() {
                    Some((true, Some(error)))
                } else if state.complete {
                    Some((true, None))
                } else {
                    None
                }
            };
            let Some((finished, error)) = next else {
                tokio::select! {
                    _ = shared.file_ready.notified() => {}
                    _ = tx.closed() => return,
                }
                continue;
            };
            let written = {
                let state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
                state.file_written
            };
            if pos < written {
                let phys = pos % capacity;
                let want = (chunk as u64)
                    .min(written - pos)
                    .min(capacity - phys)
                    .max(1) as usize;
                let mut buf = vec![0u8; want];
                if let Err(error) = file.seek(SeekFrom::Start(phys)).await {
                    let _ = tx.send(Err(io::Error::new(error.kind(), error))).await;
                    return;
                }
                if let Err(error) = file.read_exact(&mut buf).await {
                    let _ = tx
                        .send(Err(io::Error::new(
                            error.kind(),
                            format!("temp read: {error}"),
                        )))
                        .await;
                    return;
                }
                pos += want as u64;
                {
                    let mut state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
                    state.file_read = pos;
                }
                shared.space.notify_one();
                if tx.send(Ok(Bytes::from(buf))).await.is_err() {
                    return;
                }
                continue;
            }
            if let Some(error) = error {
                let _ = tx.send(Err(error)).await;
                return;
            }
            if finished {
                drop(file);
                return;
            }
        }
    });
}

struct FillBody {
    body: RespBody,
}

impl FillBody {
    async fn fill(mut self, shared: Arc<BufShared>) -> io::Result<()> {
        let cfg = shared.cfg.clone();
        let mut spill: Option<Spill> = None;
        let chunk_size = cfg.buffer_size.max(1);
        loop {
            let next = self.body.frame().await;
            let Some(next) = next else {
                break;
            };
            let frame = next.map_err(|error| io::Error::other(format!("upstream: {error}")))?;
            match frame.into_data() {
                Ok(mut data) => {
                    while !data.is_empty() {
                        let take = data.len().min(chunk_size);
                        let chunk = data.split_to(take);
                        append_chunk(&shared, &mut spill, chunk).await?;
                    }
                }
                Err(frame) => {
                    if let Ok(map) = frame.into_trailers() {
                        let mut state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
                        state.trailers.push(map);
                    }
                }
            }
        }
        if let Some(mut active) = spill.take() {
            active.file.flush().await?;
            drop(active);
        }
        Ok(())
    }
}

async fn fill_task(body: RespBody, shared: Arc<BufShared>) {
    let result = FillBody { body }.fill(Arc::clone(&shared)).await;
    let mut state = shared.state.lock().unwrap_or_else(|err| err.into_inner());
    state.complete = true;
    if let Err(error) = result {
        state.error = Some(error);
    }
    let waker = state.consumer_waker.take();
    drop(state);
    if let Some(waker) = waker {
        waker.wake();
    }
    shared.file_ready.notify_one();
    shared.space.notify_one();
}

struct BufferedBody {
    shared: Arc<BufShared>,
    /// Исходное тело до первого poll: фоновая задача чтения стартует лениво,
    /// чтобы drop ответа до отправки клиенту не оставлял асинхронный след
    /// (и не читал апстрим для ответа, который никто не запросит).
    pending: Option<RespBody>,
    reader: Option<mpsc::Receiver<Result<Bytes, io::Error>>>,
    abort: Option<tokio::task::AbortHandle>,
    done: bool,
}

impl Drop for BufferedBody {
    fn drop(&mut self) {
        if let Some(abort) = self.abort.take() {
            abort.abort();
        }
    }
}

impl BufferedBody {
    fn ensure_started(&mut self) {
        let Some(body) = self.pending.take() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let task = handle.spawn(with_optional_context(
            trace::current(),
            fill_task(body, Arc::clone(&self.shared)),
        ));
        self.abort = Some(task.abort_handle());
        drop(task);
    }
}

impl Body for BufferedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        this.ensure_started();
        loop {
            if let Some(reader) = this.reader.as_mut() {
                match reader.poll_recv(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Some(Ok(bytes))) => {
                        if bytes.is_empty() {
                            continue;
                        }
                        return Poll::Ready(Some(Ok(Frame::data(bytes))));
                    }
                    Poll::Ready(Some(Err(error))) => {
                        this.done = true;
                        return Poll::Ready(Some(Err(error)));
                    }
                    Poll::Ready(None) => {
                        this.reader = None;
                    }
                }
            }
            let mut state = this
                .shared
                .state
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            if this.reader.is_none() && state.spilled && state.reader.is_some() {
                this.reader = state.reader.take();
                drop(state);
                continue;
            }
            let allow = state.started
                || state.complete
                || state.received >= this.shared.cfg.busy_buffers_size as u64
                || state.stall_no_spill;
            if allow && !state.memory.is_empty() {
                let chunk = state.memory.pop_front().expect("checked non-empty");
                state.memory_bytes = state.memory_bytes.saturating_sub(chunk.len());
                state.started = true;
                drop(state);
                this.shared.space.notify_one();
                return Poll::Ready(Some(Ok(Frame::data(chunk))));
            }
            if this.reader.is_none() {
                if let Some(error) = state.error.take() {
                    this.done = true;
                    return Poll::Ready(Some(Err(error)));
                }
            }
            if state.complete && this.reader.is_none() {
                if !state.trailers.is_empty() {
                    let trailers = state.trailers.remove(0);
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                this.done = true;
                return Poll::Ready(None);
            }
            state.consumer_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
    }
}

/// Обернуть тело ответа буферизующим слоем, если `proxy_buffering on`.
/// Возвращает исходное тело при `off` и если нет tokio-рантайма (тесты без
/// сервера): тогда поведение остаётся прямым потоковым.
pub(super) fn buffer_response(body: RespBody, cfg: &ProxyBuffers) -> RespBody {
    if !cfg.buffering {
        return body;
    }
    if tokio::runtime::Handle::try_current().is_err() {
        return body;
    }
    let shared = Arc::new(BufShared {
        state: Mutex::new(BufState {
            memory: VecDeque::new(),
            memory_bytes: 0,
            received: 0,
            spilled: false,
            _temp: None,
            file_written: 0,
            file_read: 0,
            reader: None,
            complete: false,
            error: None,
            trailers: Vec::new(),
            consumer_waker: None,
            started: false,
            stall_no_spill: false,
        }),
        space: Notify::new(),
        file_ready: Notify::new(),
        cfg: cfg.clone(),
    });
    BufferedBody {
        shared,
        pending: Some(body),
        reader: None,
        abort: None,
        done: false,
    }
    .boxed()
}
