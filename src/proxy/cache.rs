use super::*;

use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone)]
pub struct CacheTime {
    pub codes: Vec<u16>,
    pub any: bool,
    pub time: Duration,
}

/// Значение `$upstream_cache_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStatus {
    Miss,
    Bypass,
    Expired,
    Stale,
    Updating,
    Revalidated,
    Hit,
}

impl CacheStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Miss => "MISS",
            Self::Bypass => "BYPASS",
            Self::Expired => "EXPIRED",
            Self::Stale => "STALE",
            Self::Updating => "UPDATING",
            Self::Revalidated => "REVALIDATED",
            Self::Hit => "HIT",
        }
    }
}

const DEFAULT_CACHE_MIN_FREE_BYTES: u64 = 0;
const DEFAULT_CACHE_MANAGER_FILES: usize = 100;
const DEFAULT_CACHE_MANAGER_SLEEP: Duration = Duration::from_millis(50);
const DEFAULT_CACHE_MANAGER_THRESHOLD: Duration = Duration::from_millis(200);
const DEFAULT_CACHE_LOADER_FILES: usize = 100;
const DEFAULT_CACHE_LOADER_SLEEP: Duration = Duration::from_millis(50);
const DEFAULT_CACHE_LOADER_THRESHOLD: Duration = Duration::from_millis(200);

/// Жёсткий потолок числа записей индекса кэша. Это замена nginx-овскому
/// slab/watermark: метаданные nginr не входят в `keys_zone`, поэтому
/// огромный (или подброшенный в cache-каталог) набор файлов не должен
/// раздувать RAM без предела. Достигнув потолка, loader прекращает импорт.
pub(super) const CACHE_INDEX_MAX_ENTRIES: usize = 1_000_000;

/// Минимальная длина корректной cache-записи: заголовок `NGC1` — 16 байт.
/// Файлы короче loader не импортирует (и ничего не удаляет).
pub(super) const CACHE_ENTRY_MIN_LEN: u64 = 16;

/// Каталог кэша. `declared` (`keys_zone`) — ленивый бюджет PAYLOAD байт
/// горячего RAM-слоя: заранее память под него не выделяется.
#[derive(Debug)]
pub struct CacheZone {
    pub(super) name: String,
    pub declared: u64,
    pub(super) path: PathBuf,
    pub(super) max_size: Option<u64>,
    /// `proxy_cache_path ... inactive=...`; `None` — прямые
    /// `CacheZone::open(..., None, ...)` в тестах (без срока).
    /// `pub(crate)`, чтобы parser-тесты могли проверить default 600s.
    pub(crate) inactive: Option<Duration>,
    pub(super) levels: Vec<u8>,
    /// Политика `proxy_cache_path` для будущего manager: минимальный объём
    /// свободного места на диске в байтах (`min_free`). Поля политики — простые
    /// значения, которые парсер задаёт до запуска сервера; manager читает их
    /// без дополнительной синхронизации.
    #[allow(dead_code)]
    pub(crate) min_free_bytes: u64,
    /// Manager: число файлов, обрабатываемых за одну порцию (`manager_files`).
    #[allow(dead_code)]
    pub(crate) manager_files: usize,
    /// Manager: пауза между порциями (`manager_sleep`).
    #[allow(dead_code)]
    pub(crate) manager_sleep: Duration,
    /// Manager: максимальная длительность порции (`manager_threshold`).
    #[allow(dead_code)]
    pub(crate) manager_threshold: Duration,
    /// Loader: число файлов, обрабатываемых за одну порцию (`loader_files`).
    #[allow(dead_code)]
    pub(crate) loader_files: usize,
    /// Loader: пауза между порциями (`loader_sleep`).
    #[allow(dead_code)]
    pub(crate) loader_sleep: Duration,
    /// Loader: максимальная длительность порции (`loader_threshold`).
    #[allow(dead_code)]
    pub(crate) loader_threshold: Duration,
    /// Постоянный флаг «loader для этой зоны уже запускали». Пока он стоит,
    /// запросный `ensure_index()` не запускает полный синхронный обход:
    /// индекс наполняет фоновый loader (а disk-hit'ы принимаются в индекс
    /// сами). Флаг не сбрасывается по завершении обхода.
    pub(super) loader_started: AtomicBool,
    /// Одноразовый guard от параллельных loader'ов: повторный `serve()` с
    /// тем же `Arc<CacheZone>` не должен запускать второй обход.
    pub(super) loader_running: AtomicBool,
    /// Guard от параллельных manager'ов одной зоны. В отличие от loader'а
    /// manager долгоживущий: флаг снимается по завершении task'а (отмена
    /// `serve()`), после чего следующий `serve()` может поднять новый.
    pub(super) manager_running: AtomicBool,
    /// `use_temp_path`: временные файлы записи создаются в temp-каталоге
    /// (поведение nginx, включено по умолчанию), а не рядом с cache-файлом.
    /// Выставляется парсером `proxy_cache_path` до запуска сервера.
    pub(super) use_temp_path: AtomicBool,
    /// Temp-каталог и уровни для `use_temp_path=on`. Задаются из
    /// `proxy_temp_path` в `build_proxy`; пока не заданы (или zone создана
    /// напрямую в тестах), используется `default_temp_path()` с уровнями
    /// `[1, 2]`.
    pub(super) temp_dir: Mutex<Option<(PathBuf, Vec<usize>)>>,
    pub(super) state: Mutex<CacheState>,
    pub(super) ready: tokio::sync::OnceCell<()>,
    /// Поколение таблицы lock-ов и записей кэша. Ожидающие
    /// `proxy_cache_lock` подписываются на него и просыпаются после
    /// освобождения lock или появления/замены cache-entry. Один
    /// watch-канал на зону: ложные пробуждения для чужих ключей безопасны
    /// (ожидающий повторно проверяет только свой ключ).
    pub(super) lock_changed: tokio::sync::watch::Sender<u64>,
}

/// Учёт файлов кэша в памяти. Под `state` выполняются только короткие
/// операции над этой таблицей, без файлового ввода-вывода и без `.await`.
#[derive(Debug, Default)]
pub(super) struct CacheState {
    pub(super) entries: HashMap<PathBuf, CachedFile>,
    pub(super) total: u64,
    pub(super) pending: u64,
    pub(super) next_generation: u64,
    pub(super) hot: HashMap<PathBuf, HotEntry>,
    pub(super) hot_bytes: u64,
    pub(super) tick: u64,
    pub(super) hot_hits: u64,
    pub(super) disk_hits: u64,
    pub(super) hot_inserted: u64,
    pub(super) hot_evicted: u64,
    pub(super) hot_replaced: u64,
    pub(super) hot_expired: u64,
    /// Счётчики `proxy_cache_min_uses` по хэшу ключа. Живут в том же
    /// мьютексе, что и индекс, поэтому инкремент атомарен относительно
    /// параллельных запросов. Размер ограничен `uses_capacity()`.
    pub(super) uses: HashMap<String, UseEntry>,
    pub(super) use_tick: u64,
    /// `proxy_cache_lock`: ключ — SHA256 cache-key (как имя файла), не
    /// сам ключ. Записи удаляются при освобождении, так что таблица
    /// ограничена числом одновременно идущих заполнений.
    pub(super) locks: HashMap<String, CacheLockEntry>,
    pub(super) lock_seq: u64,
    /// Ключи (SHA256 cache-key), для которых сейчас идёт отвязанное фоновое
    /// обновление (`proxy_cache_background_update`). Таблица ограничена
    /// `CACHE_REFRESH_MAX`, запись живёт ровно столько, сколько задача.
    pub(super) refreshing: std::collections::HashSet<String>,
    /// Пути, для которых уже зарезервировано место и идёт запись
    /// (`StoreTicket`): от `reserve_store` до `commit`/`Drop`, со счётчиком
    /// вложенных/повторных записей. Manager не выбирает такие пути жертвами.
    pub(super) writing: HashMap<PathBuf, usize>,
    /// Пути, снятые manager'ом с индекса и ожидающие `remove_file` (и до
    /// снятия отметки). Store, публикующий запись в тот же путь, ждёт
    /// снятия отметки перед `rename`; lookup такого пути — MISS.
    pub(super) deleting: std::collections::HashSet<PathBuf>,
}

/// Владелец cold-miss lock. `deadline` — момент, после которого другой
/// запрос может забрать заполнение (`proxy_cache_lock_age`).
#[derive(Debug, Clone, Copy)]
pub(super) struct CacheLockEntry {
    pub(super) owner: u64,
    pub(super) deadline: Instant,
}

/// RAII-владение lock-ом. Пока guard жив, он либо лежит на стеке
/// заполняющего запроса (до ответа upstream), либо внутри `StoreBody`
/// (до конца записи/отдачи тела). Drop снимает только свой lock (по
/// owner-id): захваченный после `lock_age` новый владелец не пострадает
/// от запоздалого освобождения старого.
pub(super) struct CacheLockGuard {
    pub(super) zone: Arc<CacheZone>,
    pub(super) hash: String,
    pub(super) owner: u64,
}

impl Drop for CacheLockGuard {
    fn drop(&mut self) {
        let removed = {
            let mut state = lock(&self.zone.state);
            if state
                .locks
                .get(&self.hash)
                .is_some_and(|entry| entry.owner == self.owner)
            {
                state.locks.remove(&self.hash);
                true
            } else {
                false
            }
        };
        if removed {
            self.zone.notify_lock_change();
        }
    }
}

/// Верхняя граница одновременных фоновых обновлений: на зону и глобально.
pub(crate) const CACHE_REFRESH_MAX: usize = 32;

/// Глобальный счётчик активных фоновых обновлений всех зон. Задача-обновление
/// обязана держать `CacheRefreshGuard`: его Drop уменьшает счётчик, даже
/// если задача отменена/паникнула или клиент, который её запустил, ушёл.
static CACHE_REFRESH_ACTIVE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// RAII-запись о фоновом обновлении ключа.
pub(crate) struct CacheRefreshGuard {
    pub(super) zone: Arc<CacheZone>,
    pub(super) hash: String,
}

impl Drop for CacheRefreshGuard {
    fn drop(&mut self) {
        {
            let mut state = lock(&self.zone.state);
            state.refreshing.remove(&self.hash);
        }
        CACHE_REFRESH_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Занять слот фонового обновления для ключа. Возвращает `None`, если этот
/// ключ уже обновляется, или если исчерпан лимит зоны/глобальный лимит:
/// вызывающий в этом случае не создаёт задачу (никакой очереди ожидания,
/// которая могла бы расти безгранично).
pub(crate) fn acquire_cache_refresh(zone: &Arc<CacheZone>, key: &str) -> Option<CacheRefreshGuard> {
    let hash = cache_hash(key);
    {
        let state = lock(&zone.state);
        if state.refreshing.contains(&hash) || state.refreshing.len() >= CACHE_REFRESH_MAX {
            return None;
        }
    }
    let mut current = CACHE_REFRESH_ACTIVE.load(std::sync::atomic::Ordering::Relaxed);
    loop {
        if current >= CACHE_REFRESH_MAX {
            return None;
        }
        match CACHE_REFRESH_ACTIVE.compare_exchange_weak(
            current,
            current + 1,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
    let inserted = {
        let mut state = lock(&zone.state);
        if state.refreshing.contains(&hash) || state.refreshing.len() >= CACHE_REFRESH_MAX {
            false
        } else {
            state.refreshing.insert(hash.clone());
            true
        }
    };
    if !inserted {
        CACHE_REFRESH_ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        return None;
    }
    Some(CacheRefreshGuard {
        zone: Arc::clone(zone),
        hash,
    })
}

/// Итог ожидания `proxy_cache_lock`.
pub(super) enum LockWait {
    /// Пока ждали, в кэше появилась свежая запись — отдать её как HIT.
    Hit(Found),
    /// Появилась просроченная запись: этот запрос становится её
    /// обновляющим (как EXPIRED при обычном lookup).
    Expired(Found, CacheLockGuard),
    /// Lock захвачен этим запросом: идти в upstream и сохранять ответ.
    Holder(CacheLockGuard),
    /// `proxy_cache_lock_timeout` истёк, а чужой lock ещё жив: идти в
    /// upstream, но ответ не сохранять (nginx: SCARCE → cacheable=0).
    Timeout,
}

#[derive(Debug, Default)]
pub(super) struct UseEntry {
    pub(super) uses: u64,
    pub(super) last: u64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CachedFile {
    pub(super) len: u64,
    /// Ключ LRU-порядка: mtime при импорте, `now` при hit/commit.
    pub(super) modified: SystemTime,
    pub(super) generation: u64,
    /// Дедлайн `inactive`: `now + inactive` на момент импорта/hit/commit.
    /// `None` — срок не задан (`inactive` отсутствует) либо уже не
    /// помещается в `Instant`. Считается от момента импорта, а не от mtime
    /// файла: старый файл на диске не должен умереть сразу после загрузки.
    pub(super) expire_at: Option<Instant>,
}

#[derive(Debug)]
pub(super) struct HotEntry {
    pub(super) status: u16,
    pub(super) fresh_until: u64,
    pub(super) headers: HeaderMap,
    pub(super) body: Bytes,
    pub(super) body_len: u64,
    pub(super) last_used: u64,
    pub(super) accessed: SystemTime,
}

/// Верхний лимит одной горячей записи. Большие тела не кладём в RAM: они
/// читаются из cache-файла потоком.
pub(super) const CACHE_HOT_MAX_ENTRY: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct CacheStats {
    pub hot_hits: u64,
    pub disk_hits: u64,
    pub hot_inserted: u64,
    pub hot_evicted: u64,
    pub hot_replaced: u64,
    pub hot_expired: u64,
    pub hot_bytes: u64,
    pub hot_entries: u64,
    pub hot_budget: u64,
    pub hot_max_entry: u64,
}

impl CacheState {
    /// Отметить начало записи в `path` (RAII-билет `StoreTicket`).
    pub(super) fn begin_writing(&mut self, path: &Path) {
        let count = self.writing.entry(path.to_path_buf()).or_insert(0);
        *count = count.saturating_add(1);
    }

    /// Снять отметку записи (commit или Drop билета).
    pub(super) fn end_writing(&mut self, path: &Path) {
        let Some(count) = self.writing.get_mut(path) else {
            return;
        };
        if *count <= 1 {
            self.writing.remove(path);
        } else {
            *count -= 1;
        }
    }

    /// Занят ли путь записью или удалением manager'а.
    pub(super) fn is_occupied(&self, path: &Path) -> bool {
        self.writing.contains_key(path) || self.deleting.contains(path)
    }

    pub(super) fn remove_hot(&mut self, path: &Path) -> bool {
        if let Some(old) = self.hot.remove(path) {
            self.hot_bytes = self.hot_bytes.saturating_sub(old.body_len);
            self.hot_replaced = self.hot_replaced.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Кладёт тело в горячий слой после успешной записи на диск или прогрева.
    /// `budget` — это PAYLOAD-байты (`keys_zone`), без заголовков и метаданных.
    /// Запись может вытеснить из RAM только другие записи, но не файлы на диске.
    pub(super) fn insert_hot(
        &mut self,
        budget: u64,
        path: PathBuf,
        status: u16,
        fresh_until: u64,
        headers: HeaderMap,
        body: Bytes,
    ) {
        self.remove_hot(&path);
        let body_len = body.len() as u64;
        let limit = budget.min(CACHE_HOT_MAX_ENTRY);
        if budget == 0 || body_len > limit {
            return;
        }
        while self.hot_bytes.saturating_add(body_len) > budget {
            let Some(victim) = self
                .hot
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(path, _)| path.clone())
            else {
                break;
            };
            if let Some(old) = self.hot.remove(&victim) {
                self.hot_bytes = self.hot_bytes.saturating_sub(old.body_len);
                self.hot_evicted = self.hot_evicted.saturating_add(1);
            }
        }
        self.tick = self.tick.saturating_add(1);
        self.hot_bytes = self.hot_bytes.saturating_add(body_len);
        self.hot.insert(
            path,
            HotEntry {
                status,
                fresh_until,
                headers,
                body,
                body_len,
                last_used: self.tick,
                accessed: SystemTime::now(),
            },
        );
        self.hot_inserted = self.hot_inserted.saturating_add(1);
    }
}

impl CacheZone {
    pub(crate) fn open(
        name: String,
        declared: u64,
        path: PathBuf,
        max_size: Option<u64>,
        inactive: Option<Duration>,
        levels: Vec<u8>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            declared,
            path,
            max_size,
            inactive,
            levels,
            min_free_bytes: DEFAULT_CACHE_MIN_FREE_BYTES,
            manager_files: DEFAULT_CACHE_MANAGER_FILES,
            manager_sleep: DEFAULT_CACHE_MANAGER_SLEEP,
            manager_threshold: DEFAULT_CACHE_MANAGER_THRESHOLD,
            loader_files: DEFAULT_CACHE_LOADER_FILES,
            loader_sleep: DEFAULT_CACHE_LOADER_SLEEP,
            loader_threshold: DEFAULT_CACHE_LOADER_THRESHOLD,
            loader_started: AtomicBool::new(false),
            loader_running: AtomicBool::new(false),
            manager_running: AtomicBool::new(false),
            use_temp_path: AtomicBool::new(true),
            temp_dir: Mutex::new(None),
            state: Mutex::new(CacheState::default()),
            ready: tokio::sync::OnceCell::new(),
            lock_changed: tokio::sync::watch::channel(0u64).0,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Каталог зоны. Нужен, чтобы `fastcgi_cache_path` мог разделить уже
    /// открытую `proxy_cache_path` зону при совпадении пути и `keys_zone`.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Включить/выключить temp-каталог для записи (`use_temp_path` из
    /// `proxy_cache_path`). Вызывается парсером до начала работы сервера.
    pub(crate) fn set_use_temp_path(&self, on: bool) {
        self.use_temp_path.store(on, Ordering::Relaxed);
    }

    /// Задать `min_free` политики `proxy_cache_path` (байты). Как и остальные
    /// сеттеры политики, вызывается парсером до публикации зоны. Для простых
    /// полей нужен уникальный доступ: сразу после `CacheZone::open` его даёт
    /// `Arc::get_mut(&mut zone)`.
    #[allow(dead_code)]
    pub(crate) fn set_min_free(&mut self, bytes: u64) {
        self.min_free_bytes = bytes;
    }

    /// Задать manager-параметры `proxy_cache_path`: `manager_files`,
    /// `manager_sleep`, `manager_threshold`. Сеттер требует `&mut self`:
    /// парсер вызывает его до того, как `Arc<CacheZone>` станет общим.
    #[allow(dead_code)]
    pub(crate) fn set_manager_policy(
        &mut self,
        files: usize,
        sleep: Duration,
        threshold: Duration,
    ) {
        self.manager_files = files;
        self.manager_sleep = sleep;
        self.manager_threshold = threshold;
    }

    /// Задать loader-параметры `proxy_cache_path`: `loader_files`,
    /// `loader_sleep`, `loader_threshold`. Сеттер требует `&mut self`:
    /// парсер вызывает его до того, как `Arc<CacheZone>` станет общим.
    #[allow(dead_code)]
    pub(crate) fn set_loader_policy(&mut self, files: usize, sleep: Duration, threshold: Duration) {
        self.loader_files = files;
        self.loader_sleep = sleep;
        self.loader_threshold = threshold;
    }

    /// Задать temp-каталог и уровни для `use_temp_path=on` — значения
    /// `proxy_temp_path` из `build_proxy`.
    pub(crate) fn set_temp_dir(&self, path: PathBuf, levels: Vec<usize>) {
        *lock(&self.temp_dir) = Some((path, levels));
    }

    /// Temp-каталог для записи: настроенный или дефолтный
    /// (`default_temp_path()`, уровни `[1, 2]`).
    pub(super) fn temp_dir_config(&self) -> io::Result<(PathBuf, Vec<usize>)> {
        match lock(&self.temp_dir).clone() {
            Some(config) => Ok(config),
            None => Ok((default_temp_path()?, vec![1, 2])),
        }
    }

    /// Разбудить ожидающих lock: изменился состав заполняющих или в кэше
    /// появилась запись. Поколение только растёт; watch-получатели,
    /// подписавшиеся заранее, не пропустят изменение между проверками.
    pub(super) fn notify_lock_change(&self) {
        self.lock_changed.send_modify(|generation| {
            *generation = generation.wrapping_add(1);
        });
    }

    /// Захватить cold-miss lock для `hash` или продлить его после
    /// `lock_age`. Пустой/истёкший слот занимается этим запросом.
    fn acquire_lock_locked(
        self: &Arc<Self>,
        state: &mut CacheState,
        hash: &str,
        now: Instant,
        age: Duration,
    ) -> CacheLockGuard {
        state.lock_seq = state.lock_seq.wrapping_add(1);
        let owner = state.lock_seq;
        state.locks.insert(
            hash.to_string(),
            CacheLockEntry {
                owner,
                deadline: now + age,
            },
        );
        CacheLockGuard {
            zone: Arc::clone(self),
            hash: hash.to_string(),
            owner,
        }
    }

    pub(super) fn hot_entry_limit(&self) -> u64 {
        self.declared.min(CACHE_HOT_MAX_ENTRY)
    }

    /// Верхняя граница числа per-key счётчиков. Как и таблица ключей nginx
    /// (~8 тысяч ключей на 1 МиБ `keys_zone`), выводится из `declared`, но
    /// ограничена снизу и сверху, чтобы «атакующие» уникальные ключи не
    /// могли занять неограниченную память.
    fn uses_capacity(&self) -> usize {
        let derived = usize::try_from(self.declared / 128).unwrap_or(usize::MAX);
        derived.clamp(64, 65_536)
    }

    /// FastCGI и другие потребители вне модуля proxy считают тот же
    /// per-key порог `*_cache_min_uses`, не меняя алгоритм счётчика.
    pub(crate) fn note_min_use(&self, key: &str) -> u64 {
        self.note_use(key)
    }

    /// Увеличить счётчик использований ключа и вернуть его новое значение.
    /// При переполнении таблицы вытесняется самая давно использованная
    /// запись. Вызывается под тем же мьютексом, что и состояние кэша.
    pub(super) fn note_use(&self, key: &str) -> u64 {
        let hash = cache_hash(key);
        let mut state = lock(&self.state);
        state.use_tick = state.use_tick.wrapping_add(1);
        let tick = state.use_tick;
        if !state.uses.contains_key(&hash) && state.uses.len() >= self.uses_capacity() {
            if let Some(victim) = state
                .uses
                .iter()
                .min_by_key(|(_, entry)| entry.last)
                .map(|(hash, _)| hash.clone())
            {
                state.uses.remove(&victim);
            }
        }
        let entry = state.uses.entry(hash).or_default();
        entry.uses = entry.uses.saturating_add(1);
        entry.last = tick;
        entry.uses
    }

    /// Сбросить счётчик: запись сохранена (или создана) и min_uses для неё
    /// больше не применяется, пока запись существует.
    pub(super) fn forget_uses_hash(&self, hash: &str) {
        lock(&self.state).uses.remove(hash);
    }

    #[cfg(test)]
    pub(super) fn uses_len(&self) -> usize {
        lock(&self.state).uses.len()
    }

    /// Идёт ли сейчас фоновое обновление этого ключа.
    pub(crate) fn is_refreshing(&self, key: &str) -> bool {
        let hash = cache_hash(key);
        lock(&self.state).refreshing.contains(&hash)
    }

    #[cfg(test)]
    pub(super) fn refreshing_count(&self) -> usize {
        lock(&self.state).refreshing.len()
    }

    #[cfg(test)]
    pub(super) fn global_refresh_count() -> usize {
        CACHE_REFRESH_ACTIVE.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn stats(&self) -> CacheStats {
        let state = lock(&self.state);
        CacheStats {
            hot_hits: state.hot_hits,
            disk_hits: state.disk_hits,
            hot_inserted: state.hot_inserted,
            hot_evicted: state.hot_evicted,
            hot_replaced: state.hot_replaced,
            hot_expired: state.hot_expired,
            hot_bytes: state.hot_bytes,
            hot_entries: state.hot.len() as u64,
            hot_budget: self.declared,
            hot_max_entry: self.hot_entry_limit(),
        }
    }

    pub(super) fn log_stats(&self, event: &str) {
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        let stats = self.stats();
        tracing::debug!(
            event,
            hot_hits = stats.hot_hits,
            disk_hits = stats.disk_hits,
            hot_inserted = stats.hot_inserted,
            hot_evicted = stats.hot_evicted,
            hot_replaced = stats.hot_replaced,
            hot_expired = stats.hot_expired,
            hot_bytes = stats.hot_bytes,
            hot_entries = stats.hot_entries,
            hot_budget = stats.hot_budget,
            hot_max_entry = stats.hot_max_entry,
            "cache stats"
        );
    }
}

/// Ожидание `proxy_cache_lock` после холодного промаха (lock уже взят или
/// занят другим запросом). Повторяет логику nginx-ожидания: пока чужой
/// lock жив — ждать появления записи/освобождения lock, но не дольше
/// `lock_timeout`; по истечении `lock_age` забрать заполнение себе; после
/// `lock_timeout` уйти в upstream без сохранения (если lock всё ещё жив).
///
/// Все решения о владении принимаются под коротким std-Mutex состояния
/// зоны; ожидание идёт на tokio watch + sleep, без удержания Mutex через
/// `.await`. Ожидающий не держит никакого guard-а, поэтому его отмена
/// ничего не освобождает и не влияет на владельца.
pub(super) async fn wait_for_cache_lock(
    zone: &Arc<CacheZone>,
    key: &str,
    want_body: bool,
    age: Duration,
    timeout: Duration,
) -> LockWait {
    let hash = cache_hash(key);
    let mut changed = zone.lock_changed.subscribe();
    let wait_deadline = Instant::now() + timeout;
    loop {
        // Как и nginx, перед очередной попыткой lock-а перечитываем кэш:
        // пока мы ждали, владелец мог сохранить свежую запись.
        if let Some(found) = zone.lookup(key, want_body).await {
            if found.fresh {
                return LockWait::Hit(found);
            }
            // Просроченная запись: этот запрос становится её обновляющим
            // (аналог STALE/EXPIRED в nginx), lock переходит к нему.
            let guard = {
                let mut state = lock(&zone.state);
                zone.acquire_lock_locked(&mut state, &hash, Instant::now(), age)
            };
            return LockWait::Expired(found, guard);
        }
        enum Step {
            Acquire(CacheLockGuard),
            Timeout,
            Wait(Instant),
        }
        let step = {
            let mut state = lock(&zone.state);
            let now = Instant::now();
            match state.locks.get(&hash).copied() {
                Some(entry) if entry.deadline > now => {
                    if now >= wait_deadline {
                        Step::Timeout
                    } else {
                        Step::Wait(entry.deadline.min(wait_deadline))
                    }
                }
                // Свободно либо lock старше lock_age — забираем заполнение.
                _ => Step::Acquire(zone.acquire_lock_locked(&mut state, &hash, now, age)),
            }
        };
        match step {
            Step::Acquire(guard) => return LockWait::Holder(guard),
            Step::Timeout => return LockWait::Timeout,
            Step::Wait(at) => {
                let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(at));
                tokio::pin!(sleep);
                tokio::select! {
                    _ = &mut sleep => {}
                    changed = changed.changed() => {
                        if changed.is_err() {
                            // Канал жив, пока жива зона (Arc у ожидающего).
                            // Ошибка невозможна; не крутимся вхолостую.
                            return LockWait::Timeout;
                        }
                    }
                }
            }
        }
    }
}

pub(crate) fn default_cache_key() -> Template {
    let mut known = std::collections::HashSet::new();
    known.insert("proxy_host".to_string());
    crate::vars::parse_template("$scheme$proxy_host$request_uri", false, &known)
        .unwrap_or_else(|_| Template::literal(String::new()))
}

pub(crate) fn cache_methods(listed: &Option<Vec<String>>) -> Vec<Method> {
    let mut out = vec![Method::GET, Method::HEAD];
    if listed
        .as_ref()
        .is_some_and(|items| items.iter().any(|item| item == "POST"))
    {
        out.push(Method::POST);
    }
    out
}

/// `proxy_cache_max_range_offset` (nginx `ngx_http_upstream_cache_check_range`):
/// можно ли ответ с заголовком `Range` сохранять в кэш. `None` — директива не
/// задана (nginx `NGX_MAX_OFF_T_VALUE`), ограничения нет. Без заголовка `Range`
/// или не в форме `bytes=` (префикс сверяется без учёта регистра) ответ
/// сохраняется как обычно. Иначе:
/// - порог 0 отвергает любой range;
/// - суффиксный range (`bytes=-500`) с неизвестным началом — отвергается;
/// - `bytes=N-M`: N >= порога — отвергается, иначе можно.
///
/// Пустые/неразбираемые цифры и числа вне диапазона `i64` (`bytes=abc`,
/// `bytes=99999999999999999999`) — nginx `ngx_atoof` на них возвращает
/// ошибку (-1), а `-1 >= порог` ложно, поэтому такие запросы остаются
/// кэшируемыми; разбираем в `i64` (nginx `off_t`) и повторяем то же поведение.
pub(crate) fn cache_max_range_offset_ok(
    max_offset: Option<u64>,
    range: Option<&HeaderValue>,
) -> bool {
    let Some(max_offset) = max_offset else {
        return true;
    };
    let Some(range) = range else {
        return true;
    };
    if max_offset == 0 {
        return false;
    }
    let value = range.as_bytes();
    if value.len() < 7 || !value[..6].eq_ignore_ascii_case(b"bytes=") {
        return true;
    }
    let mut rest = &value[6..];
    while rest.first() == Some(&b' ') {
        rest = &rest[1..];
    }
    if rest.first() == Some(&b'-') {
        return false;
    }
    let digits = rest
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(rest.len());
    let Ok(offset) = std::str::from_utf8(&rest[..digits])
        .unwrap_or_default()
        .parse::<i64>()
    else {
        return true;
    };
    i128::from(offset) < i128::from(max_offset)
}

/// Тела до этого размера читаются одним `Bytes`, как раньше. Для больших
/// попаданий из файла читаются только заголовки entry, а тело уходит потоком
/// чанками по 64 КиБ. Порог совпадает с размером чанка: на один hit в памяти
/// остаётся не больше одного буфера независимо от размера объекта.
pub(super) const CACHE_STREAM_THRESHOLD: u64 = 64 * 1024;
pub(super) const CACHE_STREAM_CHUNK: usize = 64 * 1024;

pub(super) enum FoundBody {
    Bytes(Bytes),
    File(BufReader<tokio::fs::File>),
}

pub(super) struct Found {
    pub(super) fresh: bool,
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) body: FoundBody,
    pub(super) body_len: u64,
    pub(super) source: FoundSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FoundSource {
    Hot,
    Disk,
}

/// Поток тела cache-файла. Читает из уже открытого handle и отдаёт ровно
/// `remaining` байт; преждевременный EOF или ошибка файла возвращается как
/// ошибка тела, а не как молчаливо укороченный ответ.
pub(super) struct CacheFileBody {
    pub(super) reader: BufReader<tokio::fs::File>,
    pub(super) remaining: u64,
    pub(super) buf: Vec<u8>,
}

impl CacheFileBody {
    pub(super) fn new(reader: BufReader<tokio::fs::File>, len: u64) -> Self {
        Self {
            reader,
            remaining: len,
            buf: Vec::new(),
        }
    }
}

impl Body for CacheFileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = this.remaining.min(CACHE_STREAM_CHUNK as u64) as usize;
        if this.buf.len() != want {
            this.buf.resize(want, 0);
        }
        let result = {
            let mut read_buf = ReadBuf::new(&mut this.buf);
            match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => Err(err),
                Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            }
        };
        match result {
            Err(err) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(err)))
            }
            Ok(0) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "усечённое тело кэша",
                ))))
            }
            Ok(n) => {
                this.remaining = this.remaining.saturating_sub(n as u64);
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(
                    &this.buf[..n],
                )))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let mut hint = hyper::body::SizeHint::new();
        hint.set_exact(self.remaining);
        hint
    }
}

#[cfg(test)]
pub(super) async fn lookup_cache(
    proxy: &Proxy,
    ctx: &Ctx,
    method: &Method,
    bypass: bool,
) -> Option<Found> {
    lookup_cache_counted(proxy, ctx, method, bypass).await.0
}

/// То же чтение кэша, но дополнительно возвращает значение per-key
/// счётчика `proxy_cache_min_uses` после инкремента этого запроса.
/// Счётчик растёт на каждом обращении, дошедшем до файлового кэша
/// (промах, попадание, просроченная запись), но не при bypass/методе вне
/// `proxy_cache_methods`. Bypass-запросы сохраняют ответ без порога
/// min_uses — как в nginx, где для них создаётся новая cache-запись.
pub(super) async fn lookup_cache_counted(
    proxy: &Proxy,
    ctx: &Ctx,
    method: &Method,
    bypass: bool,
) -> (Option<Found>, u64) {
    let Some(zone) = proxy.cache.as_ref() else {
        return (None, 0);
    };
    let mut span = trace::start_child("cache.lookup", SpanKind::Internal);
    if span.is_recording() {
        span.set_str("cache_zone", zone.name());
    }
    if bypass || ctx.cache_bypass {
        span.finish_with("bypass");
        return (None, 0);
    }
    let Some(key) = ctx.cache_key.as_deref() else {
        span.finish_with("bypass");
        return (None, 0);
    };
    if !proxy.cache_methods.iter().any(|item| item == method) {
        span.finish_with("bypass");
        return (None, 0);
    }
    let uses = zone.note_use(key);
    let found = zone
        .lookup_matching(
            key,
            method != Method::HEAD,
            &ctx.request_headers,
            proxy.ignore_headers & IGNORE_VARY != 0,
        )
        .await;
    let outcome = match &found {
        None => "miss",
        Some(found) if !found.fresh => "stale",
        Some(found) if found.source == FoundSource::Hot => "hit_hot",
        Some(_) => "hit_disk",
    };
    if let Some(found) = &found {
        span.set_i64(
            "body_len",
            i64::try_from(found.body_len).unwrap_or(i64::MAX),
        );
    }
    span.finish_with(outcome);
    (found, uses)
}

/// Запись кэша, отданная наружу модуля proxy без внутренних типов `Found`.
pub(crate) struct CachedHit {
    pub(crate) fresh: bool,
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
    pub(crate) body_len: u64,
}

/// Непрозрачный владелец cold-miss lock для потребителей вне модуля proxy.
pub(crate) struct CacheFillLock {
    _guard: CacheLockGuard,
}

/// Итог ожидания общего cache-lock без внутренних `Found`/`LockWait`.
pub(crate) enum CacheLockWait {
    /// Пока ждали, появилась свежая запись.
    Hit(CachedHit),
    /// Этот запрос стал заполняющим.
    Holder(CacheFillLock),
    /// `lock_timeout` истёк при живом чужом lock: идти в backend без записи.
    Timeout,
    /// Просроченная запись: lock этого среза не применяется.
    Stale,
}

async fn found_to_cached_hit(found: Found) -> Option<CachedHit> {
    let body = match found.body {
        FoundBody::Bytes(bytes) => bytes,
        FoundBody::File(mut reader) => {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).await.ok()?;
            Bytes::from(buf)
        }
    };
    Some(CachedHit {
        fresh: found.fresh,
        status: found.status,
        headers: found.headers,
        body,
        body_len: found.body_len,
    })
}

/// Ожидание общего cache-lock после холодного промаха. Возвращает HIT,
/// владение заполнением или timeout без внутренних типов proxy.
pub(crate) async fn wait_cache_lock(
    zone: &Arc<CacheZone>,
    key: &str,
    want_body: bool,
    age: Duration,
    timeout: Duration,
) -> CacheLockWait {
    match wait_for_cache_lock(zone, key, want_body, age, timeout).await {
        LockWait::Hit(found) => match found_to_cached_hit(found).await {
            Some(hit) => CacheLockWait::Hit(hit),
            None => CacheLockWait::Timeout,
        },
        LockWait::Expired(_, guard) => {
            drop(guard);
            CacheLockWait::Stale
        }
        LockWait::Holder(guard) => CacheLockWait::Holder(CacheFillLock { _guard: guard }),
        LockWait::Timeout => CacheLockWait::Timeout,
    }
}

/// Собрать HTTP-ответ из [`CachedHit`]. HEAD отдаёт пустое тело, как proxy.
pub(crate) fn hit_response(hit: CachedHit, method: &Method) -> Response<RespBody> {
    let body = if method == Method::HEAD {
        empty_body()
    } else {
        full_bytes(hit.body)
    };
    cache_response(hit.status, hit.headers, body, hit.body_len)
}

/// Срок хранения по правилам `*_cache_valid`. Без подходящего правила — `None`.
pub(crate) fn valid_ttl(rules: &[CacheTime], status: u16) -> Option<Duration> {
    if let Some(rule) = rules.iter().rev().find(|rule| rule.codes.contains(&status)) {
        return Some(rule.time);
    }
    rules
        .iter()
        .rev()
        .find(|rule| rule.any)
        .map(|rule| rule.time)
}

pub(super) fn response_from_cache(found: Found, method: &Method) -> Response<RespBody> {
    let Found {
        fresh: _,
        status,
        headers,
        body,
        body_len,
        source: _,
    } = found;
    let body = if method == Method::HEAD {
        empty_body()
    } else {
        match body {
            FoundBody::Bytes(bytes) => full_bytes(bytes),
            FoundBody::File(reader) => CacheFileBody::new(reader, body_len).boxed(),
        }
    };
    cache_response(status, headers, body, body_len)
}

/// Собрать ответ из уже готового тела/заголовков кэшированной записи.
pub(super) fn cache_response(
    status: u16,
    headers: HeaderMap,
    body: RespBody,
    body_len: u64,
) -> Response<RespBody> {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    strip_vary_snapshot(response.headers_mut());
    if !response.headers().contains_key(header::CONTENT_LENGTH) {
        if let Ok(value) = HeaderValue::from_str(&body_len.to_string()) {
            response.headers_mut().insert(header::CONTENT_LENGTH, value);
        }
    }
    response
}

/// Заголовки запроса в апстрим при включённом кэше. Как и default
/// `proxy_set_header` в nginx при `proxy_cache`, клиентские условные
/// заголовки и Range убираются: иначе `304` мог бы быть ответом на чужой
/// `If-None-Match`. Если передан `cached` (revalidate просроченной записи),
/// вместо них подставляются ETag и Last-Modified самой записи.
pub(crate) fn cache_upstream_headers(base: &HeaderMap, cached: Option<&HeaderMap>) -> HeaderMap {
    let mut headers = base.clone();
    for name in [
        header::IF_MODIFIED_SINCE,
        header::IF_NONE_MATCH,
        header::IF_MATCH,
        header::IF_UNMODIFIED_SINCE,
        header::IF_RANGE,
        header::RANGE,
    ] {
        headers.remove(name);
    }
    if let Some(cached) = cached {
        if let Some(value) = cached.get(header::LAST_MODIFIED) {
            headers.insert(header::IF_MODIFIED_SINCE, value.clone());
        }
        if let Some(value) = cached.get(header::ETAG) {
            headers.insert(header::IF_NONE_MATCH, value.clone());
        }
    }
    headers
}

/// Разрешён ли `proxy_cache_use_stale` для этого HTTP-статуса апстрима.
pub(super) fn stale_status_allowed(proxy: &Proxy, status: u16) -> bool {
    match status {
        500 => proxy.stale_http_500,
        502 => proxy.stale_http_502,
        503 => proxy.stale_http_503,
        504 => proxy.stale_http_504,
        403 => proxy.stale_http_403,
        404 => proxy.stale_http_404,
        429 => proxy.stale_http_429,
        _ => false,
    }
}

/// Обработать 304 на условный запрос revalidate: обновить метаданные и
/// свежесть существующей записи, сохранив её тело, и вернуть клиенту
/// исходный (например 200) ответ с кэшированным телом.
pub(super) async fn revalidated_response(
    proxy: &Proxy,
    ctx: &Ctx,
    method: &Method,
    found: Found,
    not_modified: &HeaderMap,
) -> Response<RespBody> {
    let Found {
        fresh: _,
        status,
        mut headers,
        body,
        body_len,
        source: _,
    } = found;
    let mut update = strip_response(not_modified, &proxy.hide, false);
    rewrite_response_headers(&mut update, proxy, None);
    for (name, value) in update.iter() {
        // Content-Length у 304 — про пустое тело 304, а не про сохраняемое;
        // Content-Encoding относится к представлению, которое мы не меняем.
        if name == header::CONTENT_LENGTH || name == header::CONTENT_ENCODING {
            continue;
        }
        if !revalidation_header_allowed(name, value, proxy.ignore_headers) {
            continue;
        }
        headers.remove(name);
        headers.append(name.clone(), value.clone());
    }
    let mut read_failed = false;
    let body_bytes = match body {
        FoundBody::Bytes(bytes) => bytes,
        FoundBody::File(mut reader) => {
            let mut bytes = Vec::with_capacity(usize::try_from(body_len).unwrap_or(0));
            if reader.read_to_end(&mut bytes).await.is_err() {
                read_failed = true;
                bytes.clear();
            }
            Bytes::from(bytes)
        }
    };
    if read_failed {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    // Для HEAD тело не читалось (want_body=false): чтобы обновить запись,
    // при необходимости дочитываем его из зоны (старая свежесть при этом
    // только что заменяется новым store).
    let stored_body = if method == Method::HEAD {
        match (proxy.cache.as_ref(), ctx.cache_key.as_deref()) {
            (Some(zone), Some(key)) => match zone
                .lookup_matching(
                    key,
                    true,
                    &ctx.request_headers,
                    proxy.ignore_headers & IGNORE_VARY != 0,
                )
                .await
            {
                Some(full) => match full.body {
                    FoundBody::Bytes(bytes) => bytes,
                    FoundBody::File(mut reader) => {
                        let mut bytes =
                            Vec::with_capacity(usize::try_from(full.body_len).unwrap_or(0));
                        if reader.read_to_end(&mut bytes).await.is_err() {
                            bytes.clear();
                        }
                        Bytes::from(bytes)
                    }
                },
                None => Bytes::new(),
            },
            _ => Bytes::new(),
        }
    } else {
        body_bytes.clone()
    };
    let ttl =
        fresh_for(proxy, StatusCode::NOT_MODIFIED.as_u16()).or_else(|| fresh_for(proxy, status));
    if !ctx.cache_no_cache && stored_body.len() as u64 == body_len {
        if let (Some(zone), Some(key), Some(ttl)) =
            (proxy.cache.as_ref(), ctx.cache_key.as_deref(), ttl)
        {
            let extra = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
            let fresh = now_ms().saturating_add(extra);
            let mut stored_headers = headers.clone();
            if proxy.ignore_headers & IGNORE_VARY == 0 {
                stamp_vary(&mut stored_headers, &ctx.request_headers);
            }
            if let Some(entry) = encode_entry(status, fresh, &stored_headers, &stored_body) {
                let store_key = zone.publish_key(key, &stored_headers).await;
                let _ = zone.store_encoded(&store_key, Bytes::from(entry)).await;
            }
        }
    }
    let response_body = if method == Method::HEAD {
        empty_body()
    } else {
        full_bytes(body_bytes)
    };
    cache_response(status, headers, response_body, body_len)
}

pub(super) fn full_bytes(bytes: Bytes) -> RespBody {
    http_body_util::Full::new(bytes)
        .map_err(|err| match err {})
        .boxed()
}

pub(super) struct CachePlan {
    pub(super) zone: Arc<CacheZone>,
    pub(super) key: String,
    pub(super) ttl: Duration,
    pub(super) headers: HeaderMap,
    pub(super) status: u16,
}

pub(super) fn cache_plan(
    proxy: &Proxy,
    ctx: &Ctx,
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
    raw: &HeaderMap,
    save: bool,
) -> Option<CachePlan> {
    if !save || ctx.cache_no_cache {
        return None;
    }
    if !matches!(method, &Method::GET | &Method::POST) {
        return None;
    }
    if !proxy.cache_methods.iter().any(|item| item == method) {
        return None;
    }
    // `X-Accel-Buffering: no` (если не игнорируется) выключает буферизацию и,
    // как в nginx, сохранение ответа в кэш.
    if accel_buffering_override(raw, proxy.ignore_headers) == Some(false) {
        return None;
    }
    // Заголовки кэшируемости смотрим в исходном ответе апстрима: часть из них
    // (`X-Accel-Expires`) к этому моменту уже скрыта `proxy_hide_header`.
    let ttl = match header_cache_ttl(raw, proxy.ignore_headers) {
        Ok(Some(ttl)) => ttl,
        Ok(None) => fresh_for(proxy, status.as_u16())?,
        Err(()) => return None,
    };
    let mut stored = headers.clone();
    if proxy.ignore_headers & IGNORE_VARY == 0 {
        stamp_vary(&mut stored, &ctx.request_headers);
    }
    Some(CachePlan {
        zone: Arc::clone(proxy.cache.as_ref()?),
        key: ctx.cache_key.clone()?,
        ttl,
        headers: stored,
        status: status.as_u16(),
    })
}

/// Заголовок из 304 можно перенести в кэшированную запись, только если он
/// кэшируемый и не перечислен в `*_ignore_headers`; иначе upstream может
/// подмешать, например, `Set-Cookie` в общий ответ из кэша.
pub(crate) fn revalidation_header_allowed(
    name: &HeaderName,
    value: &HeaderValue,
    ignore: u32,
) -> bool {
    if name == header::SET_COOKIE {
        return false;
    }
    if ignore_header_bit(name.as_str()).is_some_and(|bit| ignore & bit != 0) {
        return false;
    }
    let mut single = HeaderMap::new();
    single.insert(name.clone(), value.clone());
    header_cache_ttl(&single, ignore).is_ok()
        && accel_buffering_override(&single, ignore) != Some(false)
}

/// `X-Accel-Buffering: no|yes` (регистр не важен), если поле не игнорируется.
pub(crate) fn accel_buffering_override(headers: &HeaderMap, ignore: u32) -> Option<bool> {
    if ignore & IGNORE_X_ACCEL_BUFFERING != 0 {
        return None;
    }
    let text = headers.get("x-accel-buffering")?.to_str().ok()?.trim();
    if text.eq_ignore_ascii_case("no") {
        Some(false)
    } else if text.eq_ignore_ascii_case("yes") {
        Some(true)
    } else {
        None
    }
}

pub(super) fn fresh_for(proxy: &Proxy, status: u16) -> Option<Duration> {
    if proxy.cache_valid_explicit {
        if let Some(rule) = proxy
            .cache_valid
            .iter()
            .rev()
            .find(|rule| rule.codes.contains(&status))
        {
            return Some(rule.time);
        }
        return proxy
            .cache_valid
            .iter()
            .rev()
            .find(|rule| rule.any)
            .map(|rule| rule.time);
    }
    if status == 200 || status == 301 {
        Some(Duration::from_secs(600))
    } else {
        None
    }
}

pub(crate) const VARY_SNAPSHOT: &str = "x-nginr-cache-vary";

/// Запомнить значения заголовков из `Vary`, чтобы HIT отдавался тому же варианту.
pub(crate) fn stamp_vary(headers: &mut HeaderMap, request: &HeaderMap) {
    let Some(snapshot) = vary_snapshot(headers, request) else {
        return;
    };
    if let Ok(value) = HeaderValue::from_str(&snapshot) {
        headers.insert(VARY_SNAPSHOT, value);
    }
}

pub(crate) fn vary_allows(stored: &HeaderMap, request: &HeaderMap) -> bool {
    if !stored.contains_key(header::VARY) {
        return true;
    }
    let Some(snapshot) = vary_snapshot(stored, request) else {
        return false;
    };
    let Some(saved) = stored
        .get(VARY_SNAPSHOT)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    snapshot == saved
}

pub(crate) fn cache_variant_key(key: &str, headers: &HeaderMap) -> String {
    match headers
        .get(VARY_SNAPSHOT)
        .and_then(|value| value.to_str().ok())
    {
        Some(snapshot) if !snapshot.is_empty() => format!("{key}\u{0}{snapshot}"),
        _ => key.to_string(),
    }
}

pub(crate) fn strip_vary_snapshot(headers: &mut HeaderMap) {
    headers.remove(VARY_SNAPSHOT);
}

fn vary_names(stored: &HeaderMap) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut any = false;
    for value in stored.get_all(header::VARY).iter() {
        any = true;
        let Ok(text) = value.to_str() else {
            return None;
        };
        for part in text.split(',') {
            let name = part.trim();
            if name.is_empty() {
                continue;
            }
            if name == "*" {
                return None;
            }
            names.push(name.to_ascii_lowercase());
        }
    }
    any.then_some(names)
}

fn vary_snapshot(stored: &HeaderMap, request: &HeaderMap) -> Option<String> {
    let names = vary_names(stored)?;
    let mut parts = Vec::new();
    for name in names {
        let value = request
            .get(name.as_str())
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        parts.push(format!("{name}={}", vary_token(value)));
    }
    parts.sort();
    Some(parts.join("|"))
}

fn vary_token(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'/'
            | b'*'
            | b' '
            | b','
            | b';'
            | b'=' => out.push(*byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Заголовки кэшируемости ответа как в `ngx_http_upstream_process_headers`:
/// `Err(())` — ответ не кэшируется, `Ok(Some(ttl))` — явный TTL из заголовка,
/// `Ok(None)` — заголовки TTL не задают (действует `proxy_cache_valid`).
pub(crate) fn header_cache_ttl(headers: &HeaderMap, ignore: u32) -> Result<Option<Duration>, ()> {
    if ignore & IGNORE_SET_COOKIE == 0 && headers.contains_key(header::SET_COOKIE) {
        return Err(());
    }
    if ignore & IGNORE_VARY == 0 {
        for value in headers.get_all(header::VARY).iter() {
            if value
                .to_str()
                .ok()
                .is_some_and(|text| text.split(',').any(|part| part.trim() == "*"))
            {
                return Err(());
            }
        }
    }
    let mut cache_control_ttl: Option<u64> = None;
    if ignore & IGNORE_CACHE_CONTROL == 0 {
        for value in headers.get_all(header::CACHE_CONTROL).iter() {
            let Ok(text) = value.to_str() else { continue };
            for part in text.split(',') {
                let token = part.trim();
                let lower = token.to_ascii_lowercase();
                let name = lower.split('=').next().unwrap_or("").trim();
                if name == "no-cache" || name == "no-store" || name == "private" {
                    return Err(());
                }
                for prefix in ["s-maxage=", "max-age="] {
                    if let Some(raw) = lower.strip_prefix(prefix) {
                        let Ok(seconds) = raw.trim().parse::<u64>() else {
                            return Err(());
                        };
                        if seconds == 0 {
                            return Err(());
                        }
                        cache_control_ttl = Some(seconds);
                    }
                }
            }
        }
    }
    // `X-Accel-Expires`: секунды либо `@unix-time`; 0 — не кэшировать.
    if ignore & IGNORE_X_ACCEL_EXPIRES == 0 {
        if let Some(text) = headers
            .get("x-accel-expires")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
        {
            if let Some(stamp) = text.strip_prefix('@') {
                if let Ok(epoch) = stamp.parse::<i64>() {
                    let ttl = (epoch.max(0) - now_seconds()).max(0) as u64;
                    return Ok(Some(Duration::from_secs(ttl)));
                }
            } else if let Ok(seconds) = text.parse::<i64>() {
                if seconds == 0 {
                    return Err(());
                }
                if seconds > 0 {
                    return Ok(Some(Duration::from_secs(seconds as u64)));
                }
            }
        }
    }
    if let Some(seconds) = cache_control_ttl {
        return Ok(Some(Duration::from_secs(seconds)));
    }
    // `Expires` (HTTP-date): только если более приоритетные заголовки TTL не
    // задали; просроченная/невалидная дата — не кэшировать.
    if ignore & IGNORE_EXPIRES == 0 {
        if let Some(text) = headers
            .get(header::EXPIRES)
            .and_then(|value| value.to_str().ok())
        {
            let Some(expires) = parse_http_date_utc(text) else {
                return Err(());
            };
            let now = now_seconds();
            if expires <= now {
                return Err(());
            }
            return Ok(Some(Duration::from_secs((expires - now) as u64)));
        }
    }
    Ok(None)
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// HTTP-date (`IMF-fixdate`, RFC 850, asctime) — минимальная копия парсера
/// `reply::headers::parse_http_date`, чтобы не менять чужой модуль.
fn parse_http_date_utc(raw: &str) -> Option<i64> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    match tokens.as_slice() {
        [weekday, day, month, year, clock, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            http_date_from_parts(day, month, year.parse().ok()?, clock)
        }
        [weekday, date, clock, zone]
            if weekday.ends_with(',') && zone.eq_ignore_ascii_case("GMT") =>
        {
            let mut pieces = date.split('-');
            let day = pieces.next()?;
            let month = pieces.next()?;
            let year = pieces.next()?.parse::<i32>().ok()?;
            if pieces.next().is_some() {
                return None;
            }
            let year = if year < 70 { year + 2000 } else { year + 1900 };
            http_date_from_parts(day, month, year, clock)
        }
        [weekday, month, day, clock, year] if !weekday.ends_with(',') => {
            http_date_from_parts(day, month, year.parse().ok()?, clock)
        }
        _ => None,
    }
}

fn http_date_from_parts(day: &str, month: &str, year: i32, clock: &str) -> Option<i64> {
    let month = match month {
        "Jan" => time::Month::January,
        "Feb" => time::Month::February,
        "Mar" => time::Month::March,
        "Apr" => time::Month::April,
        "May" => time::Month::May,
        "Jun" => time::Month::June,
        "Jul" => time::Month::July,
        "Aug" => time::Month::August,
        "Sep" => time::Month::September,
        "Oct" => time::Month::October,
        "Nov" => time::Month::November,
        "Dec" => time::Month::December,
        _ => return None,
    };
    let mut pieces = clock.split(':');
    let hour = pieces.next()?.parse::<u8>().ok()?;
    let minute = pieces.next()?.parse::<u8>().ok()?;
    let second = pieces.next()?.parse::<u8>().ok()?;
    if pieces.next().is_some() {
        return None;
    }
    let date = time::Date::from_calendar_date(year, month, day.parse().ok()?).ok()?;
    let clock = time::Time::from_hms(hour, minute, second).ok()?;
    Some(
        time::PrimitiveDateTime::new(date, clock)
            .assume_utc()
            .unix_timestamp(),
    )
}

pub(super) const STREAM_WRITE_QUEUE: usize = 4;

pub(super) struct StoreTrace {
    pub(super) span: Option<Span>,
}

impl StoreTrace {
    pub(super) fn start(zone: &str) -> Self {
        let mut span = trace::start_child("cache.store", SpanKind::Internal);
        if span.is_recording() {
            span.set_str("cache_zone", zone);
        }
        Self { span: Some(span) }
    }

    pub(super) fn context(&self) -> Option<TraceContext> {
        self.span
            .as_ref()
            .filter(|span| span.is_recording())
            .map(Span::context)
    }

    pub(super) fn finish(
        mut self,
        outcome: &'static str,
        error_kind: Option<&'static str>,
        body_len: Option<u64>,
        streamed: bool,
    ) {
        let Some(mut span) = self.span.take() else {
            return;
        };
        if let Some(kind) = error_kind {
            span.record_error(kind);
        } else {
            span.set_outcome(outcome);
        }
        if let Some(body_len) = body_len {
            span.set_i64("body_len", i64::try_from(body_len).unwrap_or(i64::MAX));
        }
        span.set_bool("streamed", streamed);
        span.finish_with(outcome);
    }
}

pub(super) async fn with_optional_context<F: Future>(
    context: Option<TraceContext>,
    fut: F,
) -> F::Output {
    match context {
        Some(context) => trace::in_context(context, fut).await,
        None => fut.await,
    }
}

pub(super) type StreamReserve =
    Pin<Box<dyn Future<Output = Result<tokio::sync::mpsc::OwnedPermit<Bytes>, ()>> + Send + Sync>>;

pub(super) struct PendingStreamSend {
    pub(super) frame: Frame<Bytes>,
    pub(super) bytes: Bytes,
    pub(super) wait: StreamReserve,
}

pub(super) struct StreamStore {
    pub(super) sender: Option<tokio::sync::mpsc::Sender<Bytes>>,
    pub(super) handle: Option<tokio::task::JoinHandle<()>>,
    pub(super) finalize: Arc<AtomicBool>,
    pub(super) pending: Option<PendingStreamSend>,
    pub(super) expected: Option<u64>,
    pub(super) sent: u64,
}

impl StreamStore {
    pub(super) fn finish(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.finalize
            .store(true, std::sync::atomic::Ordering::Release);
        self.pending = None;
        self.sender.take();
        self.handle.take()
    }
}

pub(super) fn reserve_stream_send(sender: &tokio::sync::mpsc::Sender<Bytes>) -> StreamReserve {
    let sender = sender.clone();
    Box::pin(async move { sender.reserve_owned().await.map_err(|_| ()) })
}

pub(super) struct StreamFile {
    pub(super) zone: Arc<CacheZone>,
    pub(super) ticket: Option<StoreTicket>,
    pub(super) file: Option<tokio::fs::File>,
    pub(super) path: PathBuf,
    pub(super) tmp: PathBuf,
    pub(super) expected: Option<u64>,
    pub(super) content_length_offset: Option<usize>,
    pub(super) ttl_ms: u64,
    pub(super) written: u64,
    pub(super) tmp_active: bool,
}

impl Drop for StreamFile {
    fn drop(&mut self) {
        self.file.take();
        if self.tmp_active {
            self.tmp_active = false;
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let tmp = self.tmp.clone();
                runtime.spawn(async move {
                    let _ = tokio::fs::remove_file(&tmp).await;
                });
            }
        }
        self.ticket.take();
    }
}

pub(super) struct StreamSetup {
    pub(super) zone: Arc<CacheZone>,
    pub(super) path: PathBuf,
    pub(super) tmp: PathBuf,
    pub(super) header: Vec<u8>,
    pub(super) total_size: u64,
    pub(super) expected: Option<u64>,
    pub(super) content_length_offset: Option<usize>,
    pub(super) ttl_ms: u64,
}

pub(super) async fn prepare_stream_store(setup: StreamSetup) -> io::Result<StreamFile> {
    let StreamSetup {
        zone,
        path,
        tmp,
        header,
        total_size,
        expected,
        content_length_offset,
        ttl_ms,
    } = setup;
    zone.ensure_index().await;
    let mut ticket = zone.reserve_store(&path, total_size);
    for victim in ticket.take_victims() {
        let _ = tokio::fs::remove_file(&victim).await;
    }
    let Some(parent) = path.parent() else {
        return Err(io::Error::other("у cache-файла нет родителя"));
    };
    tokio::fs::create_dir_all(parent).await?;
    // use_temp_path=on: временный файл создаётся в temp-каталоге
    // (поведение nginx), в каталог кэша он попадает одним rename по
    // завершении записи. Уровни строятся из hex-имени cache-файла.
    let tmp = if zone.use_temp_path.load(Ordering::Relaxed) {
        let Some(hash) = path.file_name().and_then(|name| name.to_str()) else {
            return Err(io::Error::other("имя cache-файла не разобрано"));
        };
        let Some(name) = tmp.file_name() else {
            return Err(io::Error::other("имя tmp-файла не разобрано"));
        };
        let (base, levels) = zone.temp_dir_config()?;
        temp_dir(&base, &levels, hash).await?.join(name)
    } else {
        tmp
    };
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .await
    {
        Ok(file) => file,
        Err(err) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(err);
        }
    };
    if let Err(err) = file.write_all(&header).await {
        drop(file);
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(err);
    }
    Ok(StreamFile {
        zone,
        ticket: Some(ticket),
        file: Some(file),
        path,
        tmp,
        expected,
        content_length_offset,
        ttl_ms,
        written: 0,
        tmp_active: true,
    })
}

#[allow(dead_code)]
pub(super) async fn run_stream_store(
    setup: StreamSetup,
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    finalize: Arc<AtomicBool>,
) {
    run_stream_store_traced(setup, rx, finalize, None).await;
}

#[derive(Clone, Copy)]
pub(super) enum StreamStoreOutcome {
    Complete,
    Error(&'static str),
    Aborted,
}

pub(super) async fn run_stream_store_traced(
    setup: StreamSetup,
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    finalize: Arc<AtomicBool>,
    store_trace: Option<StoreTrace>,
) {
    let started = Instant::now();
    let (outcome, body_len) = run_stream_store_inner(setup, rx, finalize).await;
    crate::metrics::observe_duration(crate::metrics::HistogramKind::CacheStore, started);
    let Some(store_trace) = store_trace else {
        return;
    };
    match outcome {
        StreamStoreOutcome::Complete => {
            store_trace.finish("complete", None, body_len, true);
        }
        StreamStoreOutcome::Error(kind) => {
            store_trace.finish("error", Some(kind), body_len, true);
        }
        StreamStoreOutcome::Aborted => {
            store_trace.finish("aborted", None, body_len, true);
        }
    }
}

pub(super) async fn run_stream_store_inner(
    setup: StreamSetup,
    mut rx: tokio::sync::mpsc::Receiver<Bytes>,
    finalize: Arc<AtomicBool>,
) -> (StreamStoreOutcome, Option<u64>) {
    let Ok(mut store) = prepare_stream_store(setup).await else {
        return (StreamStoreOutcome::Error("io"), None);
    };
    let mut fail = None;
    while let Some(bytes) = rx.recv().await {
        let next = store.written.saturating_add(bytes.len() as u64);
        if let Some(expected) = store.expected {
            if next > expected {
                fail = Some("limit");
                break;
            }
        } else {
            let cap = store.zone.max_size.unwrap_or(8 * 1024 * 1024);
            let Some(ticket) = store.ticket.as_ref() else {
                fail = Some("io");
                break;
            };
            if ticket.size.saturating_add(bytes.len() as u64) > cap {
                fail = Some("limit");
                break;
            }
            let victims = match store.ticket.as_mut() {
                Some(ticket) => match ticket.try_grow(bytes.len() as u64) {
                    Some(victims) => victims,
                    None => {
                        fail = Some("limit");
                        break;
                    }
                },
                None => {
                    fail = Some("io");
                    break;
                }
            };
            for victim in victims {
                let _ = tokio::fs::remove_file(&victim).await;
            }
        }
        let Some(file) = store.file.as_mut() else {
            fail = Some("io");
            break;
        };
        if file.write_all(&bytes).await.is_err() {
            fail = Some("io");
            break;
        }
        store.written = next;
    }
    if let Some(kind) = fail {
        store.file.take();
        return (StreamStoreOutcome::Error(kind), Some(store.written));
    }
    let complete = match store.expected {
        Some(expected) => store.written == expected,
        None => true,
    };
    if !finalize.load(std::sync::atomic::Ordering::Acquire) || !complete {
        store.file.take();
        return (StreamStoreOutcome::Aborted, Some(store.written));
    }
    let rewrite = {
        let Some(file) = store.file.as_mut() else {
            return (StreamStoreOutcome::Error("io"), Some(store.written));
        };
        let mut good = true;
        if let Some(offset) = store.content_length_offset {
            let Ok(offset) = u64::try_from(offset) else {
                return (StreamStoreOutcome::Error("io"), Some(store.written));
            };
            let digits = format!("{:020}", store.written);
            good = digits.len() == 20
                && file.seek(SeekFrom::Start(offset)).await.is_ok()
                && file.write_all(digits.as_bytes()).await.is_ok();
        }
        if good {
            let fresh = now_ms().saturating_add(store.ttl_ms).to_le_bytes();
            good =
                file.seek(SeekFrom::Start(6)).await.is_ok() && file.write_all(&fresh).await.is_ok();
        }
        good
    };
    if !rewrite {
        store.file.take();
        return (StreamStoreOutcome::Error("io"), Some(store.written));
    }
    store.file.take();
    // Manager мог снять старую запись того же пути и ещё удалять файл:
    // публикуем новую только после снятия отметки `deleting`.
    store.zone.wait_until_publishable(&store.path).await;
    if publish_entry(&store.tmp, &store.path).await.is_err() {
        return (StreamStoreOutcome::Error("io"), Some(store.written));
    }
    store.tmp_active = false;
    let Some(ticket) = store.ticket.take() else {
        return (StreamStoreOutcome::Error("io"), Some(store.written));
    };
    let cleanup = ticket.commit(SystemTime::now());
    {
        let mut state = lock(&store.zone.state);
        state.remove_hot(&store.path);
        if let Some(name) = store.path.file_name().and_then(|name| name.to_str()) {
            state.uses.remove(name);
        }
    }
    for victim in cleanup {
        let _ = tokio::fs::remove_file(&victim).await;
    }
    store.zone.log_stats("store_stream");
    (StreamStoreOutcome::Complete, Some(store.written))
}

pub(super) struct StoreBody {
    pub(super) inner: UpstreamBody,
    pub(super) plan: Option<CachePlan>,
    pub(super) store_trace: Option<StoreTrace>,
    pub(super) stream: Option<StreamStore>,
    pub(super) buf: Vec<u8>,
    pub(super) need: Option<u64>,
    pub(super) seen: u64,
    pub(super) ended: bool,
    pub(super) done: bool,
    pub(super) write: Option<tokio::task::JoinHandle<()>>,
    pub(super) held: Option<Frame<Bytes>>,
    /// `proxy_cache_lock` владельца: живёт, пока тело отдаётся и запись
    /// завершается. При успешном store ожидающие разбудит commit; при
    /// ошибке/обрыве/некэшируемом ответе Drop освободит lock.
    pub(super) lock: Option<CacheLockGuard>,
}

impl StoreBody {
    pub(super) fn new(inner: UpstreamBody, plan: CachePlan, lock: Option<CacheLockGuard>) -> Self {
        let need = inner.left;
        let store_trace = Some(StoreTrace::start(plan.zone.name()));
        let mut body = Self {
            inner,
            plan: Some(plan),
            store_trace,
            stream: None,
            buf: Vec::new(),
            need,
            seen: 0,
            ended: false,
            done: false,
            write: None,
            held: None,
            lock,
        };
        if need == Some(0) {
            body.commit();
        } else if let Some(len) = need {
            let stream = body
                .plan
                .as_ref()
                .is_some_and(|plan| len > plan.zone.hot_entry_limit());
            if stream {
                body.start_stream(Some(len));
            }
        } else {
            body.start_stream(None);
        }
        body
    }

    pub(super) fn finish_store(
        &mut self,
        outcome: &'static str,
        error_kind: Option<&'static str>,
        body_len: Option<u64>,
        streamed: bool,
    ) {
        if let Some(store_trace) = self.store_trace.take() {
            store_trace.finish(outcome, error_kind, body_len, streamed);
        }
    }

    pub(super) fn start_stream_fail(&mut self, kind: &'static str) -> bool {
        self.plan = None;
        self.finish_store("error", Some(kind), None, true);
        false
    }

    pub(super) fn start_stream(&mut self, body_len: Option<u64>) -> bool {
        let Some(plan) = self.plan.as_ref() else {
            return false;
        };
        let zone = Arc::clone(&plan.zone);
        let key = plan.key.clone();
        let status = plan.status;
        let ttl = plan.ttl;
        let mut headers = plan.headers.clone();
        headers.remove(header::TRANSFER_ENCODING);
        let extra = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let fresh = now_ms().saturating_add(extra);
        let cap = zone.max_size.unwrap_or(8 * 1024 * 1024);
        let (header, total_size, content_length_offset) = if let Some(len) = body_len {
            let Ok(length) = HeaderValue::from_str(&len.to_string()) else {
                return self.start_stream_fail("encode");
            };
            headers.insert(header::CONTENT_LENGTH, length);
            let Some(header) = encode_header(status, fresh, &headers) else {
                return self.start_stream_fail("encode");
            };
            let Ok(header_len) = u64::try_from(header.len()) else {
                return self.start_stream_fail("encode");
            };
            let Some(total_size) = header_len.checked_add(len) else {
                return self.start_stream_fail("limit");
            };
            let fits = if zone.max_size.is_some() {
                total_size <= cap
            } else {
                len <= cap
            };
            if !fits {
                return self.start_stream_fail("limit");
            }
            (header, total_size, None)
        } else {
            const PLACEHOLDER: &str = "00000000000000000000";
            let placeholder = HeaderValue::from_static(PLACEHOLDER);
            headers.insert(header::CONTENT_LENGTH, placeholder);
            let Some(header) = encode_header(status, fresh, &headers) else {
                return self.start_stream_fail("encode");
            };
            let Some(offset) = content_length_value_offset(&header) else {
                return self.start_stream_fail("encode");
            };
            let Ok(header_len) = u64::try_from(header.len()) else {
                return self.start_stream_fail("encode");
            };
            if header_len > cap {
                return self.start_stream_fail("limit");
            }
            (header, header_len, Some(offset))
        };
        let hash = cache_hash(&key);
        let Some(path) = zone.file_path(&hash) else {
            return self.start_stream_fail("encode");
        };
        let Some(parent) = path.parent() else {
            return self.start_stream_fail("encode");
        };
        let serial = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
        if !tmp.starts_with(&zone.path) {
            return self.start_stream_fail("encode");
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return self.start_stream_fail("no_runtime");
        };
        self.plan = None;
        let store_trace = self.store_trace.take();
        let trace_context = store_trace.as_ref().and_then(StoreTrace::context);
        let (sender, receiver) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
        let finalize = Arc::new(AtomicBool::new(false));
        let handle = runtime.spawn(with_optional_context(
            trace_context,
            run_stream_store_traced(
                StreamSetup {
                    zone: Arc::clone(&zone),
                    path,
                    tmp,
                    header,
                    total_size,
                    expected: body_len,
                    content_length_offset,
                    ttl_ms: extra,
                },
                receiver,
                Arc::clone(&finalize),
                store_trace,
            ),
        ));
        self.stream = Some(StreamStore {
            sender: Some(sender),
            handle: Some(handle),
            finalize,
            pending: None,
            expected: body_len,
            sent: 0,
        });
        true
    }

    pub(super) fn commit(&mut self) {
        if self.done {
            return;
        }
        let filled = self.need.is_some_and(|need| self.buf.len() as u64 == need);
        if self.need.is_some_and(|need| self.buf.len() as u64 > need) {
            self.done = true;
            self.plan = None;
            self.buf.clear();
            let seen = self.seen;
            self.finish_store("error", Some("limit"), Some(seen), false);
            return;
        }
        if !self.ended && !filled {
            return;
        }
        if self.need.is_some() && !filled {
            self.done = true;
            self.plan = None;
            let seen = self.seen;
            self.finish_store("error", Some("upstream_reset"), Some(seen), false);
            return;
        }
        let Some(plan) = self.plan.take() else {
            self.done = true;
            let seen = self.seen;
            self.finish_store("aborted", None, Some(seen), false);
            return;
        };
        self.done = true;
        let mut headers = plan.headers;
        headers.remove(header::TRANSFER_ENCODING);
        if let Ok(value) = HeaderValue::from_str(&self.buf.len().to_string()) {
            headers.insert(header::CONTENT_LENGTH, value);
        }
        let extra = u64::try_from(plan.ttl.as_millis()).unwrap_or(u64::MAX);
        let fresh = now_ms().saturating_add(extra);
        if let Some(bytes) = encode_entry(plan.status, fresh, &headers, &self.buf) {
            let bytes = Bytes::from(bytes);
            let zone = plan.zone;
            let key = plan.key;
            let body_len = self.buf.len() as u64;
            // Запись идёт отдельной задачей через tokio::fs. Заголовок тела,
            // который её запустил, не отдаётся до завершения записи, поэтому
            // следующий запрос после полностью прочитанного ответа уже видит
            // cache hit, как и при прежнем синхронном store.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let store_trace = self.store_trace.take();
                let trace_context = store_trace.as_ref().and_then(StoreTrace::context);
                self.write = Some(runtime.spawn(with_optional_context(
                    trace_context,
                    async move {
                        let result = zone.store_encoded_result(&key, bytes).await;
                        if let Some(store_trace) = store_trace {
                            match result {
                                Ok(()) => {
                                    store_trace.finish("complete", None, Some(body_len), false);
                                }
                                Err(kind) => {
                                    store_trace.finish("error", Some(kind), Some(body_len), false);
                                }
                            }
                        }
                    },
                )));
            } else {
                self.finish_store("error", Some("no_runtime"), Some(body_len), false);
            }
        } else {
            let body_len = self.buf.len() as u64;
            self.finish_store("error", Some("encode"), Some(body_len), false);
        }
    }

    pub(super) fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(handle) = self.write.as_mut() else {
            return Poll::Ready(());
        };
        if Pin::new(handle).poll(cx).is_pending() {
            return Poll::Pending;
        }
        self.write = None;
        Poll::Ready(())
    }
}

impl Drop for StoreBody {
    fn drop(&mut self) {
        self.commit();
        let seen = self.seen;
        self.finish_store("aborted", None, Some(seen), false);
        self.lock = None;
    }
}

impl Body for StoreBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if let Some(frame) = this.held.take() {
                if this.poll_write(cx).is_pending() {
                    this.held = Some(frame);
                    return Poll::Pending;
                }
                return Poll::Ready(Some(Ok(frame)));
            }
            let mut stream_result: Option<Result<Frame<Bytes>, Frame<Bytes>>> = None;
            let mut finalize_frame: Option<Frame<Bytes>> = None;
            if let Some(stream) = this.stream.as_mut() {
                if let Some(pending) = stream.pending.as_mut() {
                    match pending.wait.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(permit)) => {
                            let pending = stream.pending.take().expect("pending checked");
                            let len = pending.bytes.len() as u64;
                            permit.send(pending.bytes);
                            stream.sent = stream.sent.saturating_add(len);
                            if stream
                                .expected
                                .is_some_and(|expected| stream.sent >= expected)
                            {
                                finalize_frame = Some(pending.frame);
                            } else {
                                stream_result = Some(Ok(pending.frame));
                            }
                        }
                        Poll::Ready(Err(())) => {
                            let pending = stream.pending.take().expect("pending checked");
                            stream_result = Some(Err(pending.frame));
                        }
                    }
                }
            }
            if let Some(frame) = finalize_frame {
                if let Some(mut stream) = this.stream.take() {
                    this.write = stream.finish();
                }
                this.held = Some(frame);
                continue;
            }
            if let Some(result) = stream_result {
                match result {
                    Ok(frame) => return Poll::Ready(Some(Ok(frame))),
                    Err(frame) => {
                        // Писатель недоступен (ошибка диска/канала): прекращаем
                        // кэшировать, но ответ клиенту не ломаем.
                        this.stream = None;
                        return Poll::Ready(Some(Ok(frame)));
                    }
                }
            }
            if this.ended {
                if this.poll_write(cx).is_pending() {
                    return Poll::Pending;
                }
                this.lock = None;
                return Poll::Ready(None);
            }
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.ended = true;
                    if let Some(mut stream) = this.stream.take() {
                        if stream.expected.is_none()
                            || stream
                                .expected
                                .is_some_and(|expected| stream.sent >= expected)
                        {
                            this.write = stream.finish();
                        }
                    } else {
                        this.commit();
                    }
                    if this.poll_write(cx).is_pending() {
                        return Poll::Pending;
                    }
                    this.lock = None;
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Ok(frame))) => {
                    let data = frame.data_ref().cloned();
                    if let Some(data) = data {
                        this.seen = this.seen.saturating_add(data.len() as u64);
                        let stream_send = this
                            .stream
                            .as_ref()
                            .and_then(|stream| stream.sender.as_ref())
                            .map(reserve_stream_send);
                        if let Some(wait) = stream_send {
                            let stream = this.stream.as_mut().expect("sender checked");
                            stream.pending = Some(PendingStreamSend {
                                frame,
                                bytes: data,
                                wait,
                            });
                            continue;
                        }
                        if this.stream.is_some() {
                            this.stream = None;
                            return Poll::Ready(Some(Ok(frame)));
                        }
                        if let Some(plan) = &this.plan {
                            let cap = plan.zone.max_size.unwrap_or(8 * 1024 * 1024);
                            if this.buf.len() as u64 + data.len() as u64 > cap {
                                this.plan = None;
                                this.buf.clear();
                                let seen = this.seen;
                                this.finish_store("error", Some("limit"), Some(seen), false);
                            } else {
                                this.buf.extend_from_slice(&data);
                            }
                        }
                        this.commit();
                        if this.poll_write(cx).is_pending() {
                            this.held = Some(frame);
                            return Poll::Pending;
                        }
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(err))) => {
                    this.stream = None;
                    this.plan = None;
                    this.buf.clear();
                    this.done = true;
                    let seen = this.seen;
                    this.finish_store("aborted", None, Some(seen), false);
                    return Poll::Ready(Some(Err(err)));
                }
            }
        }
    }
}

/// Итог импорта записи в индекс (loader/fallback-скан).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ImportResult {
    /// Запись добавлена, `total` увеличен.
    Inserted,
    /// Путь уже был в индексе — существующая запись не тронута.
    Present,
    /// Достигнут `CACHE_INDEX_MAX_ENTRIES`: импорт прекращается.
    AtCapacity,
}

/// Итог одной порции loader'а.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LoaderStep {
    /// Порция исчерпана по `loader_files`/`loader_threshold`: нужен
    /// `loader_sleep` и сброс бюджета.
    Paused,
    /// Обход дерева завершён (или остановлен потолком индекса).
    Finished,
}

/// Очередной шаг обхода дерева cache-каталога.
pub(super) enum LoaderVisit {
    /// Обработана очередная запись каталога (для бюджета порции).
    Examined,
    /// Найден канонический cache-файл, годный к импорту. Тело не читалось.
    Candidate(LoaderCandidate),
    /// Записей больше нет.
    Done,
}

pub(super) struct LoaderCandidate {
    pub(super) path: PathBuf,
    pub(super) len: u64,
    pub(super) modified: SystemTime,
}

struct LoaderDir {
    entries: tokio::fs::ReadDir,
    depth: usize,
}

/// Итеративный обход cache-каталога без следования симлинкам. Держит только
/// стек каталогов и один открытый `ReadDir`, а не всё дерево в памяти.
pub(super) struct CacheLoader<'a> {
    zone: &'a CacheZone,
    stack: Vec<(PathBuf, usize)>,
    current: Option<LoaderDir>,
    pub(super) imported_files: u64,
    pub(super) imported_bytes: u64,
    pub(super) capacity_reached: bool,
}

impl<'a> CacheLoader<'a> {
    pub(super) fn new(zone: &'a CacheZone) -> Self {
        Self {
            zone,
            stack: vec![(zone.path.clone(), 0)],
            current: None,
            imported_files: 0,
            imported_bytes: 0,
            capacity_reached: false,
        }
    }

    /// Одна порция обхода: не больше `loader_files` файлов и не дольше
    /// `loader_threshold`. `0` трактуется как «после первой же записи».
    /// При исчерпании бюджета возвращает `Paused` — вызывающий спит
    /// `loader_sleep` и зовёт `step` снова.
    pub(super) async fn step(&mut self) -> LoaderStep {
        let started = Instant::now();
        let limit = self.zone.loader_files.max(1);
        let threshold = self.zone.loader_threshold;
        let mut files = 0usize;
        loop {
            match self.next().await {
                LoaderVisit::Done => return LoaderStep::Finished,
                LoaderVisit::Examined => {}
                LoaderVisit::Candidate(candidate) => {
                    files = files.saturating_add(1);
                    // Импортируем и запоминаем поколение своей вставки:
                    // manager мог удалить файл между обходом и импортом.
                    let (result, generation) = self.zone.import_index_entry_generation(
                        candidate.path.clone(),
                        candidate.len,
                        candidate.modified,
                    );
                    match result {
                        ImportResult::Inserted => {
                            // Проверяем, что файл ещё существует. Если manager
                            // успел его удалить, снимаем только свою вставку
                            // (по поколению), не трогая возможный новый store.
                            if tokio::fs::symlink_metadata(&candidate.path).await.is_ok() {
                                self.imported_files = self.imported_files.saturating_add(1);
                                self.imported_bytes =
                                    self.imported_bytes.saturating_add(candidate.len);
                            } else if let Some(generation) = generation {
                                self.zone
                                    .discard_entry(&candidate.path, Some(generation))
                                    .await;
                            }
                        }
                        ImportResult::Present => {}
                        ImportResult::AtCapacity => {
                            self.capacity_reached = true;
                            return LoaderStep::Finished;
                        }
                    }
                }
            }
            if files >= limit || started.elapsed() >= threshold {
                return LoaderStep::Paused;
            }
        }
    }

    /// Следующая запись дерева. Ошибки чтения каталогов/метаданных
    /// пропускаются (rate-limited WARN), ничего не удаляется.
    pub(super) async fn next(&mut self) -> LoaderVisit {
        if self.current.is_none() {
            let Some((dir, depth)) = self.stack.pop() else {
                return LoaderVisit::Done;
            };
            match tokio::fs::read_dir(&dir).await {
                Ok(entries) => {
                    self.current = Some(LoaderDir { entries, depth });
                }
                Err(err) => {
                    loader_warn_rate_limited(&dir, &err);
                    // Ошибка чтения каталога — пропуск; это тоже шаг
                    // бюджета, чтобы множество недоступных каталогов не
                    // крутило одну порцию без ограничения по времени.
                    return LoaderVisit::Examined;
                }
            }
        }
        let depth = self
            .current
            .as_ref()
            .expect("ReadDir установлен выше")
            .depth;
        let next = self
            .current
            .as_mut()
            .expect("ReadDir установлен выше")
            .entries
            .next_entry()
            .await;
        let entry = match next {
            Ok(Some(entry)) => entry,
            Ok(None) => {
                self.current = None;
                return LoaderVisit::Examined;
            }
            Err(err) => {
                let path = self.zone.path.clone();
                loader_warn_rate_limited(&path, &err);
                self.current = None;
                return LoaderVisit::Examined;
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type().await {
            Ok(file_type) => file_type,
            Err(err) => {
                loader_warn_rate_limited(&path, &err);
                return LoaderVisit::Examined;
            }
        };
        if file_type.is_dir() {
            // Глубже levels.len() не спускаемся; каталог с именем
            // `temp` (суффикс `/temp`) пропускаем; симлинк сюда не
            // попадёт: file_type() не разыменовывает ссылки.
            let is_temp = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name == "temp");
            if depth < self.zone.levels.len() && !is_temp {
                self.stack.push((path, depth + 1));
            }
            return LoaderVisit::Examined;
        }
        if !file_type.is_file() || depth != self.zone.levels.len() {
            return LoaderVisit::Examined;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return LoaderVisit::Examined;
        };
        if !is_canonical_hash_name(name) {
            return LoaderVisit::Examined;
        }
        // Импортируем только файл, лежащий ровно по тому пути, который
        // для этого hash построил бы file_path(); чужие раскладки
        // каталога игнорируем.
        if self.zone.file_path(name).as_deref() != Some(path.as_path()) {
            return LoaderVisit::Examined;
        }
        let meta = match entry.metadata().await {
            Ok(meta) => meta,
            Err(err) => {
                loader_warn_rate_limited(&path, &err);
                return LoaderVisit::Examined;
            }
        };
        if !meta.is_file() || meta.len() < CACHE_ENTRY_MIN_LEN {
            return LoaderVisit::Examined;
        }
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        LoaderVisit::Candidate(LoaderCandidate {
            path,
            len: meta.len(),
            modified,
        })
    }
}

/// Каноническое hash-имя cache-файла: ровно 64 строчных hex-символа.
pub(super) fn is_canonical_hash_name(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Rate-limited WARN для ошибок обхода: не чаще одного сообщения в 5 секунд
/// на процесс, чтобы недоступный каталог не залил лог.
fn loader_warn_rate_limited(path: &Path, err: &io::Error) {
    static LAST_WARN_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let now = now_ms();
    let last = LAST_WARN_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < 5_000 {
        return;
    }
    if LAST_WARN_MS
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        tracing::warn!(
            target: "cache",
            path = %path.display(),
            "cache loader: не удалось прочитать {}: {err}",
            path.display()
        );
    }
}

/// Пауза loader'а, прерываемая отменой. `0` тоже асинхронный yield.
async fn loader_pause(duration: Duration, shutdown: &CancellationToken) -> bool {
    tokio::select! {
        _ = shutdown.cancelled() => false,
        _ = tokio::time::sleep(duration) => true,
    }
}

/// Итог фонового loader-таска для `background.task` span'а. Только безопасные
/// статические исходы и счётчик импортированных байт; имена файлов/ключи сюда
/// не попадают.
struct LoaderTaskSummary {
    outcome: &'static str,
    reason: &'static str,
    imported_bytes: u64,
}

fn annotate_loader_summary(span: &mut crate::trace::Span, summary: &LoaderTaskSummary) {
    if !span.is_recording() {
        return;
    }
    span.set_str("reason", summary.reason);
    span.set_i64(
        "bytes",
        i64::try_from(summary.imported_bytes).unwrap_or(i64::MAX),
    );
}

impl CacheZone {
    pub(super) async fn ensure_index(&self) {
        // Зона с loader'ом: полный обход в запросном пути не запускаем.
        // Постоянный флаг остаётся выставленным и после завершения обхода,
        // иначе следующий lookup снова пошёл бы в синхронный скан.
        if self.loader_started.load(Ordering::Acquire) {
            return;
        }
        // Fallback для зон без loader (прямые юнит-тесты): ленивый скан.
        self.ready.get_or_init(|| self.scan_index()).await;
    }

    /// Ленивый fallback-скан для зон, для которых loader не запускали.
    /// Использует тот же обход и те же правила импорта, что и loader:
    /// только канонические hash-имена на глубине `levels.len()`, только
    /// обычные файлы, без следования симлинкам и без `/temp`. Индекс
    /// только мержится — существующие записи не затираются.
    pub(super) async fn scan_index(&self) {
        let mut loader = CacheLoader::new(self);
        loop {
            match loader.next().await {
                LoaderVisit::Done => break,
                LoaderVisit::Examined => {}
                LoaderVisit::Candidate(candidate) => {
                    let _ =
                        self.import_index_entry(candidate.path, candidate.len, candidate.modified);
                }
            }
        }
    }

    /// `now + inactive` (или `None`, если `inactive` не задан/переполнен).
    pub(super) fn expire_deadline(&self, now: Instant) -> Option<Instant> {
        self.inactive.and_then(|inactive| now.checked_add(inactive))
    }

    /// Проверка `inactive` для lookup. Источник истины — `expire_at` в
    /// индексе (а не `mtime`). Дополнительно требуем, чтобы и `mtime` файла
    /// был старше `inactive`: так внешний `touch` (старый способ отметить
    /// обращение к файлу в тестах/утилитах) не приводит к удалению записи,
    /// пока запоздалый lookup не обновит дедлайн в `note_disk_hit`.
    fn entry_inactive_expired(&self, path: &Path, now: Instant, meta: &std::fs::Metadata) -> bool {
        let Some(inactive) = self.inactive else {
            return false;
        };
        let deadline_passed = lock(&self.state)
            .entries
            .get(path)
            .and_then(|file| file.expire_at)
            .is_some_and(|expire_at| now >= expire_at);
        if !deadline_passed {
            return false;
        }
        meta.modified()
            .ok()
            .map(|modified| modified.elapsed().unwrap_or_default() > inactive)
            .unwrap_or(true)
    }

    /// Добавить в индекс запись, найденную loader'ом (или fallback-сканом),
    /// не затирая уже существующую: store/hit/предыдущий импорт мог успеть
    /// раньше. `total` растёт только вместе с реально вставленной записью,
    /// поэтому двойного счёта нет. `modified` — mtime файла (ключ LRU),
    /// `expire_at` — `now + inactive` от момента импорта.
    pub(super) fn import_index_entry(
        &self,
        path: PathBuf,
        len: u64,
        modified: SystemTime,
    ) -> ImportResult {
        self.import_index_entry_generation(path, len, modified).0
    }

    /// То же, что `import_index_entry`, но при успешной вставке возвращает
    /// ещё и поколение вставленной записи — чтобы loader мог откатить именно
    /// свою вставку, если файл успел исчезнуть (manager вытеснил его).
    pub(super) fn import_index_entry_generation(
        &self,
        path: PathBuf,
        len: u64,
        modified: SystemTime,
    ) -> (ImportResult, Option<u64>) {
        let mut state = lock(&self.state);
        if state.entries.contains_key(&path) {
            return (ImportResult::Present, None);
        }
        // Путь сейчас пишется Store'ом или удаляется manager'ом: не
        // импортируем его из обхода (иначе `total`/индекс разойдутся с
        // диском). Store сам добавит запись в commit, удалённый файл
        // импортировать уже нельзя.
        if state.is_occupied(&path) {
            return (ImportResult::Present, None);
        }
        if state.entries.len() >= CACHE_INDEX_MAX_ENTRIES {
            return (ImportResult::AtCapacity, None);
        }
        let expire_at = self.expire_deadline(Instant::now());
        state.next_generation = state.next_generation.wrapping_add(1);
        let generation = state.next_generation;
        state.total = state.total.saturating_add(len);
        state.entries.insert(
            path,
            CachedFile {
                len,
                modified,
                generation,
                expire_at,
            },
        );
        (ImportResult::Inserted, Some(generation))
    }

    /// Захватить право на единственный loader зоны. Синхронно выставляет
    /// постоянный `loader_started` (его видит `ensure_index`), а
    /// `loader_running` защищает от второго параллельного обхода.
    pub(crate) fn claim_loader(&self) -> bool {
        if self
            .loader_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        if self.loader_started.swap(true, Ordering::AcqRel) {
            self.loader_running.store(false, Ordering::Release);
            return false;
        }
        true
    }

    fn finish_loader(&self) {
        self.loader_running.store(false, Ordering::Release);
    }

    /// Захватить право на единственный manager зоны. Возвращает false, если
    /// manager этой зоны уже запущен; после завершения task'а (отмена
    /// `serve()`) флаг снимается и следующий `serve()` может запустить новый.
    pub(crate) fn claim_manager(&self) -> bool {
        self.manager_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub(super) fn finish_manager(&self) {
        self.manager_running.store(false, Ordering::Release);
    }

    /// Store, публикующий запись в `path`, не должен делать `rename`, пока
    /// manager удаляет файл по этому пути: иначе `remove_file` мог бы снять
    /// только что опубликованный файл. Ждём снятия отметки `deleting` по
    /// watch-каналу, не удерживая state-мьютекс и без файлового I/O.
    pub(super) async fn wait_until_publishable(&self, path: &Path) {
        let mut changed = self.lock_changed.subscribe();
        loop {
            let deleting = {
                let state = lock(&self.state);
                state.deleting.contains(path)
            };
            if !deleting {
                return;
            }
            if changed.changed().await.is_err() {
                // Отправитель жив, пока жива зона (Arc у вызывающего);
                // ошибка невозможна, но не крутимся вхолостую.
                return;
            }
        }
    }

    /// Фоновый loader зоны: один порционный обход, запускается из
    /// `server::background::spawn`. Отмена прерывает и шаг, и сон.
    pub(crate) async fn run_loader(self: Arc<Self>, shutdown: CancellationToken) {
        let mut span = crate::trace::start_root("background.task", 0);
        if span.is_recording() {
            span.set_bool("background", true);
            span.set_str("operation", "cache.loader");
        }
        let context = span.context();
        let summary = crate::trace::in_context(context, async move {
            let mut loader = CacheLoader::new(&self);
            let mut cancelled = false;
            let mut capacity_reached = false;
            let mut reason = "complete";
            loop {
                if shutdown.is_cancelled() {
                    cancelled = true;
                    reason = "shutdown";
                    break;
                }
                match loader.step().await {
                    LoaderStep::Finished => {
                        capacity_reached = loader.capacity_reached;
                        if capacity_reached {
                            reason = "capacity";
                        }
                        break;
                    }
                    LoaderStep::Paused => {
                        if !loader_pause(self.loader_sleep, &shutdown).await {
                            cancelled = true;
                            reason = "shutdown";
                            break;
                        }
                    }
                }
            }
            self.finish_loader();
            if !cancelled {
                if capacity_reached {
                    tracing::warn!(
                        target: "cache",
                        zone = %self.name,
                        limit = CACHE_INDEX_MAX_ENTRIES,
                        "cache loader: достигнут потолок записей индекса, импорт остановлен"
                    );
                }
                tracing::info!(
                    target: "cache",
                    "cache loader: {}: files {}, bytes {}",
                    self.name,
                    loader.imported_files,
                    loader.imported_bytes
                );
            }
            LoaderTaskSummary {
                outcome: if cancelled { "aborted" } else { "complete" },
                reason,
                imported_bytes: loader.imported_bytes,
            }
        })
        .await;
        annotate_loader_summary(&mut span, &summary);
        span.finish_with(summary.outcome);
    }

    pub(super) fn lookup_hot(&self, path: &Path, want_body: bool) -> Option<Found> {
        let mut state = lock(&self.state);
        // Путь уже снят manager'ом и ожидает удаления файла: hot-копия
        // (если гонка успела её оставить) не должна отдаваться.
        if state.deleting.contains(path) {
            return None;
        }
        if let Some(inactive) = self.inactive {
            let expired = state
                .hot
                .get(path)
                .is_some_and(|entry| entry.accessed.elapsed().unwrap_or_default() > inactive);
            if expired {
                if let Some(old) = state.hot.remove(path) {
                    state.hot_bytes = state.hot_bytes.saturating_sub(old.body_len);
                    state.hot_expired = state.hot_expired.saturating_add(1);
                }
                return None;
            }
        }
        if !state.hot.contains_key(path) {
            return None;
        }
        let tick = state.tick.saturating_add(1);
        state.tick = tick;
        let (status, fresh_until, headers, body, body_len) = {
            let entry = state.hot.get_mut(path).expect("hot entry checked above");
            entry.last_used = tick;
            entry.accessed = SystemTime::now();
            let body = if want_body {
                entry.body.clone()
            } else {
                Bytes::new()
            };
            (
                entry.status,
                entry.fresh_until,
                entry.headers.clone(),
                body,
                entry.body_len,
            )
        };
        // Успешный hot-hit — это обращение к записи: продлеваем её
        // inactive-дедлайн в индексе (LRU-ключ `modified` не трогаем,
        // чтобы не менять прежний порядок вытеснения по max_size).
        let expire_at = self.expire_deadline(Instant::now());
        if let Some(file) = state.entries.get_mut(path) {
            file.expire_at = expire_at;
        }
        state.hot_hits = state.hot_hits.saturating_add(1);
        drop(state);
        Some(Found {
            fresh: now_ms() < fresh_until,
            status,
            headers,
            body: FoundBody::Bytes(body),
            body_len,
            source: FoundSource::Hot,
        })
    }

    pub(super) async fn lookup(&self, key: &str, want_body: bool) -> Option<Found> {
        let started = Instant::now();
        let found = self.lookup_inner(key, want_body).await;
        crate::metrics::observe_duration(crate::metrics::HistogramKind::CacheLookup, started);
        found
    }

    /// HIT только если сохранённый `Vary` совпадает с заголовками запроса.
    /// Другой вариант того же ключа лежит под ключом с снимком `Vary`.
    pub(super) async fn lookup_matching(
        &self,
        key: &str,
        want_body: bool,
        request: &HeaderMap,
        ignore_vary: bool,
    ) -> Option<Found> {
        let found = self.lookup(key, want_body).await;
        if ignore_vary {
            return found;
        }
        match found {
            Some(found) if vary_allows(&found.headers, request) => Some(found),
            Some(found) if found.headers.contains_key(header::VARY) => {
                let mut probe = HeaderMap::new();
                for vary in found.headers.get_all(header::VARY).iter() {
                    probe.append(header::VARY, vary.clone());
                }
                stamp_vary(&mut probe, request);
                let variant = cache_variant_key(key, &probe);
                let other = self.lookup(&variant, want_body).await?;
                vary_allows(&other.headers, request).then_some(other)
            }
            Some(_) => None,
            None => None,
        }
    }

    pub(crate) async fn lookup_hit_matching(
        &self,
        key: &str,
        want_body: bool,
        request: &HeaderMap,
        ignore_vary: bool,
    ) -> Option<CachedHit> {
        let found = self
            .lookup_matching(key, want_body, request, ignore_vary)
            .await?;
        found_to_cached_hit(found).await
    }

    /// Первый вариант остаётся на основном ключе. Другой снимок `Vary`
    /// пишется рядом и не затирает уже отданный ответ.
    pub(crate) async fn publish_key(&self, key: &str, headers: &HeaderMap) -> String {
        let Some(snapshot) = headers.get(VARY_SNAPSHOT) else {
            return key.to_string();
        };
        match self.lookup(key, false).await {
            Some(found) if found.headers.get(VARY_SNAPSHOT) != Some(snapshot) => {
                cache_variant_key(key, headers)
            }
            _ => key.to_string(),
        }
    }

    pub(super) async fn lookup_inner(&self, key: &str, want_body: bool) -> Option<Found> {
        let path = self.file_path(&cache_hash(key))?;
        if let Some(found) = self.lookup_hot(&path, want_body) {
            self.log_stats("hot_hit");
            return Some(found);
        }
        self.ensure_index().await;
        let observed = self.entry_generation(&path);
        // Путь в `deleting`: запись уже снята с индекса manager'ом и файл
        // вот-вот будет удалён — для запроса это MISS. Проверяем после
        // снятия `observed`: если manager успел снять запись между этими
        // двумя действиями, `observed` ещё старого поколения и
        // `note_disk_hit` не воскресит запись (observed.is_some()).
        if lock(&self.state).deleting.contains(&path) {
            return None;
        }
        let file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(_) => {
                self.forget_if(&path, observed);
                return None;
            }
        };
        let meta = match file.metadata().await {
            Ok(meta) => meta,
            Err(_) => {
                self.forget_if(&path, observed);
                return None;
            }
        };
        if self.entry_inactive_expired(&path, Instant::now(), &meta) {
            self.discard_entry(&path, observed).await;
            return None;
        }
        let file_len = meta.len();
        let mut reader = BufReader::new(file);
        let Some(header) = read_entry_header(&mut reader).await else {
            self.discard_entry(&path, observed).await;
            return None;
        };
        let EntryHeader {
            status,
            fresh_until,
            mut headers,
            body_offset,
        } = header;
        let Some(body_len) = file_len.checked_sub(body_offset) else {
            self.discard_entry(&path, observed).await;
            return None;
        };
        let Some(declared) = declared_content_length(&headers) else {
            self.discard_entry(&path, observed).await;
            return None;
        };
        if declared.is_some_and(|len| len != body_len) {
            self.discard_entry(&path, observed).await;
            return None;
        }
        if declared.is_some() {
            if let Ok(value) = HeaderValue::from_str(&body_len.to_string()) {
                headers.insert(header::CONTENT_LENGTH, value);
            }
        }
        let warm = want_body && body_len <= self.hot_entry_limit();
        let body = if !want_body {
            drop(reader);
            FoundBody::Bytes(Bytes::new())
        } else if warm || body_len <= CACHE_STREAM_THRESHOLD {
            let Ok(len) = usize::try_from(body_len) else {
                self.discard_entry(&path, observed).await;
                return None;
            };
            let mut bytes = vec![0u8; len];
            if reader.read_exact(&mut bytes).await.is_err() {
                self.discard_entry(&path, observed).await;
                return None;
            }
            FoundBody::Bytes(Bytes::from(bytes))
        } else {
            FoundBody::File(reader)
        };
        let hot_seed = if warm {
            match &body {
                FoundBody::Bytes(bytes) => {
                    Some((status, fresh_until, headers.clone(), bytes.clone()))
                }
                FoundBody::File(_) => None,
            }
        } else {
            None
        };
        let modified = if touch(&path).await.is_ok() {
            SystemTime::now()
        } else {
            meta.modified().unwrap_or(SystemTime::UNIX_EPOCH)
        };
        self.note_disk_hit(&path, observed, file_len, modified, hot_seed);
        self.log_stats("disk_hit");
        Some(Found {
            fresh: now_ms() < fresh_until,
            status,
            headers,
            body,
            body_len,
            source: FoundSource::Disk,
        })
    }

    pub(super) async fn discard_entry(&self, path: &Path, observed: Option<u64>) {
        if self.forget_if(path, observed) {
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    #[allow(dead_code)]
    pub(super) async fn store_encoded(self: &Arc<Self>, key: &str, entry: Bytes) {
        let _ = self.store_encoded_result(key, entry).await;
    }

    /// Сохранить статус, заголовки и тело в том же формате, что и proxy-кэш.
    pub(crate) async fn store_hit(
        self: &Arc<Self>,
        key: &str,
        status: u16,
        headers: &HeaderMap,
        body: &[u8],
        ttl: Duration,
    ) {
        let millis = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let fresh_until = now_ms().saturating_add(millis);
        let Some(entry) = encode_entry(status, fresh_until, headers, body) else {
            return;
        };
        let store_key = self.publish_key(key, headers).await;
        self.store_encoded(&store_key, Bytes::from(entry)).await;
    }

    pub(super) async fn store_encoded_result(
        self: &Arc<Self>,
        key: &str,
        entry: Bytes,
    ) -> Result<(), &'static str> {
        let started = Instant::now();
        let result = self.store_encoded_inner(key, entry).await;
        crate::metrics::observe_duration(crate::metrics::HistogramKind::CacheStore, started);
        result
    }

    pub(super) async fn store_encoded_inner(
        self: &Arc<Self>,
        key: &str,
        entry: Bytes,
    ) -> Result<(), &'static str> {
        let size = entry.len() as u64;
        if size == 0 || self.max_size.is_some_and(|max| size > max) {
            return Err("limit");
        }
        let hash = cache_hash(key);
        let Some(path) = self.file_path(&hash) else {
            return Err("encode");
        };
        // Метаданные и срез тела для hot-слоя берём из тех же Bytes, что
        // пишем на диск; тело не копируется. Кладём в RAM только после
        // успешного rename+commit ниже.
        let hot_seed = {
            let mut slice: &[u8] = entry.as_ref();
            if let Some(header) = read_entry_header(&mut slice).await {
                match usize::try_from(header.body_offset) {
                    Ok(offset) if offset <= entry.len() => {
                        let body_len = (entry.len() - offset) as u64;
                        let valid = match declared_content_length(&header.headers) {
                            Some(None) => true,
                            Some(Some(len)) => len == body_len,
                            None => false,
                        };
                        if valid {
                            Some((header.status, header.fresh_until, header.headers, offset))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            }
        };
        self.ensure_index().await;
        let mut ticket = self.reserve_store(&path, size);
        for victim in ticket.take_victims() {
            let _ = tokio::fs::remove_file(&victim).await;
        }
        let Some(parent) = path.parent() else {
            return Err("encode");
        };
        if tokio::fs::create_dir_all(parent).await.is_err() {
            return Err("io");
        }
        // Уникальный временный файл: два одновременных store одного ключа не
        // должны писать в один и тот же tmp и портить друг другу запись.
        let serial = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!(".{hash}.{}.{serial}.tmp", std::process::id());
        // use_temp_path=on: tmp пишется в temp-каталог (поведение nginx),
        // entry публикуется rename'ом в каталог кэша в конце записи.
        let tmp = if self.use_temp_path.load(Ordering::Relaxed) {
            let (base, levels) = self.temp_dir_config().map_err(|_| "io")?;
            temp_dir(&base, &levels, &hash)
                .await
                .map_err(|_| "io")?
                .join(&name)
        } else {
            parent.join(&name)
        };
        if !self.use_temp_path.load(Ordering::Relaxed) && !tmp.starts_with(&self.path) {
            return Err("encode");
        }
        if tokio::fs::write(&tmp, entry.as_ref()).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err("io");
        }
        // Manager мог снять старую запись того же пути и ещё удалять файл:
        // публикуем новую только после снятия отметки `deleting`.
        self.wait_until_publishable(&path).await;
        if publish_entry(&tmp, &path).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err("io");
        }
        let cleanup = ticket.commit(SystemTime::now());
        // Запись создана: для последующих обращений решает уже наличие entry,
        // а не накопленный min_uses. Освобождаем счётчик (LRU-таблица и так
        // ограничена, но не держим лишнее).
        self.forget_uses_hash(&hash);
        if let Some((status, fresh_until, headers, body_offset)) = hot_seed {
            let body = entry.slice(body_offset..);
            let mut state = lock(&self.state);
            state.insert_hot(
                self.declared,
                path.clone(),
                status,
                fresh_until,
                headers,
                body,
            );
        } else {
            // Успешный store всегда заменяет старую hot-запись; если entry
            // не разобрался для hot, старую RAM-копию всё равно убираем.
            let mut state = lock(&self.state);
            state.remove_hot(&path);
        }
        for victim in cleanup {
            let _ = tokio::fs::remove_file(&victim).await;
        }
        self.log_stats("store");
        Ok(())
    }

    #[cfg(test)]
    pub(super) async fn store(self: &Arc<Self>, key: &str, bytes: &[u8]) {
        self.store_encoded(key, Bytes::copy_from_slice(bytes)).await;
    }

    /// Резервирует место в учёте до записи на диск. Возвращает билет, который
    /// освобождает резерв при отмене/ошибке и обновляет индекс после rename.
    pub(super) fn reserve_store(self: &Arc<Self>, dest: &Path, size: u64) -> StoreTicket {
        let mut state = lock(&self.state);
        let mut victims = Vec::new();
        if self.inactive.is_some() {
            let now = Instant::now();
            let expired: Vec<PathBuf> = state
                .entries
                .iter()
                .filter(|(path, file)| {
                    path.as_path() != dest
                        && file.expire_at.is_some_and(|expire_at| now >= expire_at)
                })
                .map(|(path, _)| path.clone())
                .collect();
            for path in expired {
                if let Some(old) = state.entries.remove(&path) {
                    state.total = state.total.saturating_sub(old.len);
                    state.remove_hot(&path);
                    victims.push(path);
                }
            }
        }
        if let Some(old) = state.entries.remove(dest) {
            state.total = state.total.saturating_sub(old.len);
            state.remove_hot(dest);
            victims.push(dest.to_path_buf());
        }
        if let Some(max) = self.max_size {
            while state
                .total
                .saturating_add(state.pending)
                .saturating_add(size)
                > max
            {
                let Some((path, len)) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, file)| file.modified)
                    .map(|(path, file)| (path.clone(), file.len))
                else {
                    break;
                };
                state.entries.remove(&path);
                state.total = state.total.saturating_sub(len);
                state.remove_hot(&path);
                victims.push(path);
            }
        }
        state.pending = state.pending.saturating_add(size);
        // С этого момента и до commit/Drop путь защищён от manager-вытеснения.
        state.begin_writing(dest);
        StoreTicket {
            zone: Arc::clone(self),
            path: dest.to_path_buf(),
            size,
            active: true,
            victims,
        }
    }

    pub(super) fn entry_generation(&self, path: &Path) -> Option<u64> {
        lock(&self.state)
            .entries
            .get(path)
            .map(|file| file.generation)
    }

    /// Снимает запись индекса, только если её не успел заменить параллельный
    /// store/lookup. Возвращает true, только если отслеживаемая запись
    /// действительно снята: только тогда вызывающий может удалить файл.
    pub(super) fn forget_if(&self, path: &Path, observed: Option<u64>) -> bool {
        let mut state = lock(&self.state);
        if state.entries.get(path).map(|file| file.generation) != observed {
            return false;
        }
        if let Some(old) = state.entries.remove(path) {
            state.total = state.total.saturating_sub(old.len);
            // Файл удалён/снят с учёта — RAM-копия тоже не должна отдаваться.
            state.remove_hot(path);
            true
        } else {
            false
        }
    }

    pub(super) fn note_disk_hit(
        &self,
        path: &Path,
        observed: Option<u64>,
        len: u64,
        modified: SystemTime,
        hot: Option<(u16, u64, HeaderMap, Bytes)>,
    ) {
        let mut state = lock(&self.state);
        state.disk_hits = state.disk_hits.saturating_add(1);
        // Пока manager удаляет файл этого пути, успешный lookup по уже
        // открытому handle не должен воскрешать запись в индексе.
        if state.deleting.contains(path) {
            return;
        }
        let next = state.next_generation.wrapping_add(1);
        let expire_at = self.expire_deadline(Instant::now());
        match state.entries.get_mut(path) {
            Some(file) => {
                // Наблюдали конкретное поколение — обновляем только его.
                // Если запись успели заменить/снять, не трогаем чужое.
                if observed.is_some() && Some(file.generation) != observed {
                    return;
                }
                file.modified = modified;
                file.generation = next;
                file.expire_at = expire_at;
            }
            None => {
                // Успешный HIT файла, которого loader ещё не увидел (или
                // индекса нет вовсе): принимаем в индекс сами, чтобы учёт
                // и вытеснение знали о записи. Если же поколение
                // наблюдалось и запись успела исчезнуть — не воскрешаем.
                if observed.is_some() {
                    return;
                }
                state.total = state.total.saturating_add(len);
                state.entries.insert(
                    path.to_path_buf(),
                    CachedFile {
                        len,
                        modified,
                        generation: next,
                        expire_at,
                    },
                );
            }
        }
        state.next_generation = next;
        if let Some((status, fresh_until, headers, body)) = hot {
            state.insert_hot(
                self.declared,
                path.to_path_buf(),
                status,
                fresh_until,
                headers,
                body,
            );
        }
    }

    pub(super) fn file_path(&self, hash: &str) -> Option<PathBuf> {
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let hash = hash.to_ascii_lowercase();
        let mut cursor = hash.len();
        let mut path = self.path.clone();
        for level in &self.levels {
            let width = usize::from(*level);
            if cursor < width {
                return None;
            }
            cursor -= width;
            path.push(&hash[cursor..cursor + width]);
        }
        path.push(&hash);
        if path.starts_with(&self.path) {
            Some(path)
        } else {
            None
        }
    }
}

pub(super) struct StoreTicket {
    pub(super) zone: Arc<CacheZone>,
    pub(super) path: PathBuf,
    pub(super) size: u64,
    pub(super) active: bool,
    pub(super) victims: Vec<PathBuf>,
}

impl StoreTicket {
    pub(super) fn take_victims(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.victims)
    }

    /// Увеличивает резерв на `add` байт для потоковой записи неизвестной длины.
    /// Возвращает файлы-жертвы, которые нужно удалить после освобождения lock.
    pub(super) fn try_grow(&mut self, add: u64) -> Option<Vec<PathBuf>> {
        if add == 0 {
            return Some(Vec::new());
        }
        let mut state = lock(&self.zone.state);
        let new_size = self.size.checked_add(add)?;
        let mut victims = Vec::new();
        if let Some(max) = self.zone.max_size {
            if new_size > max {
                return None;
            }
            let need = state
                .total
                .saturating_add(state.pending)
                .saturating_add(add);
            if need > max {
                let evictable: u64 = state
                    .entries
                    .iter()
                    .filter(|(path, _)| path.as_path() != self.path.as_path())
                    .map(|(_, file)| file.len)
                    .sum();
                if need.saturating_sub(evictable) > max {
                    return None;
                }
            }
            while state
                .total
                .saturating_add(state.pending)
                .saturating_add(add)
                > max
            {
                let Some((path, len)) = state
                    .entries
                    .iter()
                    .filter(|(path, _)| path.as_path() != self.path.as_path())
                    .min_by_key(|(_, file)| file.modified)
                    .map(|(path, file)| (path.clone(), file.len))
                else {
                    break;
                };
                state.entries.remove(&path);
                state.total = state.total.saturating_sub(len);
                state.remove_hot(&path);
                victims.push(path);
            }
        }
        state.pending = state.pending.saturating_add(add);
        self.size = new_size;
        Some(victims)
    }

    pub(super) fn commit(mut self, modified: SystemTime) -> Vec<PathBuf> {
        let mut state = lock(&self.zone.state);
        state.pending = state.pending.saturating_sub(self.size);
        state.end_writing(&self.path);
        state.next_generation = state.next_generation.wrapping_add(1);
        let generation = state.next_generation;
        let expire_at = self.zone.expire_deadline(Instant::now());
        if let Some(old) = state.entries.insert(
            self.path.clone(),
            CachedFile {
                len: self.size,
                modified,
                generation,
                expire_at,
            },
        ) {
            state.total = state.total.saturating_sub(old.len);
        }
        state.total = state.total.saturating_add(self.size);
        let mut cleanup = Vec::new();
        if let Some(max) = self.zone.max_size {
            // Пока другие store ещё пишут (pending), сумма может превышать
            // max; каждый commit подчищает уже записанные файлы, поэтому
            // после завершения всех записей сумма снова не больше max.
            // Только что записанный self.path жертвой не выбирается: его
            // удаление могло бы гоняться с параллельным store того же ключа.
            while state.total.saturating_add(state.pending) > max {
                let Some((path, len)) = state
                    .entries
                    .iter()
                    .filter(|(path, _)| path.as_path() != self.path.as_path())
                    .min_by_key(|(_, file)| file.modified)
                    .map(|(path, file)| (path.clone(), file.len))
                else {
                    break;
                };
                state.entries.remove(&path);
                state.total = state.total.saturating_sub(len);
                state.remove_hot(&path);
                cleanup.push(path);
            }
        }
        self.active = false;
        // Запись появилась в кэше: ждущие proxy_cache_lock могут уже
        // получить HIT, не дожидаясь освобождения lock владельцем.
        self.zone.notify_lock_change();
        cleanup
    }
}

impl Drop for StoreTicket {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = lock(&self.zone.state);
        state.pending = state.pending.saturating_sub(self.size);
        state.end_writing(&self.path);
    }
}

pub(super) static NEXT_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(super) fn cache_hash(key: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(super) async fn rename_over(from: &Path, to: &Path) -> io::Result<()> {
    match tokio::fs::rename(from, to).await {
        Ok(()) => Ok(()),
        Err(_) if cfg!(windows) => {
            let _ = tokio::fs::remove_file(to).await;
            tokio::fs::rename(from, to).await
        }
        Err(err) => Err(err),
    }
}

/// Опубликовать временный файл как cache-entry: обычный rename, а если он
/// не сработал из-за разных ФС (`use_temp_path=on` и temp-каталог на другом
/// томе) — копирование в скрытый staging-файл рядом с записью и rename его
/// на место. Entry становится видимой только после успешного rename внутри
/// каталога кэша.
pub(super) async fn publish_entry(from: &Path, to: &Path) -> io::Result<()> {
    match rename_over(from, to).await {
        Ok(()) => Ok(()),
        Err(error) if is_cross_device(&error) => {
            let Some(parent) = to.parent() else {
                return Err(error);
            };
            let Some(stem) = to.file_name().and_then(|name| name.to_str()) else {
                return Err(error);
            };
            let serial = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let staging = parent.join(format!(
                ".{stem}.{}.{serial}.staging.tmp",
                std::process::id()
            ));
            if let Err(error) = tokio::fs::copy(from, &staging).await {
                let _ = tokio::fs::remove_file(&staging).await;
                return Err(error);
            }
            if let Err(error) = rename_over(&staging, to).await {
                let _ = tokio::fs::remove_file(&staging).await;
                return Err(error);
            }
            let _ = tokio::fs::remove_file(from).await;
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// Переименование не удалось из-за разных ФС: rename такой пары не починит,
/// нужен fallback через копирование.
fn is_cross_device(error: &io::Error) -> bool {
    let code = error.raw_os_error();
    // Windows: ERROR_NOT_SAME_DEVICE (17); Unix: EXDEV (18).
    if cfg!(windows) {
        matches!(code, Some(16) | Some(17))
    } else {
        code == Some(18)
    }
}

pub(super) async fn touch(path: &Path) -> io::Result<()> {
    let file = tokio::fs::OpenOptions::new().write(true).open(path).await?;
    file.set_modified(SystemTime::now()).await
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(super) fn encode_header(status: u16, fresh_until: u64, headers: &HeaderMap) -> Option<Vec<u8>> {
    if headers.len() > usize::from(u16::MAX) {
        return None;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(b"NGC1");
    buf.extend_from_slice(&status.to_le_bytes());
    buf.extend_from_slice(&fresh_until.to_le_bytes());
    buf.extend_from_slice(&(headers.len() as u16).to_le_bytes());
    for (name, value) in headers.iter() {
        let name = name.as_str().as_bytes();
        let value = value.as_bytes();
        if name.len() > usize::from(u16::MAX) || value.len() > usize::from(u16::MAX) {
            return None;
        }
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(name);
        buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
        buf.extend_from_slice(value);
    }
    Some(buf)
}

pub(super) fn encode_entry(
    status: u16,
    fresh_until: u64,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<Vec<u8>> {
    let mut buf = encode_header(status, fresh_until, headers)?;
    buf.extend_from_slice(body);
    Some(buf)
}

pub(super) fn content_length_value_offset(header: &[u8]) -> Option<usize> {
    if header.len() < 16 || &header[..4] != b"NGC1" {
        return None;
    }
    let count = usize::from(u16::from_le_bytes(header[14..16].try_into().ok()?));
    let mut pos = 16;
    for _ in 0..count {
        if header.len() - pos < 2 {
            return None;
        }
        let name_len = usize::from(u16::from_le_bytes(header[pos..pos + 2].try_into().ok()?));
        pos += 2;
        if header.len() - pos < name_len + 2 {
            return None;
        }
        let name = &header[pos..pos + name_len];
        pos += name_len;
        let value_len = usize::from(u16::from_le_bytes(header[pos..pos + 2].try_into().ok()?));
        pos += 2;
        if header.len() - pos < value_len {
            return None;
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            return Some(pos);
        }
        pos += value_len;
    }
    None
}

pub(super) struct EntryHeader {
    pub(super) status: u16,
    pub(super) fresh_until: u64,
    pub(super) headers: HeaderMap,
    pub(super) body_offset: u64,
}

/// Читает только заголовочную часть cache-entry из уже открытого файла.
/// Тело остаётся в reader и для больших записей отдаётся потоком.
pub(super) async fn read_entry_header<R: AsyncRead + Unpin>(reader: &mut R) -> Option<EntryHeader> {
    let mut offset = 0u64;
    let mut head = [0u8; 16];
    reader.read_exact(&mut head).await.ok()?;
    offset = offset.checked_add(16)?;
    if &head[..4] != b"NGC1" {
        return None;
    }
    let status = u16::from_le_bytes(head[4..6].try_into().ok()?);
    let fresh_until = u64::from_le_bytes(head[6..14].try_into().ok()?);
    let count = usize::from(u16::from_le_bytes(head[14..16].try_into().ok()?));
    let mut headers = HeaderMap::new();
    let mut short = [0u8; 2];
    for _ in 0..count {
        reader.read_exact(&mut short).await.ok()?;
        offset = offset.checked_add(2)?;
        let name_len = usize::from(u16::from_le_bytes(short));
        let mut name = vec![0u8; name_len];
        reader.read_exact(&mut name).await.ok()?;
        offset = offset.checked_add(name_len as u64)?;
        reader.read_exact(&mut short).await.ok()?;
        offset = offset.checked_add(2)?;
        let value_len = usize::from(u16::from_le_bytes(short));
        let mut value = vec![0u8; value_len];
        reader.read_exact(&mut value).await.ok()?;
        offset = offset.checked_add(value_len as u64)?;
        let name = HeaderName::from_bytes(&name).ok()?;
        let value = HeaderValue::from_bytes(&value).ok()?;
        headers.append(name, value);
    }
    Some(EntryHeader {
        status,
        fresh_until,
        headers,
        body_offset: offset,
    })
}

/// `None` — заголовок Content-Length некорректен или противоречив; иначе
/// `Some(None)` — его нет, `Some(Some(len))` — заявленная длина тела.
pub(super) fn declared_content_length(headers: &HeaderMap) -> Option<Option<u64>> {
    let mut declared = None;
    for value in headers.get_all(header::CONTENT_LENGTH).iter() {
        let len = value.to_str().ok()?.trim().parse::<u64>().ok()?;
        if declared.is_some_and(|old| old != len) {
            return None;
        }
        declared = Some(len);
    }
    Some(declared)
}

#[cfg(test)]
mod cache_policy_unit_tests {
    use super::*;

    fn fresh_zone() -> Arc<CacheZone> {
        CacheZone::open(
            "policy-test".to_string(),
            0,
            PathBuf::from("unused-policy-test-dir"),
            Some(1024),
            None,
            vec![1, 2],
        )
    }

    #[test]
    fn cache_zone_policy_defaults_are_nginx_defaults() {
        let zone = fresh_zone();
        assert_eq!(zone.min_free_bytes, 0);
        assert_eq!(zone.manager_files, 100);
        assert_eq!(zone.manager_sleep, Duration::from_millis(50));
        assert_eq!(zone.manager_threshold, Duration::from_millis(200));
        assert_eq!(zone.loader_files, 100);
        assert_eq!(zone.loader_sleep, Duration::from_millis(50));
        assert_eq!(zone.loader_threshold, Duration::from_millis(200));
    }

    #[test]
    fn cache_zone_policy_setters_store_exact_values() {
        let mut zone = fresh_zone();
        let zone = Arc::get_mut(&mut zone).expect("свежая зона должна быть уникальной");

        zone.set_min_free(4096);
        zone.set_manager_policy(7, Duration::from_millis(125), Duration::from_secs(3));
        zone.set_loader_policy(11, Duration::from_micros(250), Duration::from_millis(750));

        assert_eq!(zone.min_free_bytes, 4096);
        assert_eq!(zone.manager_files, 7);
        assert_eq!(zone.manager_sleep, Duration::from_millis(125));
        assert_eq!(zone.manager_threshold, Duration::from_secs(3));
        assert_eq!(zone.loader_files, 11);
        assert_eq!(zone.loader_sleep, Duration::from_micros(250));
        assert_eq!(zone.loader_threshold, Duration::from_millis(750));
    }

    #[test]
    fn cache_zone_policy_setters_accept_zero() {
        let mut zone = fresh_zone();
        let zone = Arc::get_mut(&mut zone).expect("свежая зона должна быть уникальной");
        let zero = Duration::from_millis(0);

        zone.set_min_free(0);
        zone.set_manager_policy(0, zero, zero);
        zone.set_loader_policy(0, zero, zero);

        assert_eq!(zone.min_free_bytes, 0);
        assert_eq!(
            (
                zone.manager_files,
                zone.manager_sleep,
                zone.manager_threshold
            ),
            (0, zero, zero)
        );
        assert_eq!(
            (zone.loader_files, zone.loader_sleep, zone.loader_threshold),
            (0, zero, zero)
        );
    }

    #[test]
    fn loader_background_task_span_records_operation_bytes_reason_and_outcome() {
        let (mut span, capture) =
            crate::trace::build_test_root("background.task", 0, None, true, 1_000, 8);
        span.set_bool("background", true);
        span.set_str("operation", "cache.loader");
        let summary = LoaderTaskSummary {
            outcome: "aborted",
            reason: "shutdown",
            imported_bytes: 42,
        };
        annotate_loader_summary(&mut span, &summary);
        span.finish_with(summary.outcome);
        let spans: Vec<crate::trace::SpanData> = capture
            .lock()
            .unwrap()
            .iter()
            .flat_map(|batch| batch.spans.iter().cloned())
            .collect();
        assert_eq!(spans.len(), 1);
        let recorded = &spans[0];
        assert_eq!(recorded.name, "background.task");
        assert_eq!(recorded.outcome, "aborted");
        let attr = |key: &str| {
            recorded
                .attributes
                .iter()
                .find(|attribute| attribute.key == key)
                .map(|attribute| &attribute.value)
        };
        assert_eq!(
            attr("background"),
            Some(&crate::trace::AttributeValue::Bool(true))
        );
        assert_eq!(
            attr("operation"),
            Some(&crate::trace::AttributeValue::Str(
                "cache.loader".to_string()
            ))
        );
        assert_eq!(
            attr("reason"),
            Some(&crate::trace::AttributeValue::Str("shutdown".to_string()))
        );
        assert_eq!(attr("bytes"), Some(&crate::trace::AttributeValue::Int(42)));
    }
}
