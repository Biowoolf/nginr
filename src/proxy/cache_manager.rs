//! CACHE-04 M1: фоновый manager cache-зоны.
//!
//! Manager — долгоживущий task на уникальную `Arc<CacheZone>`, запускается
//! из `server::background::spawn` и работает до отмены `serve()`. Одна
//! итерация (`CacheManager::step`) делает ограниченную порцию работы:
//!
//! 1. **Expire**: удаляет записи с `expire_at <= now` в порядке LRU
//!    (`modified`, затем путь). Занятые (`writing`/`deleting`) записи
//!    пропускаются без изменения срока.
//! 2. **Forced** (если бюджет expire-фазы не исчерпан): при
//!    `total > max_size` вытесняет LRU, пока `total <= max_size`; иначе при
//!    `min_free > 0` измеряет свободное место (`probe`) и при
//!    `free <= min_free` вытесняет LRU до `free > min_free`.
//! 3. Бюджет итерации — `manager_files` (минимум одна запись, как
//!    `max(1, files)`) и `manager_threshold` (реальное время итерации).
//!    При исчерпании возвращается `manager_sleep`; при отсутствии работы —
//!    `min(до ближайшего expire_at, 10s)`, пустой индекс — 10s.
//!
//! Ошибка probe свободного места — fail-open: rate-limited WARN и никакого
//! вытеснения по `min_free` (не подставлять `free = 0`). `max_size` и
//! `inactive` при этом продолжают работать.
//!
//! Никакого файлового I/O и `.await` под state-мьютексом: удаление идёт
//! через протокол `CacheZone::evict_observed` (снять с индекса + `deleting`
//! → `remove_file` → снять `deleting` + notify).

use super::*;
use tokio_util::sync::CancellationToken;

/// Верхняя граница паузы manager'а без работы (nginx: не больше 10s до
/// ближайшего `expire`).
pub(super) const CACHE_MANAGER_MAX_WAIT: Duration = Duration::from_secs(10);

/// Короткий retry, когда все подходящие записи заняты (`writing`/`deleting`):
/// не крутиться вхолостую, а вернуться через ~1s, как nginx при `count > 0`.
pub(super) const CACHE_MANAGER_BUSY_RETRY: Duration = Duration::from_secs(1);

/// Почему manager сейчас вытесняет записи по лимитам.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ForceReason {
    None,
    MaxSize,
    MinFree,
}

#[derive(Debug, Clone)]
struct ManagerVictim {
    path: PathBuf,
    generation: u64,
}

#[derive(Debug, Clone)]
enum ManagerPick {
    Victim(ManagerVictim),
    /// Подходящие записи есть, но все заняты записью/удалением.
    AllOccupied,
    /// Подходящих записей нет.
    Empty,
}

/// Выбрать самую старую по LRU (`modified`, затем путь) запись с истёкшим
/// `expire_at`, пропуская занятые. Вызывается под state-мьютексом.
fn pick_expired(state: &CacheState, now: Instant) -> ManagerPick {
    let mut victim: Option<(&PathBuf, &CachedFile)> = None;
    let mut occupied_expired = false;
    for (path, file) in &state.entries {
        if !file.expire_at.is_some_and(|expire_at| expire_at <= now) {
            continue;
        }
        if state.is_occupied(path) {
            occupied_expired = true;
            continue;
        }
        let better = match victim {
            None => true,
            Some((victim_path, victim_file)) => {
                (file.modified, path.as_path()) < (victim_file.modified, victim_path.as_path())
            }
        };
        if better {
            victim = Some((path, file));
        }
    }
    match victim {
        Some((path, file)) => ManagerPick::Victim(ManagerVictim {
            path: path.clone(),
            generation: file.generation,
        }),
        None if occupied_expired => ManagerPick::AllOccupied,
        None => ManagerPick::Empty,
    }
}

/// Выбрать самую старую по LRU (`modified`, затем путь) незанятую запись
/// независимо от `expire_at` — для forced-вытеснения по `max_size`/`min_free`.
fn pick_lru(state: &CacheState) -> ManagerPick {
    let mut victim: Option<(&PathBuf, &CachedFile)> = None;
    let mut occupied = false;
    for (path, file) in &state.entries {
        if state.is_occupied(path) {
            occupied = true;
            continue;
        }
        let better = match victim {
            None => true,
            Some((victim_path, victim_file)) => {
                (file.modified, path.as_path()) < (victim_file.modified, victim_path.as_path())
            }
        };
        if better {
            victim = Some((path, file));
        }
    }
    match victim {
        Some((path, file)) => ManagerPick::Victim(ManagerVictim {
            path: path.clone(),
            generation: file.generation,
        }),
        None if occupied => ManagerPick::AllOccupied,
        None => ManagerPick::Empty,
    }
}

/// Rate-limited WARN для ошибки probe свободного места. `Err` probe —
/// fail-open: manager только пишет WARN (не чаще раза в 5s на процесс) и не
/// запускает вытеснение по `min_free`.
fn manager_probe_warn(path: &Path, err: &io::Error) {
    static LAST_WARN_MS: AtomicU64 = AtomicU64::new(0);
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
            "cache manager: не удалось определить свободное место ({}): {err}; \
             min_free на этой итерации пропущен (fail-open)",
            path.display()
        );
    }
}

/// Rate-limited WARN для ошибки `remove_file` при вытеснении. `NotFound`
/// обрабатывается вызывающим отдельно и сюда не попадает.
fn manager_remove_warn(path: &Path, err: &io::Error) {
    static LAST_WARN_MS: AtomicU64 = AtomicU64::new(0);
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
            "cache manager: не удалось удалить cache-файл {}: {err}",
            path.display()
        );
    }
}

/// RAII-снятие отметки `deleting` после `remove_file` (в том числе при
/// отмене/панике task'а между `await`-ами): иначе Store, публикующий запись
/// в тот же путь, ждал бы снятия отметки вечно.
struct DeletingGuard<'a> {
    zone: &'a CacheZone,
    path: &'a Path,
}

impl Drop for DeletingGuard<'_> {
    fn drop(&mut self) {
        {
            let mut state = lock(&self.zone.state);
            state.deleting.remove(self.path);
        }
        self.zone.notify_lock_change();
    }
}

/// Manager одной зоны. Тонкая обёртка над `CacheZone::manager_step`, чтобы
/// юнит-тесты могли звать `step(now, probe)` напрямую с управляемым временем
/// и подставным probe, а production-loop — `CacheZone::run_manager`.
pub(super) struct CacheManager {
    zone: Arc<CacheZone>,
}

impl CacheManager {
    pub(super) fn new(zone: Arc<CacheZone>) -> Self {
        Self { zone }
    }

    #[allow(dead_code)]
    pub(super) fn zone(&self) -> &Arc<CacheZone> {
        &self.zone
    }

    /// Одна ограниченная порция работы; см. `CacheZone::manager_step`.
    pub(super) async fn step(
        &self,
        now: Instant,
        probe: impl FnMut(&Path) -> io::Result<u64>,
    ) -> Duration {
        self.zone.manager_step(now, probe).await
    }
}

impl CacheZone {
    /// Единый helper удаления записи manager'ом: под state-мьютексом
    /// проверить `generation == observed`, что путь не `writing`/`deleting`
    /// и лежит под `zone.path`; снять из `entries`, вычесть `len` из
    /// `total`, убрать hot-копию, добавить путь в `deleting`; отпустить
    /// мьютекс → `remove_file` → снять `deleting` и разбудить ожидающих.
    ///
    /// Возвращает true, только если запись действительно была снята с
    /// индекса (и, значит, попытка удаления файла выполнена).
    pub(super) async fn evict_observed(&self, path: &Path, observed_generation: u64) -> bool {
        let removed = {
            let mut state = lock(&self.state);
            // Удаляем только пути индекса, лежащие под каталогом зоны.
            if !path.starts_with(&self.path) || state.is_occupied(path) {
                false
            } else if state
                .entries
                .get(path)
                .is_some_and(|file| file.generation == observed_generation)
            {
                if let Some(old) = state.entries.remove(path) {
                    state.total = state.total.saturating_sub(old.len);
                    // Файл будет удалён — RAM-копия не должна продолжать
                    // отдаваться под тем же мьютексом.
                    state.remove_hot(path);
                    state.deleting.insert(path.to_path_buf());
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if !removed {
            return false;
        }
        // Отметка `deleting` снимается RAII-guard'ом: даже если task отменят
        // (abort) во время remove_file, Store не останется ждать вечно.
        let _guard = DeletingGuard { zone: self, path };
        match tokio::fs::remove_file(path).await {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => manager_remove_warn(path, &err),
        }
        true
    }

    /// Пауза до следующей проверки, когда работы по лимитам нет:
    /// `min(до ближайшего expire_at, 10s)`; если `expire_at` ни у кого нет —
    /// 10s.
    fn manager_no_work_wait(&self, now: Instant) -> Duration {
        let state = lock(&self.state);
        let mut next = CACHE_MANAGER_MAX_WAIT;
        for file in state.entries.values() {
            if let Some(expire_at) = file.expire_at {
                let wait = expire_at.saturating_duration_since(now);
                if wait < next {
                    next = wait;
                }
            }
        }
        next
    }

    /// Одна ограниченная порция работы manager'а. `now` и `probe`
    /// инжектируются (юнит-тесты зовут `step` напрямую с управляемым
    /// временем и подставным probe); production-loop подставляет
    /// `Instant::now()` и `cache_fs::available_space`. Возвращает паузу до
    /// следующего запуска (`manager_sleep`, короткий retry или до ближайшего
    /// `expire_at`, но не больше 10s).
    pub(super) async fn manager_step(
        &self,
        now: Instant,
        mut probe: impl FnMut(&Path) -> io::Result<u64>,
    ) -> Duration {
        let started = Instant::now();
        let files_limit = self.manager_files.max(1);
        let threshold = self.manager_threshold;
        let mut files: usize = 0;

        // 1. Expire-фаза: пока есть истёкшие незанятые записи — удаляем
        // самую старую. `now` управляемое, `expire_at <= now` — как в nginx.
        loop {
            let pick = {
                let state = lock(&self.state);
                pick_expired(&state, now)
            };
            let victim = match pick {
                ManagerPick::Victim(victim) => victim,
                // Все истёкшие заняты: не меняем им срок и не крутимся —
                // короткий retry, запись освободится не раньше чужой работы.
                ManagerPick::AllOccupied => return CACHE_MANAGER_BUSY_RETRY,
                ManagerPick::Empty => break,
            };
            let _ = self.evict_observed(&victim.path, victim.generation).await;
            files = files.saturating_add(1);
            // Бюджет общий на expire + forced; проверка после каждой
            // обработанной записи, поэтому `files=0`/`threshold=0` дают
            // минимум одну запись за итерацию, а не бесконечный цикл.
            if files >= files_limit || started.elapsed() >= threshold {
                return self.manager_sleep;
            }
        }

        // 2. Лимиты. `max_size` проверяем первым; `min_free` — только если
        // лимит размера в норме (как в nginx manager: иначе forced по size).
        let mut reason = ForceReason::None;
        if let Some(max_size) = self.max_size {
            if lock(&self.state).total > max_size {
                reason = ForceReason::MaxSize;
            }
        }
        if reason == ForceReason::None && self.min_free_bytes > 0 {
            match probe(&self.path) {
                // Строгое условие: вытесняем, пока `free <= min_free`.
                Ok(free) if free <= self.min_free_bytes => reason = ForceReason::MinFree,
                Ok(_) => {}
                Err(err) => manager_probe_warn(&self.path, &err),
            }
        }
        if reason == ForceReason::None {
            return self.manager_no_work_wait(now);
        }

        // 3. Forced-фаза: удаляем по одной самой старой LRU-записи,
        // пропуская занятые, и после каждого удаления перепроверяем
        // условие; бюджет общий с expire-фазой.
        let mut first = true;
        loop {
            if !first {
                match reason {
                    ForceReason::None => return self.manager_no_work_wait(now),
                    ForceReason::MaxSize => {
                        let total = lock(&self.state).total;
                        if self.max_size.is_none_or(|max_size| total <= max_size) {
                            // Лимит снят — обычная пауза между итерациями.
                            return self.manager_sleep;
                        }
                    }
                    ForceReason::MinFree => match probe(&self.path) {
                        Ok(free) if free > self.min_free_bytes => {
                            return self.manager_sleep;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            // Fail-open: неизвестное свободное место не повод
                            // продолжать вытеснение по min_free.
                            manager_probe_warn(&self.path, &err);
                            return self.manager_no_work_wait(now);
                        }
                    },
                }
            }
            first = false;

            let pick = {
                let state = lock(&self.state);
                pick_lru(&state)
            };
            let victim = match pick {
                ManagerPick::Victim(victim) => victim,
                // Все записи заняты (writing/deleting) — короткий retry.
                ManagerPick::AllOccupied => return CACHE_MANAGER_BUSY_RETRY,
                // Индекс пуст: если `min_free` всё ещё низкий, спорить не с
                // чем — возвращаемся к обычному периодическому wake (10s),
                // а не spinning-у.
                ManagerPick::Empty => return self.manager_no_work_wait(now),
            };
            let _ = self.evict_observed(&victim.path, victim.generation).await;
            files = files.saturating_add(1);
            if files >= files_limit || started.elapsed() >= threshold {
                return self.manager_sleep;
            }
        }
    }

    /// Фоновая manager-задача зоны: `step` сразу, затем сон на возвращённую
    /// паузу (не больше 10s), прерываемый отменой. `sleep(0)` допустим, но
    /// минимум 1ms/yield, чтобы `*_sleep=0`/`threshold=0` не давали
    /// синхронный busy-loop. По завершении (в том числе по отмене) снимает
    /// `manager_running`, чтобы следующий `serve()` мог поднять manager снова.
    pub(crate) async fn run_manager(self: Arc<Self>, shutdown: CancellationToken) {
        let mut span = crate::trace::start_root("background.task", 0);
        if span.is_recording() {
            span.set_bool("background", true);
            span.set_str("operation", "cache.manager");
        }
        let context = span.context();
        let reason = crate::trace::in_context(context, async move {
            let manager = CacheManager::new(Arc::clone(&self));
            loop {
                if shutdown.is_cancelled() {
                    break;
                }
                let next = manager
                    .step(Instant::now(), |path| {
                        crate::proxy::cache_fs::available_space(path)
                    })
                    .await;
                let wait = next
                    .min(CACHE_MANAGER_MAX_WAIT)
                    .max(Duration::from_millis(1));
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(wait) => {}
                }
            }
            self.finish_manager();
            "shutdown"
        })
        .await;
        annotate_manager_summary(&mut span, reason);
        span.finish_with(if reason == "shutdown" {
            "aborted"
        } else {
            "complete"
        });
    }
}

/// Manager завершается штатно только по отмене serve(); других исходов у
/// долгоживущего task'а нет, поэтому причина статическая и не содержит имён
/// зон/файлов.
fn annotate_manager_summary(span: &mut crate::trace::Span, reason: &'static str) {
    if span.is_recording() {
        span.set_str("reason", reason);
    }
}

#[cfg(test)]
mod manager_span_tests {
    use super::*;

    fn attr<'a>(
        span: &'a crate::trace::SpanData,
        key: &str,
    ) -> Option<&'a crate::trace::AttributeValue> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .map(|attribute| &attribute.value)
    }

    #[test]
    fn manager_background_task_span_has_bounded_attributes_and_aborted_outcome() {
        let (mut span, capture) =
            crate::trace::build_test_root("background.task", 0, None, true, 1_000, 8);
        span.set_bool("background", true);
        span.set_str("operation", "cache.manager");
        annotate_manager_summary(&mut span, "shutdown");
        span.finish_with("aborted");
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
        assert_eq!(
            attr(recorded, "background"),
            Some(&crate::trace::AttributeValue::Bool(true))
        );
        assert_eq!(
            attr(recorded, "operation"),
            Some(&crate::trace::AttributeValue::Str(
                "cache.manager".to_string()
            ))
        );
        assert_eq!(
            attr(recorded, "reason"),
            Some(&crate::trace::AttributeValue::Str("shutdown".to_string()))
        );
    }
}
