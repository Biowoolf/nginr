// CACHE-04 M1: manager runtime — inactive/max_size/min_free-вытеснение,
// LRU-порядок, `writing`/`deleting`, снятие hot-копий, жизненный цикл task'а.
//
// Время и probe инжектируются в `CacheManager::step(now, probe)`: тесты не
// ждут реальный `inactive` и не заполняют диск. Реальные `tokio::fs`-удаления
// идут по tempdir.

fn manager_test_zone(
    root: &std::path::Path,
    max_size: Option<u64>,
    inactive: Option<Duration>,
    min_free: u64,
    files: usize,
    sleep: Duration,
    threshold: Duration,
) -> Arc<CacheZone> {
    let mut zone = CacheZone::open(
        "manager-test".to_string(),
        1024 * 1024,
        root.to_path_buf(),
        max_size,
        inactive,
        vec![1, 2],
    );
    let inner = Arc::get_mut(&mut zone).expect("свежая зона уникальна");
    inner.set_min_free(min_free);
    inner.set_manager_policy(files, sleep, threshold);
    zone
}

/// Положить корректный cache-entry в канонический путь и внести его в индекс
/// с заданными `modified` (LRU-ключ) и `expire_at`, без hot-копии.
async fn manager_test_put(
    zone: &CacheZone,
    key: &str,
    body: &[u8],
    modified: SystemTime,
    expire_at: Option<Instant>,
) -> (PathBuf, u64) {
    let payload = cached_payload(body);
    let len = payload.len() as u64;
    let path = zone.file_path(&cache_hash(key)).expect("канонический путь");
    tokio::fs::create_dir_all(path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&path, &payload).await.unwrap();
    {
        let mut state = lock(&zone.state);
        state.next_generation = state.next_generation.wrapping_add(1);
        let generation = state.next_generation;
        state.total = state.total.saturating_add(len);
        state.entries.insert(
            path.clone(),
            CachedFile {
                len,
                modified,
                generation,
                expire_at,
            },
        );
    }
    (path, len)
}

fn manager_test_base() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

fn manager_test_at(base: SystemTime, offset_ms: u64) -> SystemTime {
    base + Duration::from_millis(offset_ms)
}

#[tokio::test]
async fn manager_expires_inactive_without_new_traffic_and_keeps_fresh() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(7);
    let zone = manager_test_zone(
        &root,
        None,
        Some(Duration::from_secs(60)),
        0,
        100,
        sleep,
        Duration::from_secs(5),
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let (old_path, _) = manager_test_put(
        &zone,
        "old",
        b"old-body",
        base,
        Some(now - Duration::from_millis(1)),
    )
    .await;
    let (fresh_path, fresh_len) = manager_test_put(
        &zone,
        "fresh",
        b"fresh-body",
        manager_test_at(base, 1),
        Some(now + Duration::from_secs(60)),
    )
    .await;

    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert!(
        tokio::fs::symlink_metadata(&old_path).await.is_err(),
        "истёкший файл удаляется manager'ом без нового трафика"
    );
    {
        let state = lock(&zone.state);
        assert!(state.entries.contains_key(&fresh_path));
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.total, fresh_len);
    }
    assert_eq!(
        next, CACHE_MANAGER_MAX_WAIT,
        "до ближайшего expire далеко (60s) => пауза 10s"
    );
}

#[tokio::test]
async fn manager_expire_lru_order_and_manager_files_one() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(7);
    let zone = manager_test_zone(
        &root,
        None,
        Some(Duration::from_secs(60)),
        0,
        1,
        sleep,
        Duration::from_secs(5),
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let (oldest, _) = manager_test_put(
        &zone,
        "oldest",
        b"oldest",
        base,
        Some(now - Duration::from_secs(2)),
    )
    .await;
    let (newer, _) = manager_test_put(
        &zone,
        "newer",
        b"newer-body",
        manager_test_at(base, 1),
        Some(now - Duration::from_secs(1)),
    )
    .await;

    // manager_files=1: одна жертва (самая старая по modified) за итерацию.
    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, sleep, "бюджет исчерпан => manager_sleep");
    assert!(tokio::fs::symlink_metadata(&oldest).await.is_err());
    assert!(tokio::fs::symlink_metadata(&newer).await.is_ok());
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 1);
        assert!(state.entries.contains_key(&newer));
    }

    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, sleep);
    assert!(tokio::fs::symlink_metadata(&newer).await.is_err());
    let state = lock(&zone.state);
    assert!(state.entries.is_empty());
    assert_eq!(state.total, 0);
}

#[tokio::test]
async fn manager_hit_refreshes_inactive_deadline_before_expire() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(3);
    let zone = manager_test_zone(
        &root,
        None,
        Some(Duration::from_millis(50)),
        0,
        100,
        sleep,
        Duration::from_secs(5),
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    zone.store("hit", &cached_payload(b"hit-body")).await;
    let path = zone.file_path(&cache_hash("hit")).unwrap();
    let deadline_before = lock(&zone.state)
        .entries
        .get(&path)
        .and_then(|file| file.expire_at)
        .expect("store ставит expire_at");

    tokio::time::sleep(Duration::from_millis(20)).await;
    // Hot-hit (store положил hot-копию) продлевает inactive-дедлайн.
    let found = zone.lookup("hit", true).await.expect("hot hit");
    assert_eq!(found.source, FoundSource::Hot);
    let deadline_after = lock(&zone.state)
        .entries
        .get(&path)
        .and_then(|file| file.expire_at)
        .expect("hit обновляет expire_at");
    assert!(
        deadline_after > deadline_before,
        "hit должен обновить срок жизни записи"
    );

    // До нового дедлайна запись выживает.
    let next = manager
        .step(deadline_after - Duration::from_millis(1), |_| Ok(u64::MAX))
        .await;
    assert!(lock(&zone.state).entries.contains_key(&path));
    assert!(
        next <= Duration::from_millis(5),
        "до ближайшего expire ~1ms, next={next:?}"
    );

    // В сам дедлайн (`expire_at <= now`) запись удаляется; работы больше нет,
    // поэтому обычный периодический wake (10s).
    let next = manager.step(deadline_after, |_| Ok(u64::MAX)).await;
    assert_eq!(next, CACHE_MANAGER_MAX_WAIT);
    assert!(tokio::fs::symlink_metadata(&path).await.is_err());
    {
        let state = lock(&zone.state);
        assert!(state.entries.is_empty());
        assert_eq!(state.total, 0);
        assert!(state.hot.is_empty());
        assert_eq!(state.hot_bytes, 0);
    }
    assert!(zone.lookup("hit", true).await.is_none(), "lookup — MISS");
}

#[tokio::test]
async fn manager_max_size_evicts_lru_until_total_within_limit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(9);
    let len_a = cached_payload(b"max-size-a").len() as u64;
    let len_b = cached_payload(b"max-size-b-longer").len() as u64;
    let len_c = cached_payload(b"max-size-c").len() as u64;
    let total = len_a + len_b + len_c;
    // Нужно удалить ровно одну самую старую запись.
    let max_size = total - len_a;
    let zone = manager_test_zone(
        &root,
        Some(max_size),
        None,
        0,
        100,
        sleep,
        Duration::from_secs(5),
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let (oldest, _) = manager_test_put(&zone, "a-oldest", b"max-size-a", base, None).await;
    let (middle, _) = manager_test_put(
        &zone,
        "b-middle",
        b"max-size-b-longer",
        manager_test_at(base, 1),
        None,
    )
    .await;
    let (newest, _) = manager_test_put(
        &zone,
        "c-newest",
        b"max-size-c",
        manager_test_at(base, 2),
        None,
    )
    .await;
    assert_eq!(lock(&zone.state).total, total);

    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, sleep, "после снятия max_size — manager_sleep");
    assert!(tokio::fs::symlink_metadata(&oldest).await.is_err());
    assert!(tokio::fs::symlink_metadata(&middle).await.is_ok());
    assert!(tokio::fs::symlink_metadata(&newest).await.is_ok());
    {
        let state = lock(&zone.state);
        assert_eq!(state.total, max_size);
        assert_eq!(state.entries.len(), 2);
        assert!(!state.entries.contains_key(&oldest));
    }

    // total == max_size — условие `total > max_size` не нарушено: больше
    // ничего не вытесняется, обычный периодический wake (10s).
    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, CACHE_MANAGER_MAX_WAIT);
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 2);
        assert!(state.entries.contains_key(&middle));
        assert!(state.entries.contains_key(&newest));
    }
}

#[tokio::test]
async fn manager_min_free_probe_evicts_lru_until_free_above_min_free() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(9);
    let zone = manager_test_zone(&root, None, None, 1000, 100, sleep, Duration::from_secs(5));
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let (oldest, _) = manager_test_put(&zone, "min-oldest", b"min-body-1", base, None).await;
    let (middle, _) = manager_test_put(
        &zone,
        "min-middle",
        b"min-body-2",
        manager_test_at(base, 1),
        None,
    )
    .await;
    let (newest, _) = manager_test_put(
        &zone,
        "min-newest",
        b"min-body-3",
        manager_test_at(base, 2),
        None,
    )
    .await;

    // 1000 == min_free (строгое `free > min_free` не выполнено) => вытесняем;
    // 900 <= 1000 => ещё одну; 1001 > 1000 => стоп.
    let mut probes: std::collections::VecDeque<std::io::Result<u64>> =
        std::collections::VecDeque::from([Ok(1000u64), Ok(900u64), Ok(1001u64)]);
    let mut calls = 0usize;
    let next = manager
        .step(now, |path| {
            assert_eq!(path, root.as_path());
            calls += 1;
            probes.pop_front().expect("лишний вызов probe")
        })
        .await;
    assert_eq!(
        calls, 3,
        "probe один раз на проверку и после каждого удаления"
    );
    assert_eq!(next, sleep);
    assert!(tokio::fs::symlink_metadata(&oldest).await.is_err());
    assert!(tokio::fs::symlink_metadata(&middle).await.is_err());
    assert!(tokio::fs::symlink_metadata(&newest).await.is_ok());
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 1);
        assert!(state.entries.contains_key(&newest));
    }
}

#[tokio::test]
async fn manager_min_free_probe_error_is_fail_open() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(5);
    let zone = manager_test_zone(&root, None, None, 1000, 100, sleep, Duration::from_secs(5));
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let (first, _) = manager_test_put(&zone, "err-first", b"err-body-1", base, None).await;
    let (second, _) = manager_test_put(
        &zone,
        "err-second",
        b"err-body-2",
        manager_test_at(base, 1),
        None,
    )
    .await;
    let total = lock(&zone.state).total;

    let next = manager
        .step(now, |_| Err(std::io::Error::other("probe недоступен")))
        .await;
    {
        let state = lock(&zone.state);
        assert_eq!(
            state.entries.len(),
            2,
            "Err probe не должен приводить к вытеснению (fail-open)"
        );
        assert_eq!(state.total, total);
        assert!(state.entries.contains_key(&first));
        assert!(state.entries.contains_key(&second));
        assert!(state.entries.contains_key(&first));
    }
    assert_eq!(next, CACHE_MANAGER_MAX_WAIT);
    assert!(tokio::fs::symlink_metadata(&first).await.is_ok());
    assert!(tokio::fs::symlink_metadata(&second).await.is_ok());
}

#[tokio::test]
async fn manager_forced_budget_manager_files_one_and_threshold_zero() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(4);
    let len_a = cached_payload(b"forced-a").len() as u64;
    let len_b = cached_payload(b"forced-b").len() as u64;
    let len_c = cached_payload(b"forced-c").len() as u64;
    let total = len_a + len_b + len_c;
    let zone = manager_test_zone(
        &root,
        Some(total - len_a - len_b),
        None,
        0,
        1,
        sleep,
        Duration::from_secs(5),
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let (oldest, _) = manager_test_put(&zone, "forced-a", b"forced-a", base, None).await;
    let (middle, _) = manager_test_put(
        &zone,
        "forced-b",
        b"forced-b",
        manager_test_at(base, 1),
        None,
    )
    .await;
    let (newest, _) = manager_test_put(
        &zone,
        "forced-c",
        b"forced-c",
        manager_test_at(base, 2),
        None,
    )
    .await;

    // manager_files=1: одна жертва за итерацию, затем manager_sleep.
    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, sleep);
    assert!(tokio::fs::symlink_metadata(&oldest).await.is_err());
    assert!(tokio::fs::symlink_metadata(&middle).await.is_ok());
    assert!(tokio::fs::symlink_metadata(&newest).await.is_ok());
    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, sleep);
    assert!(tokio::fs::symlink_metadata(&middle).await.is_err());
    assert!(tokio::fs::symlink_metadata(&newest).await.is_ok());

    // manager_threshold=0: несмотря на threshold, минимум одна запись
    // обрабатывается, после чего возвращается manager_sleep (не spin).
    let dir2 = tempfile::tempdir().unwrap();
    let root2 = dir2.path().join("cache");
    let zero_zone = manager_test_zone(
        &root2,
        Some(total - len_a - len_b),
        None,
        0,
        100,
        sleep,
        Duration::ZERO,
    );
    let zero_manager = CacheManager::new(Arc::clone(&zero_zone));
    let (z_oldest, _) = manager_test_put(&zero_zone, "zero-a", b"forced-a", base, None).await;
    let (z_middle, _) = manager_test_put(
        &zero_zone,
        "zero-b",
        b"forced-b",
        manager_test_at(base, 1),
        None,
    )
    .await;
    let (z_newest, _) = manager_test_put(
        &zero_zone,
        "zero-c",
        b"forced-c",
        manager_test_at(base, 2),
        None,
    )
    .await;
    let next = zero_manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, sleep);
    assert!(tokio::fs::symlink_metadata(&z_oldest).await.is_err());
    assert!(tokio::fs::symlink_metadata(&z_middle).await.is_ok());
    assert!(tokio::fs::symlink_metadata(&z_newest).await.is_ok());
}

#[tokio::test]
async fn manager_skips_writing_and_deleting_paths_without_changing_deadlines() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(2);
    let zone = manager_test_zone(
        &root,
        None,
        Some(Duration::from_secs(60)),
        0,
        100,
        sleep,
        Duration::from_secs(5),
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let expired = now - Duration::from_secs(1);
    let (a_path, _) =
        manager_test_put(&zone, "occupied-a", b"occupied-a", base, Some(expired)).await;
    let (b_path, _) = manager_test_put(
        &zone,
        "occupied-b",
        b"occupied-b",
        manager_test_at(base, 1),
        Some(expired),
    )
    .await;
    let (c_path, _) = manager_test_put(
        &zone,
        "occupied-c",
        b"occupied-c",
        manager_test_at(base, 2),
        Some(now + Duration::from_secs(60)),
    )
    .await;
    let a_deadline = lock(&zone.state)
        .entries
        .get(&a_path)
        .and_then(|file| file.expire_at)
        .expect("deadline a");
    let b_deadline = lock(&zone.state)
        .entries
        .get(&b_path)
        .and_then(|file| file.expire_at)
        .expect("deadline b");

    // A занята записью (StoreTicket), B — удалением manager'а.
    {
        let mut state = lock(&zone.state);
        state.writing.insert(a_path.clone(), 1);
        state.deleting.insert(b_path.clone());
    }
    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(
        next, CACHE_MANAGER_BUSY_RETRY,
        "все истёкшие заняты => короткий retry, без spin"
    );
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 3);
        assert_eq!(
            state.entries.get(&a_path).and_then(|file| file.expire_at),
            Some(a_deadline),
            "занятой записи срок не меняется"
        );
        assert_eq!(
            state.entries.get(&b_path).and_then(|file| file.expire_at),
            Some(b_deadline)
        );
    }

    // Освободили A: она (незанятая истёкшая) удаляется, B пропускается.
    lock(&zone.state).writing.remove(&a_path);
    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, CACHE_MANAGER_BUSY_RETRY);
    assert!(tokio::fs::symlink_metadata(&a_path).await.is_err());
    {
        let state = lock(&zone.state);
        assert!(state.entries.contains_key(&b_path));
        assert!(state.entries.contains_key(&c_path));
        assert_eq!(
            state.entries.get(&b_path).and_then(|file| file.expire_at),
            Some(b_deadline),
            "deleting-запись пропущена без изменения срока"
        );
    }

    // Освободили B: удаляется, C (не истёкшая) выживает.
    lock(&zone.state).deleting.remove(&b_path);
    let next = manager.step(now, |_| Ok(u64::MAX)).await;
    assert_eq!(next, CACHE_MANAGER_MAX_WAIT);
    assert!(tokio::fs::symlink_metadata(&b_path).await.is_err());
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 1);
        assert!(state.entries.contains_key(&c_path));
    }
}

#[tokio::test]
async fn manager_expire_removes_hot_copy_and_lookup_is_miss() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(2);
    let zone = manager_test_zone(
        &root,
        None,
        Some(Duration::from_secs(60)),
        0,
        100,
        sleep,
        Duration::from_secs(5),
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    let payload = cached_payload(b"hot-copy-body");
    zone.store("hot-copy", &payload).await;
    let path = zone.file_path(&cache_hash("hot-copy")).unwrap();
    {
        let state = lock(&zone.state);
        assert!(state.entries.contains_key(&path));
        assert!(
            state.hot.contains_key(&path),
            "store с declared>0 кладёт hot-копию"
        );
        assert!(state.hot_bytes > 0);
    }

    // Сделали запись истёкшей; hot-копия ещё лежит в RAM.
    lock(&zone.state).entries.get_mut(&path).unwrap().expire_at =
        Some(Instant::now() - Duration::from_millis(1));
    let next = manager.step(Instant::now(), |_| Ok(u64::MAX)).await;
    assert_eq!(next, CACHE_MANAGER_MAX_WAIT);
    assert!(tokio::fs::symlink_metadata(&path).await.is_err());
    {
        let state = lock(&zone.state);
        assert!(state.entries.is_empty(), "запись снята с индекса");
        assert_eq!(state.total, 0);
        assert!(state.hot.is_empty(), "hot-копия снята под тем же мьютексом");
        assert_eq!(state.hot_bytes, 0);
        assert!(state.writing.is_empty());
        assert!(state.deleting.is_empty());
    }
    assert!(
        zone.lookup("hot-copy", true).await.is_none(),
        "после вытеснения lookup — MISS, RAM не отдаёт удалённый файл"
    );
}

#[tokio::test]
async fn manager_store_waits_for_deleting_before_publish() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let sleep = Duration::from_millis(2);
    let zone = manager_test_zone(
        &root,
        Some(4 * 1024 * 1024),
        Some(Duration::from_secs(60)),
        0,
        100,
        sleep,
        Duration::from_secs(5),
    );
    // Как в проде: loader уже «запущен», запросный путь не сканирует диск.
    assert!(zone.claim_loader());
    let key = "publish-waits";
    let path = zone.file_path(&cache_hash(key)).unwrap();
    lock(&zone.state).deleting.insert(path.clone());

    let payload = Bytes::from(cached_payload(b"published-after-delete"));
    let store_zone = Arc::clone(&zone);
    let handle = tokio::spawn(async move {
        store_zone.store_encoded(key, payload).await;
    });

    // Дождались reserve_store: путь в `writing` и есть pending.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let reserved = {
                let state = lock(&zone.state);
                state.writing.contains_key(&path) && state.pending > 0
            };
            if reserved {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("store должен зарезервировать место");
    assert!(
        !handle.is_finished(),
        "пока путь в deleting, store не должен публиковать файл"
    );
    assert!(tokio::fs::symlink_metadata(&path).await.is_err());

    // Сняли deleting и разбудили ожидающих (как это делает evict_observed).
    lock(&zone.state).deleting.remove(&path);
    zone.notify_lock_change();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("store должен завершиться после снятия deleting")
        .expect("store-task не паниковал");

    assert!(tokio::fs::symlink_metadata(&path).await.is_ok());
    let found = zone.lookup(key, true).await.expect("запись опубликована");
    assert_eq!(found_bytes(&found), b"published-after-delete");
    {
        let state = lock(&zone.state);
        assert!(state.deleting.is_empty());
        assert!(state.writing.is_empty());
        assert_eq!(state.pending, 0);
        assert!(state.entries.contains_key(&path));
    }
}

#[tokio::test]
async fn loader_import_skips_paths_occupied_by_store_or_manager() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = manager_test_zone(
        &root,
        Some(4 * 1024 * 1024),
        Some(Duration::from_secs(60)),
        0,
        100,
        Duration::from_millis(2),
        Duration::from_secs(5),
    );
    // Файлы на диске, но ещё не в индексе (как при холодном обходе).
    let writing_path = loader_test_write(&zone, "occ-writing", b"occ-writing").await;
    let deleting_path = loader_test_write(&zone, "occ-deleting", b"occ-deleting").await;
    {
        let mut state = lock(&zone.state);
        state.writing.insert(writing_path.clone(), 1);
        state.deleting.insert(deleting_path.clone());
    }

    let mut loader = CacheLoader::new(&zone);
    while let LoaderStep::Paused = loader.step().await {}
    assert_eq!(
        loader.imported_files, 0,
        "занятые пути не импортируются из обхода"
    );
    {
        let state = lock(&zone.state);
        assert!(state.entries.is_empty());
        assert_eq!(state.total, 0);
    }

    // Store завершился/manager снял deleting: теперь оба файла импортируются.
    {
        let mut state = lock(&zone.state);
        state.writing.remove(&writing_path);
        state.deleting.remove(&deleting_path);
    }
    let mut loader = CacheLoader::new(&zone);
    while let LoaderStep::Paused = loader.step().await {}
    assert_eq!(loader.imported_files, 2);
    let state = lock(&zone.state);
    assert_eq!(state.entries.len(), 2);
    assert!(state.entries.contains_key(&writing_path));
    assert!(state.entries.contains_key(&deleting_path));
    let sum: u64 = state.entries.values().map(|file| file.len).sum();
    assert_eq!(state.total, sum);
}

#[tokio::test]
async fn manager_claim_is_single_and_cancel_joins_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = manager_test_zone(
        &root,
        None,
        None,
        0,
        100,
        Duration::from_millis(50),
        Duration::from_millis(200),
    );
    // Два location/клона Config делят Arc: manager один.
    assert!(zone.claim_manager());
    assert!(!zone.claim_manager(), "второй claim обязан вернуть false");

    let stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let task_zone = Arc::clone(&zone);
    let task_stop = stop.clone();
    tasks.spawn(async move { task_zone.run_manager(task_stop).await });
    // Пустой индекс: step возвращает 10s, task засыпает; даём дойти до sleep.
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), tasks.join_next())
        .await
        .expect("отмена во сне должна завершить manager быстро")
        .expect("join_next дал Some")
        .expect("manager-task не паниковал");
    assert!(tasks.is_empty());
    assert!(!zone.manager_running.load(Ordering::Acquire));
    // После завершения task'а (как после shutdown serve) следующий serve
    // может снова поднять manager для того же Arc.
    assert!(zone.claim_manager());
}

#[tokio::test]
async fn manager_zero_files_sleep_threshold_do_not_hang_or_spin() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = manager_test_zone(
        &root,
        None,
        Some(Duration::from_secs(60)),
        0,
        0,
        Duration::ZERO,
        Duration::ZERO,
    );
    let manager = CacheManager::new(Arc::clone(&zone));
    let now = Instant::now();
    let base = manager_test_base();
    let expired = now - Duration::from_secs(1);
    let mut paths = Vec::new();
    for index in 0..4usize {
        let key = format!("zero-{index}");
        let body = format!("zero-body-{index}");
        let (path, _) = manager_test_put(
            &zone,
            &key,
            body.as_bytes(),
            manager_test_at(base, index as u64),
            Some(expired),
        )
        .await;
        paths.push(path);
    }

    // files=0/sleep=0/threshold=0: ровно одна запись за вызов, возврат
    // manager_sleep=0, без бесконечного цикла внутри step.
    let next = tokio::time::timeout(Duration::from_secs(5), manager.step(now, |_| Ok(u64::MAX)))
        .await
        .expect("step(0,0,0) не должен зависать");
    assert_eq!(next, Duration::ZERO);
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 3);
        assert!(!state.entries.contains_key(&paths[0]));
        assert!(state.entries.contains_key(&paths[1]));
    }

    // Production-loop с нулевыми настройками тоже не висит: он делает
    // минимум 1ms паузы (не busy-loop) и удаляет оставшиеся истёкшие записи;
    // после опустошения индекса засыпает на 10s, отмена будит promptly.
    assert!(zone.claim_manager());
    let stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let task_zone = Arc::clone(&zone);
    let task_stop = stop.clone();
    tasks.spawn(async move { task_zone.run_manager(task_stop).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if lock(&zone.state).entries.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("manager должен удалить оставшиеся истёкшие записи");
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), tasks.join_next())
        .await
        .expect("отмена manager'а должна завершить task быстро")
        .expect("join_next дал Some")
        .expect("manager-task не паниковал");
    for path in &paths {
        assert!(tokio::fs::symlink_metadata(path).await.is_err());
    }
    let state = lock(&zone.state);
    assert!(state.entries.is_empty());
    assert_eq!(state.total, 0);
    assert!(state.hot.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manager_concurrent_with_stores_keeps_accounting_and_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max_size = 4096u64;
    let zone = manager_test_zone(
        &root,
        Some(max_size),
        Some(Duration::from_millis(20)),
        0,
        2,
        Duration::from_millis(1),
        Duration::from_millis(1),
    );
    // Как в проде: loader «запущен» (тут его нет), store не сканирует диск.
    assert!(zone.claim_loader());
    assert!(zone.claim_manager());
    let stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let manager_zone = Arc::clone(&zone);
    let manager_stop = stop.clone();
    tasks.spawn(async move { manager_zone.run_manager(manager_stop).await });

    let mut writers = Vec::new();
    for writer in 0..4usize {
        let writer_zone = Arc::clone(&zone);
        writers.push(tokio::spawn(async move {
            for index in 0..20usize {
                let key = format!("m-{writer}-{index}");
                let body = format!("manager concurrent body {writer}-{index}");
                writer_zone
                    .store(&key, &cached_payload(body.as_bytes()))
                    .await;
                tokio::task::yield_now().await;
            }
        }));
    }
    let mut readers = Vec::new();
    for reader in 0..3usize {
        let reader_zone = Arc::clone(&zone);
        readers.push(tokio::spawn(async move {
            for round in 0..60usize {
                let key = format!("m-{}-{}", round % 4, (round * 7 + reader) % 20);
                let _ = reader_zone.lookup(&key, true).await;
                tokio::task::yield_now().await;
            }
        }));
    }
    for writer in writers {
        tokio::time::timeout(Duration::from_secs(15), writer)
            .await
            .expect("writer не должен зависнуть")
            .expect("writer не паниковал");
    }
    for reader in readers {
        tokio::time::timeout(Duration::from_secs(15), reader)
            .await
            .expect("reader не должен зависнуть")
            .expect("reader не паниковал");
    }

    // Даём manager'у вытеснить по inactive (20ms) и завершаем его отменой.
    tokio::time::sleep(Duration::from_millis(80)).await;
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), tasks.join_next())
        .await
        .expect("manager должен завершиться по отмене")
        .expect("join_next дал Some")
        .expect("manager-task не паниковал");
    assert!(tasks.is_empty());
    assert!(!zone.manager_running.load(Ordering::Acquire));

    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    assert!(state.writing.is_empty());
    assert!(state.deleting.is_empty());
    let sum: u64 = state.entries.values().map(|file| file.len).sum();
    assert_eq!(state.total, sum, "total == сумме len записей");
    assert!(
        state.total <= max_size,
        "total не должен превышать max_size"
    );
    let files = files_under(&root);
    assert_eq!(
        state.entries.len(),
        files.len(),
        "индекс и диск не должны разойтись: {:?}",
        files
            .iter()
            .filter(|path| !state.entries.contains_key(*path))
            .collect::<Vec<_>>()
    );
    for (path, file) in &state.entries {
        let meta = std::fs::metadata(path)
            .unwrap_or_else(|err| panic!("нет файла {}: {err}", path.display()));
        assert_eq!(
            meta.len(),
            file.len,
            "len в индексе должен совпадать с диском"
        );
        assert!(path.starts_with(&root));
    }
}
