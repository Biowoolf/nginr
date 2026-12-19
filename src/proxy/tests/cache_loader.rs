// CACHE-04 L1: фоновый loader, merge-индекс, `expire_at`/`inactive`,
// принятие disk-hit'ов в индекс и жизненный цикл loader-task'а.

fn loader_test_zone(
    root: &std::path::Path,
    levels: Vec<u8>,
    max_size: Option<u64>,
    inactive: Option<Duration>,
    files: usize,
    sleep: Duration,
    threshold: Duration,
) -> Arc<CacheZone> {
    let mut zone = CacheZone::open(
        "loader-test".to_string(),
        1024 * 1024,
        root.to_path_buf(),
        max_size,
        inactive,
        levels,
    );
    Arc::get_mut(&mut zone)
        .expect("свежая зона уникальна")
        .set_loader_policy(files, sleep, threshold);
    zone
}

/// Положить на диск корректный cache-entry в канонический путь зоны, не
/// трогая её индекс (имитация «холодного» каталога / записи другого процесса).
async fn loader_test_write(zone: &CacheZone, key: &str, body: &[u8]) -> PathBuf {
    let payload = cached_payload(body);
    let path = zone.file_path(&cache_hash(key)).expect("канонический путь");
    tokio::fs::create_dir_all(path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&path, payload).await.unwrap();
    path
}

async fn loader_test_drain(loader: &mut CacheLoader<'_>) {
    while let LoaderStep::Paused = loader.step().await {}
}

fn loader_test_snapshot(zone: &CacheZone) -> (usize, u64) {
    let state = lock(&zone.state);
    (state.entries.len(), state.total)
}

#[test]
fn loader_accepts_only_canonical_lowercase_hash_names() {
    let lower = "a".repeat(64);
    let upper = "A".repeat(64);
    assert!(is_canonical_hash_name(&lower));
    assert!(!is_canonical_hash_name(&upper));
    assert!(!is_canonical_hash_name(&lower[..63]));
    assert!(!is_canonical_hash_name(&format!("{lower}g")));
    assert!(!is_canonical_hash_name("temp"));
}

#[test]
fn loader_claim_is_one_shot_for_shared_zone() {
    let dir = tempfile::tempdir().unwrap();
    let zone = loader_test_zone(
        dir.path(),
        vec![1],
        None,
        None,
        10,
        Duration::from_millis(1),
        Duration::from_secs(1),
    );
    // Два location/два клона Config делят Arc<CacheZone>: loader один.
    let alias = Arc::clone(&zone);
    assert!(zone.claim_loader());
    assert!(
        !alias.claim_loader(),
        "второй location/повторный serve не запускает второй loader"
    );
    assert!(zone.loader_started.load(Ordering::Acquire));
    assert!(zone.loader_running.load(Ordering::Acquire));
}

#[tokio::test]
async fn fallback_scan_merges_into_existing_index_instead_of_clearing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1],
        Some(4 * 1024 * 1024),
        None,
        100,
        Duration::from_millis(1),
        Duration::from_secs(1),
    );
    // Зона без loader'а: store инициализирует ready пустым fallback-сканом,
    // затем commit добавляет запись в уже «прогретый» индекс.
    zone.store("stored", &cached_payload(b"stored-body")).await;
    let stored_path = zone.file_path(&cache_hash("stored")).unwrap();
    let stored_generation = zone.entry_generation(&stored_path).unwrap();
    let stored_modified = {
        let stored = lock(&zone.state);
        stored.entries.get(&stored_path).unwrap().modified
    };

    let on_disk = loader_test_write(&zone, "on-disk", b"on-disk-body").await;
    zone.scan_index().await;

    let state = lock(&zone.state);
    assert_eq!(
        state.entries.len(),
        2,
        "скан не очищает существующий индекс"
    );
    assert!(state.entries.contains_key(&stored_path));
    assert!(state.entries.contains_key(&on_disk));
    let stored_entry = state.entries.get(&stored_path).unwrap();
    assert_eq!(stored_entry.generation, stored_generation);
    assert_eq!(stored_entry.modified, stored_modified);
    let expected =
        cached_payload(b"stored-body").len() as u64 + cached_payload(b"on-disk-body").len() as u64;
    assert_eq!(state.total, expected, "total без двойного счёта");
}

#[tokio::test]
async fn loader_imports_nested_tree_in_portions_and_counts_total_once() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1, 2],
        Some(4 * 1024 * 1024),
        Some(Duration::from_secs(60)),
        1,
        Duration::from_millis(1),
        Duration::from_secs(60),
    );
    let bodies: [&[u8]; 3] = [b"first loaded body", b"second body!", b"third"];
    let mut keys = Vec::new();
    let mut payload_total = 0u64;
    for (index, body) in bodies.iter().enumerate() {
        let key = format!("cold-{index}");
        let path = loader_test_write(&zone, &key, body).await;
        assert!(path.starts_with(&root));
        payload_total += cached_payload(body).len() as u64;
        keys.push(key);
    }
    let mut loader = CacheLoader::new(&zone);
    // loader_files=1: после каждого шага ровно одна новая запись, total
    // равен сумме len импортированных (без двойного счёта).
    for expected in 1..=3usize {
        assert_eq!(loader.step().await, LoaderStep::Paused);
        assert_eq!(loader.imported_files, expected as u64);
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), expected);
        let sum: u64 = state.entries.values().map(|file| file.len).sum();
        assert_eq!(state.total, sum);
        assert!(state.entries.len() == expected);
        for file in state.entries.values() {
            assert!(file.expire_at.is_some(), "inactive должен дать дедлайн");
            assert!(file.generation != 0);
        }
    }
    // Последняя порция уже всё обошла: следующий шаг завершает обход.
    assert_eq!(loader.step().await, LoaderStep::Finished);
    assert_eq!(loader.step().await, LoaderStep::Finished);
    let state = lock(&zone.state);
    assert_eq!(state.entries.len(), 3);
    assert_eq!(state.total, payload_total);
    assert_eq!(loader.imported_files, 3);
    assert_eq!(loader.imported_bytes, payload_total);
    // Изменённый порядок `modified`: mtime файла (ключ LRU), не now.
    for key in &keys {
        let path = zone.file_path(&cache_hash(key)).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let entry = state.entries.get(&path).expect("путь импортирован");
        assert_eq!(entry.len, meta.len());
        assert_eq!(entry.modified, meta.modified().unwrap());
    }
}

#[tokio::test]
async fn loader_ignores_and_never_deletes_junk_temp_staging_short_deep_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![2],
        Some(4 * 1024 * 1024),
        Some(Duration::from_secs(60)),
        100,
        Duration::from_millis(1),
        Duration::from_secs(60),
    );
    let keep_a = loader_test_write(&zone, "keep-a", b"keep-a-body").await;
    let keep_b = loader_test_write(&zone, "keep-b", b"keep-b-body-longer").await;
    let mut junk = Vec::new();

    // Чужие файлы в корне и рядом с валидным entry: .tmp/staging, не-hash,
    // hash в верхнем регистре.
    let root_junk = root.join("not-a-cache-entry");
    tokio::fs::write(&root_junk, b"junk").await.unwrap();
    junk.push(root_junk);
    let parent_a = keep_a.parent().unwrap().to_path_buf();
    for name in [
        format!(".{}.1234567890.tmp", "a".repeat(64)),
        format!(".{}.staging.tmp", "b".repeat(64)),
        "not-a-hash".to_string(),
    ] {
        let path = parent_a.join(name);
        tokio::fs::write(&path, b"junk that must stay")
            .await
            .unwrap();
        junk.push(path);
    }
    // На регистронезависимой ФС имя в верхнем регистре — тот же файл, что
    // валидная запись keep-a. Такой мусор кладём в чужой каталог: loader
    // всё равно не должен его импортировать и не должен удалять.
    let upper_name = cache_hash("keep-a").to_uppercase();
    let upper_path = if cfg!(windows) {
        let foreign = root.join("ff");
        tokio::fs::create_dir_all(&foreign).await.unwrap();
        foreign.join(&upper_name)
    } else {
        parent_a.join(&upper_name)
    };
    tokio::fs::write(&upper_path, b"junk that must stay")
        .await
        .unwrap();
    junk.push(upper_path);

    // Каноническое имя, но файл короче 16-байтового заголовка.
    let short_key = "too-short";
    let short_path = zone.file_path(&cache_hash(short_key)).unwrap();
    tokio::fs::create_dir_all(short_path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&short_path, b"short").await.unwrap();
    junk.push(short_path);

    // Каноническое имя, но это каталог, а не обычный файл.
    let dir_entry_path = zone.file_path(&cache_hash("directory-entry")).unwrap();
    tokio::fs::create_dir_all(&dir_entry_path).await.unwrap();
    junk.push(dir_entry_path.clone());

    // `/temp`-каталог с валидным по имени/размеру файлом пропускается.
    let temp_dir = root.join("temp");
    let temp_path = temp_dir.join(cache_hash("inside-temp"));
    tokio::fs::create_dir_all(&temp_dir).await.unwrap();
    tokio::fs::write(&temp_path, cached_payload(b"must not load from temp"))
        .await
        .unwrap();
    junk.push(temp_path);

    // Файл глубже levels.len(): каталог `deeper` не обходится.
    let deep = parent_a.join("deeper").join(cache_hash("too-deep"));
    tokio::fs::create_dir_all(deep.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&deep, cached_payload(b"too deep"))
        .await
        .unwrap();
    junk.push(deep);

    // Симлинк не разыменовывается: ни каталог-ссылка, ни ссылка с
    // каноническим hash-именем не должны дать импорт цели.
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join(cache_hash("outside"));
        tokio::fs::write(&outside_file, cached_payload(b"outside the zone"))
            .await
            .unwrap();
        let link_dir = root.join("linked-dir");
        std::os::unix::fs::symlink(outside.path(), &link_dir).unwrap();
        junk.push(link_dir);
        let link_file = zone.file_path(&cache_hash("symlink-alias")).unwrap();
        tokio::fs::create_dir_all(link_file.parent().unwrap())
            .await
            .unwrap();
        std::os::unix::fs::symlink(&outside_file, &link_file).unwrap();
        junk.push(link_file);
        assert!(outside_file.exists(), "цель симлинка не должна удаляться");
    }

    let mut loader = CacheLoader::new(&zone);
    loader_test_drain(&mut loader).await;

    {
        let state = lock(&zone.state);
        assert_eq!(
            state.entries.len(),
            2,
            "импортированы только 2 валидных файла"
        );
        let mut imported: Vec<PathBuf> = state.entries.keys().cloned().collect();
        imported.sort();
        let mut expected = vec![keep_a.clone(), keep_b.clone()];
        expected.sort();
        assert_eq!(imported, expected);
        assert_eq!(
            state.total,
            cached_payload(b"keep-a-body").len() as u64
                + cached_payload(b"keep-b-body-longer").len() as u64
        );
    }
    for path in junk {
        assert!(
            tokio::fs::symlink_metadata(&path).await.is_ok(),
            "loader не должен удалять {}",
            path.display()
        );
    }
}

#[tokio::test]
async fn loader_merges_new_and_stored_entries_without_overwriting_or_double_count() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1],
        Some(4 * 1024 * 1024),
        None,
        1,
        Duration::from_millis(1),
        Duration::from_secs(60),
    );
    // Как в продакшене: флаг loader'а уже стоит, поэтому store()/lookup()
    // не запускают синхронный fallback-скан.
    assert!(zone.claim_loader());

    // Готовая запись, сохранённая store'ом до начала обхода.
    let saved_payload = cached_payload(b"saved-before-loader");
    zone.store("saved", &saved_payload).await;
    let saved_path = zone.file_path(&cache_hash("saved")).unwrap();
    let saved_generation = zone.entry_generation(&saved_path).expect("store в индексе");
    let saved_modified = lock(&zone.state).entries.get(&saved_path).unwrap().modified;

    // Два «холодных» файла на диске; loader_files=1 => между шагами
    // успевает появиться новая запись (store во время обхода).
    loader_test_write(&zone, "cold-a", b"cold-a").await;
    loader_test_write(&zone, "cold-b", b"cold-b-longer").await;

    let mut loader = CacheLoader::new(&zone);
    assert_eq!(loader.step().await, LoaderStep::Paused);
    let after_first = loader_test_snapshot(&zone);
    assert!(
        after_first.0 >= 1,
        "saved уже в индексе либо импортирована первая cold-запись"
    );

    // Новый файл появляется в середине обхода через store: его commit
    // должен остаться в индексе, а loader не вправе затереть его.
    let late_payload = cached_payload(b"late-stored-during-scan");
    zone.store("late", &late_payload).await;
    let late_path = zone.file_path(&cache_hash("late")).unwrap();
    let late_generation = zone.entry_generation(&late_path).expect("late в индексе");

    loader_test_drain(&mut loader).await;

    let state = lock(&zone.state);
    assert_eq!(state.entries.len(), 4, "saved + cold-a + cold-b + late");
    let total = saved_payload.len() as u64
        + late_payload.len() as u64
        + cached_payload(b"cold-a").len() as u64
        + cached_payload(b"cold-b-longer").len() as u64;
    assert_eq!(state.total, total, "total без двойного счёта");

    let saved = state.entries.get(&saved_path).expect("saved выжил");
    assert_eq!(
        saved.generation, saved_generation,
        "loader не перезаписал saved"
    );
    assert_eq!(saved.modified, saved_modified);
    let late = state.entries.get(&late_path).expect("late выжил");
    assert_eq!(
        late.generation, late_generation,
        "loader не перезаписал late"
    );
    assert_eq!(late.len, late_payload.len() as u64);
}

#[tokio::test]
async fn loader_import_does_not_expire_old_mtime_until_inactive_from_import() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1],
        Some(4 * 1024 * 1024),
        Some(Duration::from_millis(150)),
        10,
        Duration::from_millis(1),
        Duration::from_secs(1),
    );
    let payload = cached_payload(b"old-on-disk");
    let path = zone.file_path(&cache_hash("old")).unwrap();
    tokio::fs::create_dir_all(path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&path, &payload).await.unwrap();
    let old_time = SystemTime::now() - Duration::from_secs(3600);
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .await
        .unwrap();
    file.set_modified(old_time).await.unwrap();
    drop(file);

    assert!(zone.claim_loader());
    let mut loader = CacheLoader::new(&zone);
    loader_test_drain(&mut loader).await;

    {
        let state = lock(&zone.state);
        let entry = state.entries.get(&path).expect("старый файл импортирован");
        assert_eq!(entry.len, payload.len() as u64);
        assert_eq!(entry.modified, old_time, "LRU-ключ — mtime файла");
        let deadline = entry.expire_at.expect("inactive даёт expire_at");
        assert!(
            deadline > Instant::now(),
            "expire_at считается от импорта, а не от mtime"
        );
        assert_eq!(state.total, payload.len() as u64);
    }

    // Сразу после импорта старый по mtime файл ещё доступен.
    let found = zone
        .lookup("old", true)
        .await
        .expect("старый mtime не убивает запись сразу после импорта");
    assert_eq!(found_bytes(&found), b"old-on-disk");

    // Hit обновил дедлайн (now + inactive). После inactive запись
    // удаляется обычным lookup'ом без всякого manager'а.
    tokio::time::sleep(Duration::from_millis(320)).await;
    assert!(
        zone.lookup("old", true).await.is_none(),
        "истёкший по inactive entry не должен отдаваться"
    );
    assert!(
        tokio::fs::symlink_metadata(&path).await.is_err(),
        "истёкший cache-файл должен быть удалён"
    );
    let state = lock(&zone.state);
    assert!(state.entries.is_empty());
    assert_eq!(state.total, 0);
    assert!(state.hot.is_empty());
    assert_eq!(state.hot_bytes, 0);
}

#[tokio::test]
async fn loader_hot_and_disk_hits_refresh_inactive_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1],
        Some(4 * 1024 * 1024),
        Some(Duration::from_millis(500)),
        10,
        Duration::from_millis(1),
        Duration::from_secs(1),
    );
    let path = loader_test_write(&zone, "warm", b"warm-body").await;
    assert!(zone.claim_loader());
    let mut loader = CacheLoader::new(&zone);
    loader_test_drain(&mut loader).await;

    // Import -> disk-hit (gets into hot) -> hot-hit.
    let first = zone
        .lookup("warm", true)
        .await
        .expect("disk hit после импорта");
    assert_eq!(first.source, FoundSource::Disk);
    let before_hit_deadline = lock(&zone.state)
        .entries
        .get(&path)
        .and_then(|file| file.expire_at)
        .expect("deadline");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let hot = zone.lookup("warm", true).await.expect("hot hit");
    assert_eq!(hot.source, FoundSource::Hot);
    let after_hot_deadline = lock(&zone.state)
        .entries
        .get(&path)
        .and_then(|file| file.expire_at)
        .expect("deadline");
    assert!(
        after_hot_deadline > before_hit_deadline,
        "hot-hit должен продлить inactive-дедлайн"
    );
    // 100ms + 250ms < 500ms от последнего hot-hit: запись жива.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let hot_again = zone.lookup("warm", true).await.expect("ещё hot hit");
    assert_eq!(hot_again.source, FoundSource::Hot);
    // Последний hot-hit был только что; после >500ms тишины всё истекает.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert!(zone.lookup("warm", true).await.is_none());
    assert!(tokio::fs::symlink_metadata(&path).await.is_err());
    let state = lock(&zone.state);
    assert!(state.entries.is_empty());
    assert_eq!(state.total, 0);
    assert!(state.hot.is_empty());
    assert_eq!(state.hot_bytes, 0);
}

#[tokio::test]
async fn loader_disk_hit_before_index_is_accepted_into_index_once() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![2],
        Some(4 * 1024 * 1024),
        Some(Duration::from_secs(60)),
        10,
        Duration::from_millis(1),
        Duration::from_secs(1),
    );
    // loader запущен (флаг стоит), но до файла ещё не дошёл.
    assert!(zone.claim_loader());
    let payload = cached_payload(b"hit-before-loader");
    let path = loader_test_write(&zone, "early", b"hit-before-loader").await;
    assert!(lock(&zone.state).entries.is_empty());

    let found = zone
        .lookup("early", true)
        .await
        .expect("lookup не зависит от индекса");
    assert_eq!(found.source, FoundSource::Disk);
    assert_eq!(found_bytes(&found), b"hit-before-loader");
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 1);
        let entry = state.entries.get(&path).expect("hit принят в индекс");
        assert_eq!(entry.len, payload.len() as u64);
        assert_eq!(state.total, payload.len() as u64);
        assert!(entry.expire_at.is_some());
        assert!(entry.generation != 0);
    }

    // Второй lookup идёт уже через hot и не должен задвоить total.
    let second = zone.lookup("early", true).await.expect("hot hit");
    assert_eq!(second.source, FoundSource::Hot);
    {
        let state = lock(&zone.state);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.total, payload.len() as u64);
    }

    // loader, дойдя до того же пути, не перезаписывает запись.
    let generation = zone.entry_generation(&path).unwrap();
    let mut loader = CacheLoader::new(&zone);
    loader_test_drain(&mut loader).await;
    let state = lock(&zone.state);
    assert_eq!(state.entries.len(), 1);
    assert_eq!(state.total, payload.len() as u64);
    assert_eq!(
        state.entries.get(&path).map(|file| file.generation),
        Some(generation),
        "loader не трогает уже существующую запись"
    );
}

#[tokio::test]
async fn loader_disk_hit_after_index_refreshes_generation_and_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1],
        Some(4 * 1024 * 1024),
        Some(Duration::from_secs(60)),
        10,
        Duration::from_millis(1),
        Duration::from_secs(1),
    );
    let path = loader_test_write(&zone, "indexed", b"indexed-body").await;
    assert!(zone.claim_loader());
    let mut loader = CacheLoader::new(&zone);
    loader_test_drain(&mut loader).await;
    let (generation_before, modified_before, deadline_before) = {
        let state = lock(&zone.state);
        let entry = state.entries.get(&path).expect("импортирован");
        (
            entry.generation,
            entry.modified,
            entry.expire_at.expect("deadline"),
        )
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    let found = zone.lookup("indexed", true).await.expect("disk hit");
    assert_eq!(found.source, FoundSource::Disk);
    let state = lock(&zone.state);
    let entry = state.entries.get(&path).unwrap();
    assert_ne!(entry.generation, generation_before);
    assert!(entry.modified > modified_before, "hit обновляет modified");
    assert!(
        entry.expire_at.expect("deadline") > deadline_before,
        "hit обновляет expire_at"
    );
    assert_eq!(state.total, cached_payload(b"indexed-body").len() as u64);
}

#[tokio::test]
async fn loader_cancel_during_long_sleep_joins_promptly() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1],
        Some(4 * 1024 * 1024),
        None,
        1,
        Duration::from_secs(60),
        Duration::from_secs(60),
    );
    loader_test_write(&zone, "one", b"one").await;
    loader_test_write(&zone, "two", b"two").await;
    assert!(zone.claim_loader());

    let stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let task_zone = Arc::clone(&zone);
    let task_stop = stop.clone();
    tasks.spawn(async move { task_zone.run_loader(task_stop).await });

    // loader_files=1: импортирована первая порция, дальше task спит 60s.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if lock(&zone.state).entries.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("первая порция должна импортироваться");

    stop.cancel();
    tokio::time::timeout(Duration::from_secs(2), tasks.join_next())
        .await
        .expect("отмена во сне должна завершить loader быстро")
        .expect("join_next дал Some")
        .expect("loader-task не паниковал");
    assert!(tasks.is_empty());
    assert_eq!(
        lock(&zone.state).entries.len(),
        1,
        "после отмены вторая запись не импортируется"
    );
    assert!(!zone.loader_running.load(Ordering::Acquire));
    assert!(zone.loader_started.load(Ordering::Acquire));
    // Постоянный флаг: повторный serve()/claim больше loader не поднимет.
    assert!(!zone.claim_loader());
}

#[tokio::test]
async fn loader_zero_files_sleep_and_threshold_do_not_hang() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = loader_test_zone(
        &root,
        vec![1],
        Some(4 * 1024 * 1024),
        None,
        0,
        Duration::from_millis(0),
        Duration::from_millis(0),
    );
    for index in 0..4 {
        loader_test_write(&zone, &format!("zero-{index}"), b"zero-body").await;
    }
    assert!(zone.claim_loader());
    let stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let task_zone = Arc::clone(&zone);
    tasks.spawn(async move { task_zone.run_loader(stop).await });
    tokio::time::timeout(Duration::from_secs(5), tasks.join_next())
        .await
        .expect("loader_files=0/sleep=0/threshold=0 не должен зависать")
        .expect("join_next дал Some")
        .expect("loader-task не паниковал");
    let state = lock(&zone.state);
    assert_eq!(state.entries.len(), 4);
    let on_disk: u64 = state
        .entries
        .keys()
        .map(|path| std::fs::metadata(path).unwrap().len())
        .sum();
    assert_eq!(state.total, on_disk);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loader_concurrent_with_lookups_and_stores_keeps_accounting_and_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let max_size = 4 * 1024 * 1024u64;
    let zone = loader_test_zone(
        &root,
        vec![1, 2],
        Some(max_size),
        None,
        1,
        Duration::from_millis(1),
        Duration::from_millis(1),
    );
    let mut cold_keys = Vec::new();
    for index in 0..12 {
        let key = format!("cold-{index}");
        let body = format!("cold body {index}");
        loader_test_write(&zone, &key, body.as_bytes()).await;
        cold_keys.push(key);
    }
    assert!(zone.claim_loader());

    let stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    let loader_zone = Arc::clone(&zone);
    let loader_stop = stop.clone();
    tasks.spawn(async move { loader_zone.run_loader(loader_stop).await });

    let mut readers = Vec::new();
    for reader in 0..4usize {
        let reader_zone = Arc::clone(&zone);
        let keys = cold_keys.clone();
        readers.push(tokio::spawn(async move {
            for round in 0..40usize {
                let index = (round + reader * 7) % keys.len();
                if let Some(found) = reader_zone.lookup(&keys[index], true).await {
                    let expected = format!("cold body {index}");
                    assert_eq!(found_bytes(&found), expected.as_bytes());
                }
                tokio::task::yield_now().await;
            }
        }));
    }
    let mut writers = Vec::new();
    for writer in 0..4usize {
        let writer_zone = Arc::clone(&zone);
        writers.push(tokio::spawn(async move {
            for index in 0..5usize {
                let key = format!("warm-{writer}-{index}");
                let body = format!("warm body {writer}-{index}");
                writer_zone
                    .store(&key, &cached_payload(body.as_bytes()))
                    .await;
                tokio::task::yield_now().await;
            }
        }));
    }

    tokio::time::timeout(Duration::from_secs(15), tasks.join_next())
        .await
        .expect("loader должен завершиться под нагрузкой")
        .expect("join_next дал Some")
        .expect("loader-task не паниковал");
    for reader in readers {
        reader.await.unwrap();
    }
    for writer in writers {
        writer.await.unwrap();
    }

    let state = lock(&zone.state);
    assert_eq!(state.pending, 0);
    let sum: u64 = state.entries.values().map(|file| file.len).sum();
    assert_eq!(state.total, sum, "total == сумме len записей");
    assert!(state.total <= max_size);
    assert_eq!(state.entries.len(), 12 + 4 * 5);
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
