#[tokio::test]
async fn hot_tier_serves_after_disk_file_removed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        root,
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(8 * 1024, 21);
    zone.store("hot", &cached_payload(&body)).await;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, body.len() as u64);
    assert_eq!(stats.hot_inserted, 1);
    let path = zone.file_path(&cache_hash("hot")).unwrap();
    tokio::fs::remove_file(&path).await.unwrap();

    let before = zone.stats();
    let found = zone
        .lookup("hot", true)
        .await
        .expect("hot hit после удаления файла");
    assert_eq!(found_bytes(&found), body.as_slice());
    assert_eq!(found.status, 200);
    assert_eq!(
        found
            .headers
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let after = zone.stats();
    assert_eq!(after.hot_hits, before.hot_hits + 1);
    assert_eq!(after.disk_hits, before.disk_hits);
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], body.as_slice());
    assert!(!path.exists());
    let _ = zone.lookup("hot", true).await.expect("hot hit повторно");
    assert_eq!(zone.stats().hot_hits, before.hot_hits + 2);
}

#[tokio::test]
async fn metrics_snapshot_reports_real_cache_stats() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_cache_path {} keys_zone=one:1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{ proxy_cache one; proxy_pass http://127.0.0.1:1; }}\n}}\n}}\n",
            root.display()
        );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    let zone = config.sites[0].locations[0]
        .proxy
        .as_ref()
        .unwrap()
        .cache
        .clone()
        .unwrap();
    let store_before =
        crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheStore);
    let lookup_before =
        crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheLookup);
    let body = large_body(8 * 1024, 21);
    zone.store("hot", &cached_payload(&body)).await;
    let found = zone.lookup("hot", true).await.expect("hot hit");
    assert_eq!(found_bytes(&found), body.as_slice());
    let store_after = crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheStore);
    let lookup_after =
        crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheLookup);
    assert!(
        store_after.count > store_before.count,
        "store: before={store_before:?}, after={store_after:?}"
    );
    assert!(
        lookup_after.count > lookup_before.count,
        "lookup: before={lookup_before:?}, after={lookup_after:?}"
    );
    let stats = zone.stats();
    assert_eq!(stats.hot_inserted, 1);
    assert_eq!(stats.hot_hits, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, body.len() as u64);

    let live = crate::extra::Live::new();
    let json: serde_json::Value =
        serde_json::from_str(&crate::metrics::snapshot_json(&live, &config)).unwrap();
    let caches = json["caches"].as_array().unwrap();
    assert_eq!(caches.len(), 1, "{json}");
    assert_eq!(caches[0]["name"], "one", "{json}");
    let reported = &caches[0]["stats"];
    for (field, expected) in [
        ("hot_hits", stats.hot_hits),
        ("disk_hits", stats.disk_hits),
        ("hot_inserted", stats.hot_inserted),
        ("hot_evicted", stats.hot_evicted),
        ("hot_replaced", stats.hot_replaced),
        ("hot_expired", stats.hot_expired),
        ("hot_bytes", stats.hot_bytes),
        ("hot_entries", stats.hot_entries),
        ("hot_budget", stats.hot_budget),
        ("hot_max_entry", stats.hot_max_entry),
    ] {
        assert_eq!(reported[field].as_u64(), Some(expected), "{field}: {json}");
    }
}

#[tokio::test]
async fn cold_disk_hit_warms_hot_tier() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        256 * 1024,
        root,
        Some(2 * 1024 * 1024),
        None,
        vec![1, 1],
    );
    let body = large_body(CACHE_STREAM_THRESHOLD as usize + 4096, 33);
    let payload = cached_payload(&body);
    let path = zone.file_path(&cache_hash("cold")).unwrap();
    tokio::fs::create_dir_all(path.parent().unwrap())
        .await
        .unwrap();
    tokio::fs::write(&path, &payload).await.unwrap();
    assert_eq!(zone.stats().hot_entries, 0);

    let first = zone.lookup("cold", true).await.expect("cold disk hit");
    assert!(
        matches!(first.body, FoundBody::Bytes(_)),
        "прогрев >64 КиБ читает тело в Bytes"
    );
    assert_eq!(found_bytes(&first), body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 0);
    assert_eq!(stats.hot_inserted, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, body.len() as u64);

    tokio::fs::remove_file(&path).await.unwrap();
    let second = zone.lookup("cold", true).await.expect("warm hot hit");
    assert_eq!(found_bytes(&second), body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 1);
}

#[tokio::test]
async fn hot_tier_lru_eviction_keeps_disk_and_access_protects() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let body_len = 1000usize;
    let zone = CacheZone::open(
        "one".to_string(),
        (2 * body_len) as u64,
        root,
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let body_a = large_body(body_len, 1);
    let body_b = large_body(body_len, 2);
    let body_c = large_body(body_len, 3);
    zone.store("a", &cached_payload(&body_a)).await;
    zone.store("b", &cached_payload(&body_b)).await;
    assert_eq!(zone.stats().hot_entries, 2);
    assert_eq!(zone.stats().hot_bytes, (2 * body_len) as u64);

    // Обращение к "a" делает её новее "b": следующая вставка вытеснит "b".
    let hit_a = zone.lookup("a", true).await.expect("a hot hit");
    assert_eq!(found_bytes(&hit_a), body_a.as_slice());
    assert_eq!(zone.stats().hot_hits, 1);

    zone.store("c", &cached_payload(&body_c)).await;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 2);
    assert_eq!(stats.hot_bytes, (2 * body_len) as u64);
    assert_eq!(stats.hot_evicted, 1);
    assert_eq!(stats.hot_inserted, 3);
    let path_b = zone.file_path(&cache_hash("b")).unwrap();
    assert!(
        tokio::fs::metadata(&path_b).await.is_ok(),
        "hot eviction не удаляет файл с диска"
    );

    let hit_a = zone.lookup("a", true).await.expect("a осталась в RAM");
    assert_eq!(found_bytes(&hit_a), body_a.as_slice());
    assert_eq!(zone.stats().hot_hits, 2);
    assert_eq!(zone.stats().disk_hits, 0);

    let found_b = zone
        .lookup("b", true)
        .await
        .expect("b поднимается с диска после hot eviction");
    assert_eq!(found_bytes(&found_b), body_b.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.hot_hits, 2);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_inserted, 4);
    assert_eq!(stats.hot_evicted, 2);
    assert_eq!(stats.hot_entries, 2);
    assert_eq!(stats.hot_bytes, (2 * body_len) as u64);
    let found_b_again = zone.lookup("b", true).await.expect("b теперь hot");
    assert_eq!(found_bytes(&found_b_again), body_b.as_slice());
    assert_eq!(zone.stats().hot_hits, 3);
    assert_eq!(zone.stats().disk_hits, 1);
}

#[tokio::test]
async fn hot_tier_skips_entries_over_budget_or_entry_limit() {
    let dir = tempfile::tempdir().unwrap();
    let budget_zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        dir.path().join("budget"),
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(256 * 1024, 7);
    budget_zone.store("big", &cached_payload(&body)).await;
    let stats = budget_zone.stats();
    assert_eq!(stats.hot_entries, 0);
    assert_eq!(stats.hot_inserted, 0);
    assert_eq!(stats.hot_bytes, 0);
    let found = budget_zone.lookup("big", true).await.expect("disk hit");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], body.as_slice());
    let stats = budget_zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 0);

    let cap_zone = CacheZone::open(
        "two".to_string(),
        4 * 1024 * 1024,
        dir.path().join("cap"),
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    assert_eq!(cap_zone.stats().hot_max_entry, CACHE_HOT_MAX_ENTRY);
    let huge = large_body(CACHE_HOT_MAX_ENTRY as usize + 1, 9);
    cap_zone.store("huge", &cached_payload(&huge)).await;
    let stats = cap_zone.stats();
    assert_eq!(stats.hot_entries, 0);
    assert_eq!(stats.hot_inserted, 0);
    assert_eq!(stats.hot_max_entry, CACHE_HOT_MAX_ENTRY);
    let found = cap_zone.lookup("huge", true).await.expect("disk hit huge");
    assert!(matches!(found.body, FoundBody::File(_)));
    let got = response_from_cache(found, &Method::GET)
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&got[..], huge.as_slice());
    let stats = cap_zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 0);
}

#[tokio::test]
async fn hot_tier_overwrite_replaces_body_and_freshness() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        root.clone(),
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let old_body: &[u8] = b"old-hot-body";
    zone.store("same", &cached_payload_with(200, u64::MAX, old_body))
        .await;
    let found = zone.lookup("same", true).await.expect("old hot hit");
    assert_eq!(found_bytes(&found), old_body);
    assert!(found.fresh);
    let before = zone.stats();
    assert_eq!(before.hot_entries, 1);

    let new_body: &[u8] = b"new-hot-body-with-another-length";
    zone.store("same", &cached_payload_with(200, 0, new_body))
        .await;
    let after = zone.stats();
    assert_eq!(after.hot_entries, 1);
    assert_eq!(after.hot_bytes, new_body.len() as u64);
    assert_eq!(after.hot_replaced, 1);
    assert_eq!(after.hot_inserted, before.hot_inserted + 1);
    let found = zone.lookup("same", true).await.expect("new hot hit");
    assert_eq!(found_bytes(&found), new_body);
    assert!(!found.fresh, "новый TTL должен заменить старый");
    assert_eq!(zone.stats().hot_hits, before.hot_hits + 1);

    let disk_zone = CacheZone::open(
        "one".to_string(),
        64 * 1024,
        root,
        Some(1024 * 1024),
        None,
        vec![1],
    );
    let from_disk = disk_zone
        .lookup("same", true)
        .await
        .expect("new body on disk");
    assert_eq!(found_bytes(&from_disk), new_body);
    assert!(!from_disk.fresh);
    assert_eq!(disk_zone.stats().disk_hits, 1);
    assert_eq!(disk_zone.stats().hot_inserted, 1);
}

#[tokio::test]
async fn hot_tier_head_returns_empty_body_with_status_and_length() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("cache");
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        root,
        Some(4 * 1024 * 1024),
        None,
        vec![1],
    );
    let body = large_body(128 * 1024, 15);
    zone.store("head", &cached_payload(&body)).await;
    let before = zone.stats();
    assert_eq!(before.hot_entries, 1);
    assert_eq!(before.hot_bytes, body.len() as u64);

    let found = zone.lookup("head", false).await.expect("hot head hit");
    assert_eq!(found.body_len, body.len() as u64);
    match &found.body {
        FoundBody::Bytes(bytes) => assert!(bytes.is_empty()),
        FoundBody::File(_) => panic!("HEAD не должен открывать поток"),
    }
    let response = response_from_cache(found, &Method::HEAD);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        body.len().to_string()
    );
    let got = response.into_body().collect().await.unwrap().to_bytes();
    assert!(got.is_empty());
    let after = zone.stats();
    assert_eq!(after.hot_hits, before.hot_hits + 1);
    assert_eq!(after.disk_hits, 0);
    assert_eq!(after.hot_bytes, before.hot_bytes);
    assert_eq!(after.hot_entries, 1);
}

fn assert_hot_accounting(zone: &CacheZone, budget: u64) {
    let state = lock(&zone.state);
    let sum = state.hot.values().map(|entry| entry.body_len).sum::<u64>();
    assert_eq!(state.hot_bytes, sum, "hot_bytes не равен сумме body_len");
    assert!(
        state.hot_bytes <= budget,
        "hot_bytes {} больше бюджета {budget}",
        state.hot_bytes
    );
}

#[tokio::test]
async fn hot_tier_boundaries_and_header_overhead_count_only_payload() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 4 * 1024 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        budget,
        dir.path().join("cache"),
        Some(16 * 1024 * 1024),
        None,
        vec![1],
    );
    let cases = [
        ("b64", 64 * 1024usize, 1u8),
        ("b64p1", 64 * 1024 + 1, 2),
        ("b1m", 1024 * 1024, 3),
        ("b1mp1", 1024 * 1024 + 1, 4),
    ];
    let mut bodies = Vec::new();
    for (key, len, seed) in cases {
        let body = large_body(len, seed);
        zone.store(key, &cached_payload(&body)).await;
        bodies.push((key, body));
    }
    let expected_hot = (64 * 1024 + (64 * 1024 + 1) + 1024 * 1024) as u64;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 3);
    assert_eq!(stats.hot_inserted, 3);
    assert_eq!(stats.hot_bytes, expected_hot);
    assert_hot_accounting(&zone, budget);

    for (key, body) in &bodies {
        let found = zone.lookup(key, true).await.expect("lookup boundary");
        if body.len() == 1024 * 1024 + 1 {
            assert_eq!(found.source, FoundSource::Disk, "{key}");
            let got = response_from_cache(found, &Method::GET)
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(got.as_ref(), body.as_slice(), "{key}");
        } else {
            assert_eq!(found.source, FoundSource::Hot, "{key}");
            assert!(matches!(found.body, FoundBody::Bytes(_)), "{key}");
            assert_eq!(found_bytes(&found), body.as_slice(), "{key}");
            assert_eq!(found.body_len, body.len() as u64, "{key}");
        }
    }
    let stats = zone.stats();
    assert_eq!(stats.hot_hits, 3);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 3);
    assert_eq!(stats.hot_bytes, expected_hot);

    let header_body = large_body(4096, 77);
    let padding = "h".repeat(32 * 1024);
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&header_body.len().to_string()).unwrap(),
    );
    headers.insert(
        header::HeaderName::from_static("x-padding"),
        HeaderValue::from_str(&padding).unwrap(),
    );
    let encoded = encode_entry(200, u64::MAX, &headers, &header_body).unwrap();
    assert!(encoded.len() >= header_body.len() + padding.len());
    zone.store("header-heavy", &encoded).await;
    let weighted = expected_hot + header_body.len() as u64;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 4);
    assert_eq!(
        stats.hot_bytes, weighted,
        "HeaderMap и заголовки entry не входят в hot_bytes"
    );
    assert_hot_accounting(&zone, budget);
    let found = zone
        .lookup("header-heavy", true)
        .await
        .expect("hot entry с большим заголовком");
    assert_eq!(found.source, FoundSource::Hot);
    assert_eq!(
        found.headers.get("x-padding").unwrap().as_bytes().len(),
        padding.len()
    );
    assert_eq!(found_bytes(&found), header_body.as_slice());
    assert_eq!(zone.stats().hot_bytes, weighted);
}

#[tokio::test]
async fn hot_tier_one_mib_budget_evicts_lru_and_keeps_disk() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 1024 * 1024;
    let zone = CacheZone::open(
        "one".to_string(),
        budget,
        dir.path().join("one"),
        Some(8 * 1024 * 1024),
        None,
        vec![1],
    );
    let a = large_body(budget as usize, 1);
    let b = large_body(budget as usize, 2);
    let c = large_body(budget as usize, 3);
    zone.store("a", &cached_payload(&a)).await;
    assert_eq!(zone.stats().hot_bytes, budget);
    zone.store("b", &cached_payload(&b)).await;
    let stats = zone.stats();
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, budget);
    assert_eq!(stats.hot_inserted, 2);
    assert_eq!(stats.hot_evicted, 1);
    assert_hot_accounting(&zone, budget);

    let b_hit = zone.lookup("b", true).await.expect("b остался в hot");
    assert_eq!(b_hit.source, FoundSource::Hot);
    assert_eq!(found_bytes(&b_hit), b.as_slice());
    let a_disk = zone.lookup("a", true).await.expect("a есть на диске");
    assert_eq!(a_disk.source, FoundSource::Disk);
    assert_eq!(found_bytes(&a_disk), a.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, budget);
    assert_eq!(stats.hot_inserted, 3);
    assert_eq!(stats.hot_evicted, 2);
    assert_hot_accounting(&zone, budget);
    let a_hot = zone.lookup("a", true).await.expect("a прогрет из диска");
    assert_eq!(a_hot.source, FoundSource::Hot);
    assert_eq!(found_bytes(&a_hot), a.as_slice());
    assert_eq!(zone.stats().hot_hits, 2);

    // Два 1-МиБ entry помещаются в 2-МиБ бюджет; обращение защищает
    // запись от вытеснения, а третий entry вытесняет LRU-жертву.
    let lru_budget = 2 * budget;
    let lru = CacheZone::open(
        "lru".to_string(),
        lru_budget,
        dir.path().join("lru"),
        Some(8 * 1024 * 1024),
        None,
        vec![1],
    );
    lru.store("a", &cached_payload(&a)).await;
    lru.store("b", &cached_payload(&b)).await;
    let hit = lru.lookup("a", true).await.expect("a защищена обращением");
    assert_eq!(hit.source, FoundSource::Hot);
    lru.store("c", &cached_payload(&c)).await;
    let stats = lru.stats();
    assert_eq!(stats.hot_entries, 2);
    assert_eq!(stats.hot_bytes, lru_budget);
    assert_eq!(stats.hot_inserted, 3);
    assert_eq!(stats.hot_evicted, 1);
    assert_hot_accounting(&lru, lru_budget);
    let a_hit = lru.lookup("a", true).await.expect("a не вытеснена");
    assert_eq!(a_hit.source, FoundSource::Hot);
    assert_eq!(found_bytes(&a_hit), a.as_slice());
    let c_hit = lru.lookup("c", true).await.expect("c в hot");
    assert_eq!(c_hit.source, FoundSource::Hot);
    assert_eq!(found_bytes(&c_hit), c.as_slice());
    let b_disk = lru.lookup("b", true).await.expect("b вытеснена на диск");
    assert_eq!(b_disk.source, FoundSource::Disk);
    assert_eq!(found_bytes(&b_disk), b.as_slice());
    assert_eq!(lru.stats().hot_hits, 3);
    assert_eq!(lru.stats().disk_hits, 1);
    assert_hot_accounting(&lru, lru_budget);
}

#[tokio::test]
async fn hot_tier_inactive_expiry_then_disk_hit_or_removal() {
    let dir = tempfile::tempdir().unwrap();
    let zone = CacheZone::open(
        "one".to_string(),
        1024 * 1024,
        dir.path().join("cache"),
        Some(8 * 1024 * 1024),
        Some(Duration::from_millis(400)),
        vec![1],
    );
    let expired_body = large_body(4096, 5);
    let touched_body = large_body(4096, 6);
    zone.store("expired", &cached_payload(&expired_body)).await;
    zone.store("touched", &cached_payload(&touched_body)).await;
    assert_eq!(zone.stats().hot_entries, 2);
    assert_eq!(
        zone.stats().hot_bytes,
        (expired_body.len() + touched_body.len()) as u64
    );
    assert_hot_accounting(&zone, 1024 * 1024);

    tokio::time::sleep(Duration::from_millis(250)).await;
    let touched_path = zone.file_path(&cache_hash("touched")).unwrap();
    touch(&touched_path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    let expired_path = zone.file_path(&cache_hash("expired")).unwrap();

    assert!(
        zone.lookup("expired", true).await.is_none(),
        "истёкшая hot-запись и её диск не должны отдаваться"
    );
    let stats = zone.stats();
    assert_eq!(stats.hot_expired, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, touched_body.len() as u64);
    assert_eq!(stats.disk_hits, 0);
    assert!(
        !expired_path.exists(),
        "истёкший disk entry должен быть удалён"
    );
    assert_hot_accounting(&zone, 1024 * 1024);

    let from_disk = zone
        .lookup("touched", true)
        .await
        .expect("после hot-expiry должен быть disk-hit");
    assert_eq!(from_disk.source, FoundSource::Disk);
    assert_eq!(found_bytes(&from_disk), touched_body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.hot_expired, 2);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_entries, 1);
    assert_eq!(stats.hot_bytes, touched_body.len() as u64);
    assert_hot_accounting(&zone, 1024 * 1024);

    tokio::fs::remove_file(&touched_path).await.unwrap();
    let hot_again = zone
        .lookup("touched", true)
        .await
        .expect("disk-hit снова прогрел hot");
    assert_eq!(hot_again.source, FoundSource::Hot);
    assert_eq!(found_bytes(&hot_again), touched_body.as_slice());
    let stats = zone.stats();
    assert_eq!(stats.hot_expired, 2);
    assert_eq!(stats.disk_hits, 1);
    assert_eq!(stats.hot_hits, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hot_tier_concurrent_budget_pressure_keeps_accounting() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 256 * 1024u64;
    let zone = CacheZone::open(
        "one".to_string(),
        budget,
        dir.path().join("cache"),
        Some(4 * 1024 * 1024),
        None,
        vec![1, 1],
    );
    let body_len = 128 * 1024usize;
    let bodies: Vec<Vec<u8>> = (0..4)
        .map(|index| large_body(body_len, 40 + index as u8))
        .collect();
    assert_eq!(
        (bodies.iter().map(Vec::len).sum::<usize>()) as u64,
        2 * budget
    );
    for (index, body) in bodies.iter().enumerate() {
        zone.store(&format!("k{index}"), &cached_payload(body))
            .await;
    }
    assert_eq!(zone.stats().hot_bytes, budget);
    assert_hot_accounting(&zone, budget);

    let mut tasks = Vec::new();
    for reader in 0..4 {
        let zone = Arc::clone(&zone);
        let bodies = bodies.clone();
        tasks.push(tokio::spawn(async move {
            for round in 0..8 {
                for offset in 0..4 {
                    let index = (reader + round + offset) % 4;
                    let key = format!("k{index}");
                    // Во время rename/commit конкурентного store ключ может
                    // отсутствовать; если lookup вернул запись, она обязана
                    // быть целой и принадлежать своему ключу.
                    if let Some(found) = zone.lookup(&key, true).await {
                        assert_eq!(found_bytes(&found), bodies[index].as_slice(), "{key}");
                    }
                    assert_hot_accounting(&zone, 256 * 1024);
                }
            }
        }));
    }
    for writer in 0..2 {
        let zone = Arc::clone(&zone);
        let bodies = bodies.clone();
        tasks.push(tokio::spawn(async move {
            for _ in 0..6 {
                for index in (writer..4).step_by(2) {
                    let key = format!("k{index}");
                    zone.store(&key, &cached_payload(&bodies[index])).await;
                    assert_hot_accounting(&zone, 256 * 1024);
                }
            }
        }));
    }
    tokio::time::timeout(Duration::from_secs(10), async {
        for task in tasks {
            task.await.unwrap();
        }
    })
    .await
    .expect("hot-tier stress завис");

    for (index, body) in bodies.iter().enumerate() {
        let key = format!("k{index}");
        let found = zone.lookup(&key, true).await.expect("финальный lookup");
        assert_eq!(found_bytes(&found), body.as_slice(), "{key}");
    }
    let stats = zone.stats();
    assert_eq!(stats.hot_budget, budget);
    assert!(stats.hot_bytes <= budget);
    assert_eq!(stats.hot_bytes, 2 * body_len as u64);
    assert_eq!(stats.hot_entries, 2);
    assert_hot_accounting(&zone, budget);
    assert_eq!(lock(&zone.state).pending, 0);
}

