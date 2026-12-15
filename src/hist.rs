//! Лёгкая гистограмма длительностей в миллисекундах.
//!
//! Фиксированные корзины, только атомики: на горячем пути нет блокировок,
//! выделений памяти и форматирования. Счётчики и суммы saturating. Снимок
//! неатомарный: поля читаются Relaxed-загрузками по отдельности.
//!
//! Корзины в JSON кумулятивные (`count` = число наблюдений `<= le`), последняя
//! корзина `+Inf` сериализуется как `"le": null`. Перцентили — приближённые:
//! возвращается верхняя граница корзины, куда попал ранг; для корзины `+Inf`
//! возвращается максимум наблюдений (он тоже верхняя граница). Доли
//! миллисекунды отбрасываются. При `count == 0` перцентили — `null`.

use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

/// Верхние границы конечных корзин, мс.
pub(crate) const BUCKET_BOUNDS_MS: [u64; 15] = [
    1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 60000,
];
/// Число конечных корзин.
pub(crate) const FINITE_BUCKETS: usize = BUCKET_BOUNDS_MS.len();
/// Всего корзин: конечные + `+Inf`.
pub(crate) const BUCKET_COUNT: usize = FINITE_BUCKETS + 1;

/// Одна корзина снимка.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct BucketSnapshot {
    /// Верхняя граница (`le`). `None` — корзина `+Inf` (в JSON `null`).
    pub le: Option<u64>,
    /// Кумулятивное число наблюдений `<= le`.
    pub count: u64,
}

/// Снимок гистограммы.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct HistogramSnapshot {
    pub count: u64,
    pub sum_ms: u64,
    pub buckets: Vec<BucketSnapshot>,
    pub p50_ms: Option<u64>,
    pub p95_ms: Option<u64>,
    pub p99_ms: Option<u64>,
}

/// Гистограмма с фиксированными корзинами. `Sync`, инициализируется в `const`.
pub(crate) struct Histogram {
    buckets: [AtomicU64; BUCKET_COUNT],
    count: AtomicU64,
    sum_ms: AtomicU64,
    max_ms: AtomicU64,
}

impl Histogram {
    /// Пустая гистограмма; годится для `static`/`const`.
    pub(crate) const fn new() -> Self {
        Self {
            buckets: [const { AtomicU64::new(0) }; BUCKET_COUNT],
            count: AtomicU64::new(0),
            sum_ms: AtomicU64::new(0),
            max_ms: AtomicU64::new(0),
        }
    }

    /// Учитывает наблюдение в миллисекундах. Без блокировок и аллокаций.
    pub(crate) fn observe_ms(&self, ms: u64) {
        let index = BUCKET_BOUNDS_MS
            .iter()
            .position(|&bound| ms <= bound)
            .unwrap_or(FINITE_BUCKETS);
        saturating_add(&self.buckets[index], 1);
        saturating_add(&self.count, 1);
        saturating_add(&self.sum_ms, ms);
        self.max_ms.fetch_max(ms, Ordering::Relaxed);
    }

    /// Неатомарный снимок: считает кумулятивные корзины и приближённые перцентили.
    pub(crate) fn snapshot(&self) -> HistogramSnapshot {
        let raw: [u64; BUCKET_COUNT] =
            std::array::from_fn(|index| self.buckets[index].load(Ordering::Relaxed));
        let count = self.count.load(Ordering::Relaxed);
        let sum_ms = self.sum_ms.load(Ordering::Relaxed);
        let max_ms = self.max_ms.load(Ordering::Relaxed);
        let mut buckets = Vec::with_capacity(BUCKET_COUNT);
        let mut cumulative = 0u64;
        for index in 0..FINITE_BUCKETS {
            cumulative = cumulative.saturating_add(raw[index]);
            buckets.push(BucketSnapshot {
                le: Some(BUCKET_BOUNDS_MS[index]),
                count: cumulative,
            });
        }
        cumulative = cumulative.saturating_add(raw[FINITE_BUCKETS]);
        buckets.push(BucketSnapshot {
            le: None,
            count: cumulative,
        });
        HistogramSnapshot {
            count,
            sum_ms,
            buckets,
            p50_ms: percentile_upper_bound(&raw, count, max_ms, 50),
            p95_ms: percentile_upper_bound(&raw, count, max_ms, 95),
            p99_ms: percentile_upper_bound(&raw, count, max_ms, 99),
        }
    }
}

/// Saturating-инкремент атомарного счётчика (Relaxed: только диагностика).
fn saturating_add(counter: &AtomicU64, value: u64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        Some(current.saturating_add(value))
    });
}

/// Верхняя граница перцентиля по НЕкумулятивным счётчикам корзин.
///
/// Ранг = ceil(percentile% * count) (>= 1). Идём по корзинам, накапливая
/// счётчики, и возвращаем `le` первой корзины с суммой >= ранга. Для `+Inf`
/// возвращается `max_ms` — максимум наблюдений, тоже верхняя граница.
/// `None` только при `count == 0`.
pub(crate) fn percentile_upper_bound(
    counts: &[u64; BUCKET_COUNT],
    count: u64,
    max_ms: u64,
    percentile: u8,
) -> Option<u64> {
    if count == 0 {
        return None;
    }
    let percentile = u64::from(percentile.clamp(1, 100));
    let rank = u128::from(count)
        .saturating_mul(u128::from(percentile))
        .saturating_add(99)
        / 100;
    let rank = u64::try_from(rank.max(1)).unwrap_or(u64::MAX);
    let mut cumulative = 0u64;
    for (index, value) in counts.iter().enumerate() {
        cumulative = cumulative.saturating_add(*value);
        if cumulative >= rank {
            return Some(if index < FINITE_BUCKETS {
                BUCKET_BOUNDS_MS[index]
            } else {
                max_ms
            });
        }
    }
    // Несогласованный снимок (count обогнал корзины) — безопасный запас.
    Some(max_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_of(values: &[u64]) -> HistogramSnapshot {
        let histogram = Histogram::new();
        for &ms in values {
            histogram.observe_ms(ms);
        }
        histogram.snapshot()
    }

    #[test]
    fn empty_histogram_has_no_percentiles_and_all_zero_buckets() {
        let snapshot = snapshot_of(&[]);
        assert_eq!(snapshot.count, 0);
        assert_eq!(snapshot.sum_ms, 0);
        assert_eq!(snapshot.p50_ms, None);
        assert_eq!(snapshot.p95_ms, None);
        assert_eq!(snapshot.p99_ms, None);
        assert_eq!(snapshot.buckets.len(), BUCKET_COUNT);
        for (index, bucket) in snapshot.buckets.iter().enumerate() {
            assert_eq!(bucket.count, 0);
            assert_eq!(
                bucket.le,
                if index < FINITE_BUCKETS {
                    Some(BUCKET_BOUNDS_MS[index])
                } else {
                    None
                }
            );
        }
        assert_eq!(
            snapshot.buckets.last().unwrap().le,
            None,
            "+Inf сериализуется как le=null"
        );
    }

    #[test]
    fn observe_places_values_in_upper_bound_buckets_cumulatively() {
        // По одному наблюдению на каждую конечную границу и два больше 60 с.
        let mut values: Vec<u64> = BUCKET_BOUNDS_MS.to_vec();
        values.extend([70_000, 90_000]);
        let snapshot = snapshot_of(&values);
        assert_eq!(snapshot.count, 17);
        assert_eq!(snapshot.sum_ms, values.iter().sum::<u64>());
        for (index, bucket) in snapshot.buckets.iter().enumerate().take(FINITE_BUCKETS) {
            // Всё, что <= границы корзины, уже накоплено: значение на границе
            // попадает в свою корзину, а не в предыдущую.
            assert_eq!(bucket.count, index as u64 + 1, "{bucket:?}");
            assert_eq!(bucket.le, Some(BUCKET_BOUNDS_MS[index]));
        }
        let overflow = snapshot.buckets.last().unwrap();
        assert_eq!(overflow.le, None);
        assert_eq!(overflow.count, 17);
        // Ранг p50 = ceil(8.5) = 9 → 9-е наблюдение = 500 мс.
        assert_eq!(snapshot.p50_ms, Some(500));
        // Ранги p95/p99 = 17 → корзина +Inf → верхняя граница max = 90 000.
        assert_eq!(snapshot.p95_ms, Some(90_000));
        assert_eq!(snapshot.p99_ms, Some(90_000));
    }

    #[test]
    fn boundary_values_stay_in_their_own_buckets() {
        let snapshot = snapshot_of(&[0, 1, 2, 60_000, 60_001, u64::MAX]);
        assert_eq!(snapshot.count, 6);
        assert_eq!(snapshot.buckets[0].count, 2, "0 и 1 в le=1");
        assert_eq!(snapshot.buckets[1].count, 3, "2 в le=2");
        assert_eq!(snapshot.buckets[FINITE_BUCKETS - 1].count, 4);
        assert_eq!(snapshot.buckets[FINITE_BUCKETS].count, 6);
        assert_eq!(snapshot.buckets[FINITE_BUCKETS].le, None);
        assert_eq!(snapshot.p50_ms, Some(2));
        // p95/p99 попадают в +Inf — возвращается максимум наблюдений.
        assert_eq!(snapshot.p95_ms, Some(u64::MAX));
        assert_eq!(snapshot.p99_ms, Some(u64::MAX));
        assert_eq!(snapshot.sum_ms, u64::MAX);
    }

    #[test]
    fn percentile_uses_cumulative_counts_and_upper_bounds() {
        let mut counts = [0u64; BUCKET_COUNT];
        // 94 наблюдения в корзине le=10, 5 в le=100, 1 в le=1000.
        counts[3] = 94;
        counts[6] = 5;
        counts[9] = 1;
        assert_eq!(percentile_upper_bound(&counts, 0, 0, 50), None);
        assert_eq!(percentile_upper_bound(&counts, 100, 1000, 50), Some(10));
        // Ранг 95 → 94 + 5 >= 95 → le=100.
        assert_eq!(percentile_upper_bound(&counts, 100, 1000, 95), Some(100));
        // Ранг 99 → le=100; ранг 100 → 100-е наблюдение в le=1000.
        assert_eq!(percentile_upper_bound(&counts, 100, 1000, 99), Some(100));
        assert_eq!(percentile_upper_bound(&counts, 100, 1000, 100), Some(1000));
        // Одно наблюдение: все перцентили — его корзина.
        let mut one = [0u64; BUCKET_COUNT];
        one[4] = 1;
        assert_eq!(percentile_upper_bound(&one, 1, 25, 50), Some(25));
        assert_eq!(percentile_upper_bound(&one, 1, 25, 99), Some(25));
        // +Inf-корзина отдаёт максимум наблюдений.
        let mut overflow = [0u64; BUCKET_COUNT];
        overflow[FINITE_BUCKETS] = 3;
        assert_eq!(
            percentile_upper_bound(&overflow, 3, 123_456, 50),
            Some(123_456)
        );
    }

    #[test]
    fn saturates_instead_of_wrapping() {
        let histogram = Histogram::new();
        histogram.count.store(u64::MAX - 1, Ordering::Relaxed);
        histogram.buckets[0].store(u64::MAX - 1, Ordering::Relaxed);
        histogram.sum_ms.store(u64::MAX - 1, Ordering::Relaxed);
        histogram.observe_ms(1);
        let snapshot = histogram.snapshot();
        assert_eq!(snapshot.count, u64::MAX);
        assert_eq!(snapshot.sum_ms, u64::MAX);
        assert_eq!(snapshot.buckets[0].count, u64::MAX);

        let huge = Histogram::new();
        huge.observe_ms(u64::MAX);
        huge.observe_ms(u64::MAX);
        let snapshot = huge.snapshot();
        assert_eq!(snapshot.count, 2);
        assert_eq!(snapshot.sum_ms, u64::MAX);
        assert_eq!(snapshot.buckets.last().unwrap().count, 2);
        assert_eq!(snapshot.p99_ms, Some(u64::MAX));
    }
}
