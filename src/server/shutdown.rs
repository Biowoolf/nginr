use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use tokio::time::timeout;

pub(super) struct ActiveGuard(Arc<AtomicUsize>);

impl ActiveGuard {
    pub(super) fn enter(active: &Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(active))
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub(super) async fn drain(tasks: &mut JoinSet<()>, grace: Duration) {
    let deadline = Instant::now() + grace;
    loop {
        if tasks.is_empty() {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            tasks.abort_all();
            break;
        }
        let _ = timeout(left, tasks.join_next()).await;
    }
}
