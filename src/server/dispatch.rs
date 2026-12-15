use std::sync::Arc;

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::extra;

pub(super) fn spawn_stream(
    tasks: &mut JoinSet<()>,
    incoming: crate::stream::Incoming,
    permit: tokio::sync::OwnedSemaphorePermit,
    shutdown: &CancellationToken,
    live: &Arc<extra::Live>,
) {
    live.accepted();
    let active = Arc::clone(&live.active);
    let child_stop = shutdown.clone();
    tasks.spawn(async move {
        let _permit = permit;
        crate::stream::drive(incoming, child_stop, active).await;
    });
}

pub(super) fn spawn_mail(
    tasks: &mut JoinSet<()>,
    incoming: crate::mail::Incoming,
    permit: tokio::sync::OwnedSemaphorePermit,
    shutdown: &CancellationToken,
    live: &Arc<extra::Live>,
) {
    live.accepted();
    let active = Arc::clone(&live.active);
    let child_stop = shutdown.clone();
    tasks.spawn(async move {
        let _permit = permit;
        crate::mail::drive(incoming, child_stop, active).await;
    });
}
