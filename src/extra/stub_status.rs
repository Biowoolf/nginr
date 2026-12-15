//! Текстовый ответ `stub_status` по счётчикам [`Live`].

use std::sync::atomic::Ordering;

use super::Live;

pub fn stub_body(live: &Live) -> String {
    let active = live.active.load(Ordering::SeqCst);
    let accepts = live.accepts.load(Ordering::Relaxed);
    let handled = live.handled.load(Ordering::Relaxed);
    let requests = live.requests.load(Ordering::Relaxed);
    format!(
        "Active connections: {active} \nserver accepts handled requests\n {accepts} {handled} {requests} \nReading: 0 Writing: 0 Waiting: 0 \n"
    )
}
