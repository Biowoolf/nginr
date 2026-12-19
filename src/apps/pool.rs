//! Пул idle FastCGI-соединений upstream-блока.
//!
//! Пул живёт в `Group` (один на `upstream { ... }`), поэтому разные
//! upstream-блоки не делят соединения даже при совпадающем адресе. Внутри
//! блока ключ — протокол, адрес peer'а (TCP-адрес или путь Unix-сокета) и
//! эффективные `*_socket_rcvbuf`, `*_socket_sndbuf` и `*_send_lowat`: TLS
//! здесь не используется. Соединение возвращается только после полного
//! `FCGI_END_REQUEST` и только если в сокете не осталось чужих байтов.

use std::io::ErrorKind;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, ReadBuf};

use super::transport::Stream;
use super::{Endpoint, Kind};
use crate::proxy::Group;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub(crate) kind: Kind,
    pub(crate) addr: Endpoint,
    pub(crate) socket_rcvbuf: usize,
    pub(crate) socket_sndbuf: usize,
    pub(crate) send_lowat: usize,
}

#[derive(Debug)]
pub(crate) struct Pooled {
    pub(crate) stream: Stream,
    /// Момент создания TCP-соединения (граница `keepalive_time`).
    pub(crate) created: Instant,
    /// Число начатых запросов (граница `keepalive_requests`).
    pub(crate) requests: u32,
}

#[derive(Debug)]
pub(crate) struct Idle {
    key: Key,
    conn: Pooled,
    /// Момент возврата в idle-пул (граница `keepalive_timeout`).
    pub(crate) since: Instant,
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// В сокете нет ни EOF, ни «чужих» байтов. `WouldBlock` — нормальное idle
/// состояние. Любые прочитанные байты (включая запоздавший stdout/END или
/// ответ на неизвестный запрос) означают, что соединение переиспользовать
/// нельзя: иначе они станут частью ответа следующему клиенту.
fn clean(stream: &mut Stream) -> bool {
    let mut probe = [0u8; 4];
    loop {
        let mut read = ReadBuf::new(&mut probe);
        let mut cx = Context::from_waker(Waker::noop());
        match Pin::new(&mut *stream).poll_read(&mut cx, &mut read) {
            // Нет данных — нормальное idle-состояние (аналог WouldBlock).
            Poll::Pending => return true,
            Poll::Ready(Err(err)) if err.kind() == ErrorKind::Interrupted => continue,
            // Данные (чужие байты) или EOF/ошибка: соединение непригодно.
            Poll::Ready(_) => return false,
        }
    }
}

fn purge_expired(pool: &mut std::collections::VecDeque<Idle>, now: Instant, timeout: Duration) {
    if timeout.is_zero() {
        return;
    }
    pool.retain(|idle| now.saturating_duration_since(idle.since) < timeout);
}

impl Group {
    /// Взять самое старое (реже всего используемое) живое idle-соединение
    /// этого ключа. Просроченные и уже закрытые сервером соединения
    /// отбрасываются; если живых нет — `None`, вызывающий откроет новое.
    pub(super) fn fcgi_acquire(&self, key: Key) -> Option<Pooled> {
        if self.keepalive == 0 {
            return None;
        }
        let mut pool = lock(&self.fcgi_pool);
        let now = Instant::now();
        purge_expired(&mut pool, now, self.keepalive_timeout);
        loop {
            let index = pool.iter().position(|idle| idle.key == key)?;
            let mut idle = pool.remove(index).expect("index came from position");
            if now.saturating_duration_since(idle.conn.created) >= self.keepalive_time
                || idle.conn.requests >= self.keepalive_requests
            {
                continue;
            }
            if clean(&mut idle.conn.stream) {
                return Some(idle.conn);
            }
            // Соединение умерло, пока лежало в пуле (EOF/ошибка/лишние
            // байты). Закрываем его Drop'ом и пробуем следующее.
        }
    }

    /// Вернуть полностью прочитанное соединение в пул. false — соединение не
    /// принято (выключен keepalive, EOF, лишние байты, истёк timeout);
    /// вызывающий в этом случае просто дропает его.
    pub(super) fn fcgi_release(&self, key: Key, mut conn: Pooled) -> bool {
        if self.keepalive == 0 || !clean(&mut conn.stream) {
            return false;
        }
        let now = Instant::now();
        if now.saturating_duration_since(conn.created) >= self.keepalive_time
            || conn.requests >= self.keepalive_requests
        {
            return false;
        }
        let mut pool = lock(&self.fcgi_pool);
        purge_expired(&mut pool, now, self.keepalive_timeout);
        // Вытесняем самые старые idle-соединения: nginx закрывает LRU, а не
        // отвергает новое. Drop TcpStream закрывает сокет.
        while pool.len() >= self.keepalive as usize {
            pool.pop_front();
        }
        pool.push_back(Idle {
            key,
            conn,
            since: now,
        });
        true
    }
}
