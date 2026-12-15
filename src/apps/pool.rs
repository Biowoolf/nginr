//! Пул idle FastCGI-соединений upstream-блока.
//!
//! Пул живёт в `Group` (один на `upstream { ... }`), поэтому разные
//! upstream-блоки не делят соединения даже при совпадающем адресе. Внутри
//! блока ключ — протокол и адрес peer'а: FastCGI здесь всегда plain TCP, так
//! что TLS-профиля в ключе нет. Соединение возвращается только после полного
//! `FCGI_END_REQUEST` и только если в сокете не осталось чужих байтов.

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;

use super::Kind;
use crate::proxy::Group;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub(crate) kind: Kind,
    pub(crate) addr: SocketAddr,
}

#[derive(Debug)]
pub(crate) struct Idle {
    pub(crate) key: Key,
    pub(crate) stream: TcpStream,
    pub(crate) since: Instant,
}

fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

/// В сокете нет ни EOF, ни «чужих» байтов. `WouldBlock` — нормальное idle
/// состояние. Любые прочитанные байты (включая запоздавший stdout/END или
/// ответ на неизвестный запрос) означают, что соединение переиспользовать
/// нельзя: иначе они станут частью ответа следующему клиенту.
fn clean(stream: &mut TcpStream) -> bool {
    let mut probe = [0u8; 4];
    loop {
        match stream.try_read(&mut probe) {
            Err(err) if err.kind() == ErrorKind::WouldBlock => return true,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            _ => return false,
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
    pub(super) fn fcgi_acquire(&self, key: Key) -> Option<TcpStream> {
        if self.keepalive == 0 {
            return None;
        }
        let mut pool = lock(&self.fcgi_pool);
        let now = Instant::now();
        purge_expired(&mut pool, now, self.keepalive_timeout);
        loop {
            let index = pool.iter().position(|idle| idle.key == key)?;
            let mut idle = pool.remove(index).expect("index came from position");
            if clean(&mut idle.stream) {
                return Some(idle.stream);
            }
            // Соединение умерло, пока лежало в пуле (EOF/ошибка/лишние
            // байты). Закрываем его Drop'ом и пробуем следующее.
        }
    }

    /// Вернуть полностью прочитанное соединение в пул. false — соединение не
    /// принято (выключен keepalive, EOF, лишние байты, истёк timeout);
    /// вызывающий в этом случае просто дропает его.
    pub(super) fn fcgi_release(&self, key: Key, mut stream: TcpStream) -> bool {
        if self.keepalive == 0 || !clean(&mut stream) {
            return false;
        }
        let now = Instant::now();
        let mut pool = lock(&self.fcgi_pool);
        purge_expired(&mut pool, now, self.keepalive_timeout);
        // Вытесняем самые старые idle-соединения: nginx закрывает LRU, а не
        // отвергает новое. Drop TcpStream закрывает сокет.
        while pool.len() >= self.keepalive as usize {
            pool.pop_front();
        }
        pool.push_back(Idle {
            key,
            stream,
            since: now,
        });
        true
    }
}
