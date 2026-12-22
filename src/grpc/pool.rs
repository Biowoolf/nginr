//! Пул HTTP/2-соединений gRPC-апстрима: аренда, поколения, TTL и счётчики.

use super::*;

/// Сколько простаивающее соединение можно выдать повторно. Уборка ленивая:
/// просроченная запись удаляется при следующем обращении к тому же адресу.
/// Отсчёт идёт от последней выдачи: момент завершения потока пул не видит.
pub(super) const POOL_IDLE_TTL: Duration = Duration::from_secs(60);

pub(super) struct PooledConn {
    sender: hyper::client::conn::http2::SendRequest<ReqBody>,
    /// Момент последней выдачи. TTL считается от него: долгий поток после
    /// завершения может выглядеть просроченным, и следующее обращение откроет
    /// новое соединение. На корректность это не влияет, только на лишний connect.
    last_used: Instant,
    generation: u64,
}

/// Выданный запросу канал вместе с поколением соединения. `evict` по этому
/// поколению снимает только своё соединение, даже если пул уже открыл следующее.
pub(super) struct Lease {
    pub(super) sender: hyper::client::conn::http2::SendRequest<ReqBody>,
    pub(super) generation: u64,
    pub(super) reused: bool,
}

#[derive(Clone, Copy)]
pub(super) struct SenderError {
    pub(super) fail: Fail,
    pub(super) kind: &'static str,
}

pub(super) struct AddrPool {
    /// Сериализует холодный connect к одному адресу, не блокируя другие адреса.
    gate: tokio::sync::Mutex<()>,
    idle: Mutex<Vec<PooledConn>>,
    /// Номер следующего соединения этого адреса. Каждое новое подключение +1.
    next_generation: AtomicU64,
}

/// Снимок внутренних счётчиков пула: только диагностика и тесты.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct PoolSnapshot {
    /// Успешно установленные новые соединения.
    pub opens: u64,
    /// Выдачи уже готового idle-соединения.
    pub reuses: u64,
    /// Снятые из пула записи: evict по ошибке, TTL и уже закрытые соединения.
    pub evictions: u64,
    /// evict по поколению, которого в пуле уже нет (поздний или повторный).
    pub evicted_stale: u64,
    /// Подмножество evictions: снято из-за POOL_IDLE_TTL.
    pub idle_expired: u64,
    /// Подмножество evictions: sender закрыт/не готов (например, после GOAWAY).
    pub idle_closed: u64,
    /// Вызовы try_one, включая повторы по адресам.
    pub attempts_total: u64,
    /// Выбран следующий адрес после неудачи.
    pub retries_total: u64,
    /// connect() нового соединения вернул Fail::Error.
    pub connect_failures: u64,
    /// connect() нового соединения вернул Fail::Timeout.
    pub connect_timeouts: u64,
    /// Ошибка send_request до заголовков ответа (кроме клиентского Limit).
    pub send_failures: u64,
    /// Таймаут send_request до заголовков ответа.
    pub send_timeouts: u64,
    /// send_request вернул ответ: заголовки апстрима получены.
    pub responses_total: u64,
    /// Суммарное время connect() нового соединения (успех и неуспех), µs.
    pub connect_micros_total: u64,
    /// Число вызовов connect() нового соединения (успех и неуспех).
    pub connect_count: u64,
    /// Суммарное время send_request до заголовков (успешные ответы), µs.
    pub headers_micros_total: u64,
    /// Число полученных ответов с заголовками (равно responses_total).
    pub headers_count: u64,
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct PoolKey {
    addr: SocketAddr,
    /// Действующее имя проверки TLS: `grpc_ssl_name` (раскрывается на запрос)
    /// или имя по умолчанию из `grpc_pass`.
    name: Option<String>,
}

impl PoolKey {
    pub(super) fn of(grpc: &Grpc, addr: SocketAddr) -> Self {
        Self {
            addr,
            name: grpc.tls.as_ref().map(|tls| tls_name_text(tls, addr)),
        }
    }
}

/// Пул HTTP/2-соединений одного gRPC-локации. Ключ — адрес пира и имя проверки TLS.
pub(super) struct GrpcPool {
    slots: Mutex<HashMap<PoolKey, Arc<AddrPool>>>,
    opens: AtomicU64,
    reuses: AtomicU64,
    evictions: AtomicU64,
    evicted_stale: AtomicU64,
    idle_expired: AtomicU64,
    idle_closed: AtomicU64,
    pub(super) attempts_total: AtomicU64,
    pub(super) retries_total: AtomicU64,
    connect_failures: AtomicU64,
    connect_timeouts: AtomicU64,
    send_failures: AtomicU64,
    send_timeouts: AtomicU64,
    responses_total: AtomicU64,
    connect_micros_total: AtomicU64,
    connect_count: AtomicU64,
    headers_micros_total: AtomicU64,
    headers_count: AtomicU64,
}

impl GrpcPool {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(HashMap::new()),
            opens: AtomicU64::new(0),
            reuses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            evicted_stale: AtomicU64::new(0),
            idle_expired: AtomicU64::new(0),
            idle_closed: AtomicU64::new(0),
            attempts_total: AtomicU64::new(0),
            retries_total: AtomicU64::new(0),
            connect_failures: AtomicU64::new(0),
            connect_timeouts: AtomicU64::new(0),
            send_failures: AtomicU64::new(0),
            send_timeouts: AtomicU64::new(0),
            responses_total: AtomicU64::new(0),
            connect_micros_total: AtomicU64::new(0),
            connect_count: AtomicU64::new(0),
            headers_micros_total: AtomicU64::new(0),
            headers_count: AtomicU64::new(0),
        })
    }

    pub(super) fn snapshot(&self) -> PoolSnapshot {
        PoolSnapshot {
            opens: self.opens.load(Ordering::Relaxed),
            reuses: self.reuses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            evicted_stale: self.evicted_stale.load(Ordering::Relaxed),
            idle_expired: self.idle_expired.load(Ordering::Relaxed),
            idle_closed: self.idle_closed.load(Ordering::Relaxed),
            attempts_total: self.attempts_total.load(Ordering::Relaxed),
            retries_total: self.retries_total.load(Ordering::Relaxed),
            connect_failures: self.connect_failures.load(Ordering::Relaxed),
            connect_timeouts: self.connect_timeouts.load(Ordering::Relaxed),
            send_failures: self.send_failures.load(Ordering::Relaxed),
            send_timeouts: self.send_timeouts.load(Ordering::Relaxed),
            responses_total: self.responses_total.load(Ordering::Relaxed),
            connect_micros_total: self.connect_micros_total.load(Ordering::Relaxed),
            connect_count: self.connect_count.load(Ordering::Relaxed),
            headers_micros_total: self.headers_micros_total.load(Ordering::Relaxed),
            headers_count: self.headers_count.load(Ordering::Relaxed),
        }
    }

    /// Saturating-инкремент атомарного счётчика (Relaxed: только диагностика).
    pub(super) fn add(counter: &AtomicU64, value: u64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            Some(current.saturating_add(value))
        });
    }

    /// Успешные заголовки ответа: responses_total, headers_count и время до них.
    pub(super) fn record_headers(&self, started: Instant) {
        let micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        Self::add(&self.responses_total, 1);
        Self::add(&self.headers_micros_total, micros);
        Self::add(&self.headers_count, 1);
        crate::metrics::observe_micros(crate::metrics::HistogramKind::GrpcHeaders, micros);
    }

    /// Неуспех send_request до заголовков. Клиентский лимит тела (Fail::Limit)
    /// и невалидный URI (Fail::Bad) не являются сбоем апстрима и не считаются.
    pub(super) fn record_send_failure(&self, fail: Fail) {
        match fail {
            Fail::Timeout => Self::add(&self.send_timeouts, 1),
            Fail::Error => Self::add(&self.send_failures, 1),
            Fail::Limit | Fail::Bad => {}
        }
    }

    pub(super) fn slot(&self, key: PoolKey) -> Arc<AddrPool> {
        let mut slots = self.slots.lock().unwrap_or_else(|err| err.into_inner());
        Arc::clone(slots.entry(key).or_insert_with(|| {
            Arc::new(AddrPool {
                gate: tokio::sync::Mutex::new(()),
                idle: Mutex::new(Vec::new()),
                next_generation: AtomicU64::new(0),
            })
        }))
    }

    pub(super) async fn sender(
        &self,
        grpc: &Grpc,
        addr: SocketAddr,
        parent: Option<&TraceContext>,
    ) -> Result<Lease, SenderError> {
        let key = PoolKey::of(grpc, addr);
        let addr = key.addr;
        let slot = self.slot(key);
        // Холодный connect сериализован gate'ом, но ожидание чужой попытки тоже
        // часть connect-фазы запроса: без таймаута очередь из N запросов к
        // молчащему апстриму ждала бы N * connect_timeout вместо одного.
        let _gate = match timeout(grpc.connect_timeout, slot.gate.lock()).await {
            Ok(gate) => gate,
            Err(_) => {
                return Err(SenderError {
                    fail: Fail::Timeout,
                    kind: "connect_timeout",
                })
            }
        };
        let now = Instant::now();
        let mut expired = 0u64;
        let mut closed = 0u64;
        {
            let mut idle = slot.idle.lock().unwrap_or_else(|err| err.into_inner());
            idle.retain(|conn| {
                if now.saturating_duration_since(conn.last_used) > POOL_IDLE_TTL {
                    expired += 1;
                    return false;
                }
                if conn.sender.is_closed() || !conn.sender.is_ready() {
                    closed += 1;
                    return false;
                }
                true
            });
            if expired > 0 || closed > 0 {
                self.evictions
                    .fetch_add(expired + closed, Ordering::Relaxed);
                self.idle_expired.fetch_add(expired, Ordering::Relaxed);
                self.idle_closed.fetch_add(closed, Ordering::Relaxed);
                tracing::debug!(
                    %addr,
                    expired,
                    closed,
                    stats = ?self.snapshot(),
                    "grpc pool: dropped unusable idle connections"
                );
            }
            if let Some(conn) = idle.last_mut() {
                conn.last_used = now;
                let generation = conn.generation;
                let sender = conn.sender.clone();
                self.reuses.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    %addr,
                    generation,
                    stats = ?self.snapshot(),
                    "grpc pool: reused connection"
                );
                return Ok(Lease {
                    sender,
                    generation,
                    reused: true,
                });
            }
        }
        let mut connect_span = phase_span(parent, "grpc.connect");
        if let Some(span) = connect_span.as_mut() {
            span.set_bool("reused_connection", false);
        }
        let connect_ctx = connect_span.as_ref().map(Span::context);
        let connect_started = Instant::now();
        let connected = connect(grpc, addr, connect_ctx.as_ref()).await;
        let connect_micros =
            u64::try_from(connect_started.elapsed().as_micros()).unwrap_or(u64::MAX);
        Self::add(&self.connect_micros_total, connect_micros);
        Self::add(&self.connect_count, 1);
        crate::metrics::observe_micros(crate::metrics::HistogramKind::GrpcConnect, connect_micros);
        let sender = match connected {
            Ok(sender) => {
                finish_span(connect_span.take(), TraceOutcome::Complete);
                sender
            }
            Err(Fail::Timeout) => {
                finish_span(
                    connect_span.take(),
                    TraceOutcome::Timeout("connect_timeout"),
                );
                Self::add(&self.connect_timeouts, 1);
                return Err(SenderError {
                    fail: Fail::Timeout,
                    kind: "connect_timeout",
                });
            }
            Err(Fail::Error) => {
                finish_span(connect_span.take(), TraceOutcome::Error("connect_reset"));
                Self::add(&self.connect_failures, 1);
                return Err(SenderError {
                    fail: Fail::Error,
                    kind: "connect_reset",
                });
            }
            Err(other) => {
                finish_span(connect_span.take(), TraceOutcome::Aborted);
                return Err(SenderError {
                    fail: other,
                    kind: "connect_reset",
                });
            }
        };
        let generation = slot.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        {
            let mut idle = slot.idle.lock().unwrap_or_else(|err| err.into_inner());
            idle.clear();
            idle.push(PooledConn {
                sender: sender.clone(),
                last_used: Instant::now(),
                generation,
            });
        }
        self.opens.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            %addr,
            generation,
            stats = ?self.snapshot(),
            "grpc pool: opened connection"
        );
        Ok(Lease {
            sender,
            generation,
            reused: false,
        })
    }

    /// После ошибки/таймаута убираем из пула только соединение того поколения,
    /// на котором она случилась. Если пул уже успел открыть следующее поколение,
    /// поздний evict его не трогает. Уже выданные клоны старых поколений
    /// продолжают жить до завершения своих потоков.
    pub(super) fn evict(&self, grpc: &Grpc, addr: SocketAddr, generation: u64) {
        let key = PoolKey::of(grpc, addr);
        let addr = key.addr;
        let slot = self
            .slots
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(&key)
            .cloned();
        let Some(slot) = slot else {
            self.evicted_stale.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                %addr,
                generation,
                stats = ?self.snapshot(),
                "grpc pool: stale eviction for unknown slot"
            );
            return;
        };
        let removed = {
            let mut idle = slot.idle.lock().unwrap_or_else(|err| err.into_inner());
            idle.iter()
                .position(|conn| conn.generation == generation)
                .map(|index| idle.remove(index))
        };
        if removed.is_some() {
            self.evictions.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                %addr,
                generation,
                stats = ?self.snapshot(),
                "grpc pool: evicted connection"
            );
        } else {
            self.evicted_stale.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                %addr,
                generation,
                stats = ?self.snapshot(),
                "grpc pool: stale eviction ignored"
            );
        }
    }
}
