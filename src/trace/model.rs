//! Модель спана и контекста, recorder трейса и синхронные API спанов.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};

use super::attributes::{attr_bool, attr_i64, attr_str};
use super::config::TraceTail;
use super::export::{enqueue_batch, CONFIG, COUNTERS, ENABLED};
use super::propagation::{merge_tracestate, validate_tracestate_vendor, BaggageEntry, RemoteState};
use super::util::{all_zero, hex, lock};

/// Контекст спана: W3C-идентификаторы и ссылка на recorder трейса.
///
/// `span_id` — идентификатор ЭТОГО спана, `parent_span_id` — идентификатор
/// родителя (у root это входящий удалённый спан, если он был). `flags` —
/// байт trace-flags W3C; `sampled` — его младший бит. Контекст, полученный из
/// [`TraceContext::from_remote`], описывает УДАЛЁННОГО родителя: его `span_id`
/// равен идентификатору из заголовка, recorder отсутствует. Его нужно передать
/// в [`start_root_with_parent`], который создаст собственный root-спан.
///
/// Контекст выключенного спана — нулевой (`trace_id == 0`, `span_id == 0`,
/// `traceparent()` — пустая строка).
#[derive(Clone, Debug)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub flags: u8,
    pub sampled: bool,
    /// Нормализованный W3C tracestate (если был во входящем запросе или
    /// унаследован от родителя). В атрибуты и логи не попадает.
    pub tracestate: Option<String>,
    /// Нормализованный W3C baggage (передаётся дочерним спанам и апстримам;
    /// в атрибуты и логи не попадает).
    pub baggage: Option<String>,
    recorder: Option<Arc<Recorder>>,
}

impl TraceContext {
    pub(crate) fn disabled() -> Self {
        Self {
            trace_id: [0; 16],
            span_id: [0; 8],
            parent_span_id: None,
            flags: 0,
            sampled: false,
            tracestate: None,
            baggage: None,
            recorder: None,
        }
    }

    /// Оба идентификатора ненулевые (контекст пригоден для передачи).
    pub fn is_valid(&self) -> bool {
        !all_zero(&self.trace_id) && !all_zero(&self.span_id)
    }

    /// Есть ли у контекста живой recorder (т.е. внутри `in_context` можно
    /// создавать дочерние спаны). Для выключенного спана — `false`.
    pub fn is_recording(&self) -> bool {
        self.recorder.is_some()
    }

    /// Младший бит trace-flags.
    pub fn sampled(&self) -> bool {
        self.sampled
    }

    /// 32 шестнадцатеричных символа в нижнем регистре.
    pub fn trace_id_hex(&self) -> String {
        hex(&self.trace_id)
    }

    /// 16 шестнадцатеричных символов в нижнем регистре.
    pub fn span_id_hex(&self) -> String {
        hex(&self.span_id)
    }

    /// Записи baggage с декодированными значениями в исходном порядке.
    ///
    /// Дубликаты ключей сохраняются; исходная нормализованная строка с
    /// properties остаётся в [`TraceContext::baggage`] для передачи дальше.
    /// Метод не пишет значения в логи и атрибуты.
    pub fn baggage_iter(&self) -> std::vec::IntoIter<BaggageEntry> {
        super::propagation::baggage_iter(self.baggage.as_deref().unwrap_or(""))
            .unwrap_or_else(|| Vec::new().into_iter())
    }

    /// Декодированное значение первого вхождения `name` (точное совпадение
    /// ключа). `None`, если baggage отсутствует или такого ключа нет.
    pub fn baggage_value(&self, name: &str) -> Option<String> {
        self.baggage_iter()
            .find(|entry| entry.key == name)
            .map(|entry| entry.value)
    }

    /// Заголовок `traceparent` для исходящей передачи. Для нулевого контекста
    /// (выключенная трассировка) возвращается пустая строка.
    pub fn traceparent(&self) -> String {
        if !self.is_valid() {
            return String::new();
        }
        format!(
            "00-{}-{}-{:02x}",
            hex(&self.trace_id),
            hex(&self.span_id),
            self.flags
        )
    }

    /// Контекст удалённого родителя из разобранного `traceparent`.
    /// `None`, если `trace_id` или `parent_span_id` нулевые. Возвращённый
    /// контекст не имеет recorder; для начала локального трейса передайте его в
    /// [`start_root_with_parent`].
    pub fn from_remote(
        trace_id: [u8; 16],
        parent_span_id: [u8; 8],
        flags: u8,
    ) -> Option<TraceContext> {
        if all_zero(&trace_id) || all_zero(&parent_span_id) {
            return None;
        }
        Some(TraceContext {
            trace_id,
            span_id: parent_span_id,
            parent_span_id: None,
            flags,
            sampled: flags & 0x01 != 0,
            tracestate: None,
            baggage: None,
            recorder: None,
        })
    }

    /// Контекст удалённого родителя вместе с необязательным W3C-состоянием
    /// (`tracestate`/`baggage`). Удобно, когда заголовки уже собраны в
    /// [`RemoteState`]; результат можно передать в [`start_root_with_parent`].
    pub fn from_remote_with_state(
        trace_id: [u8; 16],
        parent_span_id: [u8; 8],
        flags: u8,
        remote: RemoteState,
    ) -> Option<TraceContext> {
        let mut context = Self::from_remote(trace_id, parent_span_id, flags)?;
        context.tracestate = remote.tracestate;
        context.baggage = remote.baggage;
        Some(context)
    }
}

/// Тип спана в терминах OTLP (`Internal=1`, `Server=2`, `Client=3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanKind {
    Internal,
    Server,
    Client,
}

impl SpanKind {
    pub(super) fn otlp_code(self) -> u8 {
        match self {
            SpanKind::Internal => 1,
            SpanKind::Server => 2,
            SpanKind::Client => 3,
        }
    }
}

/// Значение атрибута спана. В JSON строки экранирует `serde_json`, в protobuf
/// они передаются как UTF-8 bytes (length-delimited).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttributeValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// Атрибут спана; ключ обязан быть статическим (запрет высококардинальных имён).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    pub key: &'static str,
    pub value: AttributeValue,
}

/// Завершённый снимок спана. Создаётся ядром; публичные поля удобны для
/// тестовых hooks и OTLP-кодировщика.
#[derive(Clone, Debug)]
pub struct SpanData {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub trace_flags: u8,
    pub name: &'static str,
    pub kind: SpanKind,
    /// Наносекунды Unix epoch (wall clock) начала спана.
    pub start_unix_nanos: u64,
    /// Наносекунды Unix epoch (wall clock) завершения спана.
    pub end_unix_nanos: u64,
    /// Монотонная длительность `Instant::elapsed` в миллисекундах.
    pub duration_ms: u64,
    /// `complete` (успех), `error`, `aborted` или иное не-`complete` значение.
    pub outcome: &'static str,
    /// Только явно переданные инструментатором атрибуты (без `outcome` и
    /// `duration_ms` — они добавляются при OTLP-кодировании).
    pub attributes: Vec<Attribute>,
}

/// Пачка спанов одного трейса (или поздние спаны уже завершённого трейса).
#[derive(Clone, Debug)]
pub struct TraceBatch {
    pub spans: Vec<SpanData>,
    /// Сколько спанов этого трейса отброшено из-за лимита
    /// `NGINR_TRACE_MAX_SPANS_PER_TRACE`.
    pub dropped_spans: u64,
}

/// Нужно ли экспортировать root-трейс. Чистая функция для тестируемости.
///
/// Head-sampled трейсы экспортируются всегда; остальные — если исход не
/// `complete`/пустой (ошибка, обрыв, таймаут) или длительность достигла порога.
/// Порог `0` означает «медленный любой трейс».
pub fn should_export(head_sampled: bool, outcome: &str, duration_ms: u64, slow_ms: u64) -> bool {
    head_sampled || !matches!(outcome, "" | "complete") || duration_ms >= slow_ms
}

pub(super) fn outcome_is_error(outcome: &str) -> bool {
    !matches!(outcome, "" | "complete")
}

/// HTTP status серверной ошибки в явных атрибутах спана. Нужен для
/// tail-сохранения 5xx, у которых access-outcome может остаться `complete`
/// (тело ответа полностью отдано клиенту).
pub(super) fn has_server_error_status(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        matches!(
            attribute.key,
            "http.response.status_code" | "http.status_code"
        ) && matches!(attribute.value, AttributeValue::Int(status) if status >= 500)
    })
}

/// Детерминированное head-сэмплирование: `roll` — произвольное случайное
/// число, `percent` — 0..=100. При 0 — никогда, при 100 — всегда.
pub fn head_sampled(percent: u8, roll: u64) -> bool {
    percent > 0 && (percent >= 100 || roll % 100 < u64::from(percent))
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    let generated = SystemRandom::new()
        .fill(&mut bytes)
        .map(|()| !all_zero(&bytes))
        .unwrap_or(false);
    if generated {
        return bytes;
    }
    fallback_random()
}

fn random_u64() -> u64 {
    u64::from_le_bytes(random_bytes::<8>())
}

/// Xorshift-фолбэк на случай, если системный RNG недоступен. Не паникует и
/// гарантирует ненулевой результат.
fn fallback_random<const N: usize>() -> [u8; N] {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let mut state = STATE.load(Ordering::Relaxed) ^ nanos.rotate_left(17) ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = [0u8; N];
    let mut filled = 0;
    while filled < N {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        STATE.store(mixed, Ordering::Relaxed);
        for byte in mixed.to_le_bytes() {
            if filled < N {
                out[filled] = byte;
                filled += 1;
            }
        }
    }
    if all_zero(&out) {
        out[N - 1] = 1;
    }
    out
}

fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Debug)]
struct RecorderState {
    spans: Vec<SpanData>,
    dropped_spans: u64,
    finished: bool,
    export: bool,
}

/// Приёмник готовых батчей: глобальная очередь либо (в unit-тестах) локальный
/// буфер, чтобы тесты не зависели от окружения и глобального worker.
pub(super) enum Emit {
    Global,
    #[cfg(test)]
    Capture(Arc<Mutex<Vec<TraceBatch>>>),
}

impl fmt::Debug for Emit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Emit::Global => f.write_str("Global"),
            #[cfg(test)]
            Emit::Capture(_) => f.write_str("Capture"),
        }
    }
}

/// Recorder трейса: живёт в `Arc` и разделяется root-спаном, его контекстом и
/// всеми дочерними спанами. Ограничен по числу спанов; после завершения root
/// поздние дочерние спаны экспортируются отдельной пачкой с тем же trace_id,
/// если трейс был выбран к экспорту, иначе молча отбрасываются.
#[derive(Debug)]
struct Recorder {
    /// Решение head-сэмплирования с учётом `sampled=1` входящего родителя.
    head_sampled: bool,
    slow_ms: u64,
    /// Сколько дочерних спанов можно сохранить (root занимает один слот).
    max_children: usize,
    emit: Emit,
    state: Mutex<RecorderState>,
}

impl Recorder {
    fn new(head_sampled: bool, slow_ms: u64, max_spans: usize, emit: Emit) -> Arc<Self> {
        Arc::new(Self {
            head_sampled,
            slow_ms,
            max_children: max_spans.saturating_sub(1),
            emit,
            state: Mutex::new(RecorderState {
                spans: Vec::new(),
                dropped_spans: 0,
                finished: false,
                export: false,
            }),
        })
    }

    fn emit(&self, batch: TraceBatch) {
        match &self.emit {
            Emit::Global => enqueue_batch(batch),
            #[cfg(test)]
            Emit::Capture(sink) => lock(sink).push(batch),
        }
    }

    fn drop_one(&self, state: &mut RecorderState) {
        state.dropped_spans += 1;
        COUNTERS.dropped_spans.fetch_add(1, Ordering::Relaxed);
    }

    /// Записать завершённый дочерний спан. Пока root не завершён — копим; после
    /// его завершения — либо отдаём позднюю пачку, либо отбрасываем.
    fn record(&self, data: SpanData) {
        let batch = {
            let mut state = lock(&self.state);
            if state.finished && !state.export {
                return;
            }
            if state.spans.len() >= self.max_children {
                self.drop_one(&mut state);
                return;
            }
            state.spans.push(data);
            if !state.finished {
                return;
            }
            TraceBatch {
                spans: std::mem::take(&mut state.spans),
                dropped_spans: state.dropped_spans,
            }
        };
        self.emit(batch);
    }

    /// Завершить root: решить судьбу трейса и вернуть пачку для экспорта.
    fn complete_root(&self, data: SpanData) -> Option<TraceBatch> {
        let export = should_export(
            self.head_sampled,
            data.outcome,
            data.duration_ms,
            self.slow_ms,
        ) || has_server_error_status(&data.attributes);
        let mut state = lock(&self.state);
        if state.finished {
            return None;
        }
        state.finished = true;
        state.export = export;
        if !export {
            state.spans.clear();
            return None;
        }
        let children = std::mem::take(&mut state.spans);
        let mut spans = Vec::with_capacity(children.len() + 1);
        spans.push(data);
        spans.extend(children);
        Some(TraceBatch {
            spans,
            dropped_spans: state.dropped_spans,
        })
    }
}

#[derive(Debug)]
struct Propagation {
    tracestate: Option<String>,
    baggage: Option<String>,
}

struct SpanInner {
    data: SpanData,
    started: Instant,
    recorder: Option<Arc<Recorder>>,
    is_root: bool,
    /// W3C tracestate/baggage, унаследованные от входящего root-контекста.
    /// Разделяются между root и его дочерними спанами; в атрибуты не попадают.
    propagation: Option<Arc<Propagation>>,
}

impl SpanInner {
    fn complete(mut self) {
        let duration = self.started.elapsed();
        self.data.duration_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.data.end_unix_nanos = now_unix_nanos().max(self.data.start_unix_nanos);
        if self.data.outcome.is_empty() {
            self.data.outcome = "complete";
        }
        let Some(recorder) = self.recorder.take() else {
            return;
        };
        if self.is_root {
            if let Some(batch) = recorder.complete_root(self.data) {
                recorder.emit(batch);
            }
        } else {
            recorder.record(self.data);
        }
    }
}

/// Активный спан. Не `Clone`; завершается `finish`/`finish_with`, а
/// незавершённый при `Drop` записывается один раз как `aborted`.
///
/// Все методы безопасны для выключенного (no-op) спана и не требуют Tokio
/// runtime, включая `Drop`/`finish`.
pub struct Span {
    inner: Option<SpanInner>,
}

impl Span {
    fn disabled() -> Self {
        Self { inner: None }
    }

    /// Записывается ли спан (ненулевой, есть recorder). Дешёвая проверка для
    /// инструментаторов перед форматированием дорогих атрибутов.
    pub fn is_recording(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.recorder.is_some())
    }

    /// Контекст этого спана. Для выключенного спана — нулевой контекст:
    /// `is_recording() == false`, `traceparent()` — пустая строка.
    pub fn context(&self) -> TraceContext {
        let Some(inner) = &self.inner else {
            return TraceContext::disabled();
        };
        let data = &inner.data;
        let (tracestate, baggage) = match &inner.propagation {
            Some(propagation) => (propagation.tracestate.clone(), propagation.baggage.clone()),
            None => (None, None),
        };
        TraceContext {
            trace_id: data.trace_id,
            span_id: data.span_id,
            parent_span_id: data.parent_span_id,
            flags: data.trace_flags,
            sampled: data.trace_flags & 0x01 != 0,
            tracestate,
            baggage,
            recorder: inner.recorder.clone(),
        }
    }

    /// Строковый атрибут. Ключ статический; unknown/чувствительные ключи и
    /// небезопасные значения отбрасываются (см. [`super::attributes`]).
    pub fn set_str(&mut self, key: &'static str, value: impl Into<String>) {
        if let Some(inner) = &mut self.inner {
            if let Some(attribute) = attr_str(key, value) {
                inner.data.attributes.push(attribute);
            }
        }
    }

    /// Целочисленный атрибут (OTLP `intValue`). Ключ обязан быть в allowlist.
    pub fn set_i64(&mut self, key: &'static str, value: i64) {
        if let Some(inner) = &mut self.inner {
            if let Some(attribute) = attr_i64(key, value) {
                inner.data.attributes.push(attribute);
            }
        }
    }

    /// Булев атрибут. Ключ обязан быть в allowlist.
    pub fn set_bool(&mut self, key: &'static str, value: bool) {
        if let Some(inner) = &mut self.inner {
            if let Some(attribute) = attr_bool(key, value) {
                inner.data.attributes.push(attribute);
            }
        }
    }

    /// Исход спана: канонически `complete`, `error` или `aborted`. Любое
    /// не-`complete` значение (например `timeout`) сохраняется как есть,
    /// считается ошибкой для tail-сэмплирования и даёт OTLP status Error.
    pub fn set_outcome(&mut self, outcome: &'static str) {
        if let Some(inner) = &mut self.inner {
            inner.data.outcome = outcome;
        }
    }

    /// Удобная пометка ошибки: `error=true`, `error.kind=<kind>`,
    /// `outcome=error`. Тип ошибки — статический, безопасный (например
    /// `timeout`, `connect_reset`, `tls`); текст исключения сюда не передают.
    pub fn record_error(&mut self, kind: &'static str) {
        self.set_bool("error", true);
        self.set_str("error.kind", kind);
        self.set_outcome("error");
    }

    /// Создать дочерний спан с явным родителем, без task-local CURRENT.
    /// Удобно в `poll_frame`/`Drop`/синхронном коде. Для выключенного
    /// родителя возвращается no-op спан. Работает и после завершения root:
    /// если трейс экспортируется, поздний спан уйдёт отдельной пачкой.
    pub fn start_child(&self, name: &'static str, kind: SpanKind) -> Span {
        let context = self.context();
        start_child_with(&context, name, kind)
    }

    /// Завершить спан, сохранив исход, заданный `set_outcome` (по умолчанию
    /// `complete`).
    pub fn finish(mut self) {
        if let Some(inner) = self.inner.take() {
            inner.complete();
        }
    }

    /// Завершить спан с указанным исходом (перекрывает ранее заданный
    /// `set_outcome`).
    pub fn finish_with(mut self, outcome: &'static str) {
        if let Some(mut inner) = self.inner.take() {
            inner.data.outcome = outcome;
            inner.complete();
        }
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        if let Some(mut inner) = self.inner.take() {
            // Незавершённый спан считается прерванным, даже если исход был
            // задан через set_outcome: без finish() гарантий завершения нет.
            inner.data.outcome = "aborted";
            inner.complete();
        }
    }
}

tokio::task_local! {
    static CURRENT: TraceContext;
}

/// Текущий контекст задачи (ближайший `in_context` с живым recorder).
pub fn current() -> Option<TraceContext> {
    CURRENT.try_with(Clone::clone).ok()
}

/// Выполнить future с контекстом в tokio task-local CURRENT: внутри работают
/// `current()` и `start_child`. Контекст без recorder (нулевой/выключенный или
/// «голый» `from_remote`) не устанавливается — внешний CURRENT остаётся виден.
pub async fn in_context<F: Future>(context: TraceContext, fut: F) -> F::Output {
    if context.recorder.is_none() {
        fut.await
    } else {
        CURRENT.scope(context, fut).await
    }
}

/// Включена ли трассировка (после `init()` с `NGINR_TRACE_SAMPLE_PERCENT > 0`).
/// Дешёвое чтение атомарного флага.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Начать корневой спан нового локального трейса (без входящего родителя).
/// При выключенной трассировке — no-op спан без аллокаций и чтения часов.
pub fn start_root(name: &'static str, request_id: u64) -> Span {
    start_root_with_parent(name, request_id, None)
}

/// Начать корневой спан. Если `parent` валиден (обычно результат
/// `TraceContext::from_remote`), `trace_id` и `parent_span_id` берутся из него,
/// `sampled` наследуется (`sampled=1` родителя включает экспорт), а `span_id`
/// всегда новый. Иначе создаётся новый `trace_id`. `tracestate`/`baggage`
/// родителя (если есть) наследуются. При `NGINR_TRACE_TAIL=off` и
/// не-выбранном head-сэмплировании root не получает recorder (ID и контекст
/// остаются валидными, дочерние спаны — no-op).
pub fn start_root_with_parent(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
) -> Span {
    let remote = remote_from_parent(&parent);
    start_root_with_remote(name, request_id, parent, remote)
}

pub(crate) fn remote_from_parent(parent: &Option<TraceContext>) -> RemoteState {
    match parent {
        Some(parent) => {
            RemoteState::from_validated(parent.tracestate.clone(), parent.baggage.clone())
        }
        None => RemoteState::default(),
    }
}

/// Начать корневой спан с явным входящим W3C-состоянием (`tracestate` и
/// `baggage`), уже провалидированным [`RemoteState::new`]. `parent` отвечает за
/// `trace_id`/`parent_span_id`/`sampled`; состояние сохраняется в контексте
/// root и наследуется всеми дочерними спанами для исходящей передачи.
pub fn start_root_with_remote(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
) -> Span {
    if !enabled() {
        return Span::disabled();
    }
    let Some(config) = CONFIG.get() else {
        return Span::disabled();
    };
    let roll = if config.sample_percent >= 100 {
        0
    } else {
        random_u64()
    };
    let local_head_sampled = head_sampled(config.sample_percent, roll);
    root_span(
        name,
        request_id,
        parent,
        remote,
        local_head_sampled,
        config.slow_ms,
        config.max_spans_per_trace,
        config.tail,
        config.tracestate_vendor.as_deref(),
        Emit::Global,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn root_span(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
    tail: TraceTail,
    tracestate_vendor: Option<&str>,
    emit: Emit,
) -> Span {
    let started = Instant::now();
    let start_unix_nanos = now_unix_nanos();
    let parent = parent.filter(TraceContext::is_valid);
    let (trace_id, parent_span_id, parent_flags, parent_sampled) = match &parent {
        Some(parent) => (
            parent.trace_id,
            Some(parent.span_id),
            parent.flags & !0x01,
            parent.flags & 0x01 != 0,
        ),
        None => (random_bytes::<16>(), None, 0, false),
    };
    let sampled = local_head_sampled || parent_sampled;
    let flags = parent_flags | u8::from(sampled);
    let span_id = random_bytes::<8>();
    // `NGINR_TRACE_TAIL=off`: не выбранный head-сэмплированием root не
    // записывает ни себя, ни детей (recorder отсутствует), но его контекст
    // с валидными ID остаётся доступен для access log и исходящих заголовков.
    let recording = sampled || tail == TraceTail::Errors;
    let recorder = if recording {
        Some(Recorder::new(sampled, slow_ms, max_spans, emit))
    } else {
        None
    };
    // Собственная vendor-запись применяется к уже провалидированному
    // входящему состоянию и попадает в root-контекст, поэтому все дочерние
    // спаны и существующие исходящие proxy/gRPC-вызовы видят один и тот же
    // merged tracestate без изменения потребителей.
    let tracestate = match tracestate_vendor {
        Some(vendor) if validate_tracestate_vendor(vendor).is_some() => {
            merge_tracestate(remote.tracestate.as_deref(), vendor)
        }
        _ => remote.tracestate,
    };
    let baggage = remote.baggage;
    let propagation = if tracestate.is_none() && baggage.is_none() {
        None
    } else {
        Some(Arc::new(Propagation {
            tracestate,
            baggage,
        }))
    };
    let request_id = i64::try_from(request_id).unwrap_or(i64::MAX);
    let attributes: Vec<Attribute> = if recording {
        attr_i64("request_id", request_id).into_iter().collect()
    } else {
        Vec::new()
    };
    let data = SpanData {
        trace_id,
        span_id,
        parent_span_id,
        trace_flags: flags,
        name,
        kind: SpanKind::Server,
        start_unix_nanos,
        end_unix_nanos: 0,
        duration_ms: 0,
        outcome: "",
        attributes,
    };
    Span {
        inner: Some(SpanInner {
            data,
            started,
            recorder,
            is_root: true,
            propagation,
        }),
    }
}

/// Начать дочерний спан относительно CURRENT. Если трассировка выключена,
/// CURRENT нет или в нём нет recorder — возвращается no-op спан.
pub fn start_child(name: &'static str, kind: SpanKind) -> Span {
    let Some(parent) = current() else {
        return Span::disabled();
    };
    start_child_with(&parent, name, kind)
}

/// Начать дочерний спан с явным родительским контекстом (синхронно, без
/// task-local). `parent` обычно получен из `Span::context()`; для выключенного
/// или «голого» контекста возвращается no-op спан. Родитель — `parent.span_id`.
pub fn start_child_with(parent: &TraceContext, name: &'static str, kind: SpanKind) -> Span {
    if !parent.is_valid() {
        return Span::disabled();
    }
    let Some(recorder) = parent.recorder.clone() else {
        return Span::disabled();
    };
    let propagation = if parent.tracestate.is_some() || parent.baggage.is_some() {
        Some(Arc::new(Propagation {
            tracestate: parent.tracestate.clone(),
            baggage: parent.baggage.clone(),
        }))
    } else {
        None
    };
    let started = Instant::now();
    let data = SpanData {
        trace_id: parent.trace_id,
        span_id: random_bytes::<8>(),
        parent_span_id: Some(parent.span_id),
        trace_flags: parent.flags,
        name,
        kind,
        start_unix_nanos: now_unix_nanos(),
        end_unix_nanos: 0,
        duration_ms: 0,
        outcome: "",
        attributes: Vec::new(),
    };
    Span {
        inner: Some(SpanInner {
            data,
            started,
            recorder: Some(recorder),
            is_root: false,
            propagation,
        }),
    }
}
