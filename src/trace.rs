//! Встроенная трассировка TRACE-001: W3C Trace Context и экспорт OTLP/HTTP
//! (JSON или бинарный protobuf) либо OTLP/gRPC поверх HTTP/2.
//!
//! Трассировка выключена по умолчанию и не стоит ничего в горячем пути, пока
//! [`init`] не вызван с `NGINR_TRACE_SAMPLE_PERCENT > 0`: `start_root` в этом
//! случае возвращает no-op [`Span`] без генерации ID, `Instant::now()` и
//! аллокаций. При включённой трассировке root-спан создаёт [`Recorder`],
//! который копит завершённые дочерние спаны в памяти; на завершении root
//! решается, экспортировать ли трейс:
//!
//! * head-sampled (случайный бросок `NGINR_TRACE_SAMPLE_PERCENT` или
//!   `sampled=1` входящего `traceparent`);
//! * `outcome` не `complete` (`error`, `aborted`, `timeout`, ...);
//! * `duration_ms >= NGINR_TRACE_SLOW_MS` (по умолчанию 1000).
//!
//! Ошибки и медленные трейсы сохраняются даже если head-сэмплирование их не
//! выбрало. Экспорт асинхронный: ограниченная очередь, один worker, батчи до
//! 64 спанов или раз в 100 мс; переполнение очереди не блокирует запросы.
//!
//! Переменные окружения (читаются один раз в [`init`]):
//!
//! | переменная | по умолчанию | смысл |
//! |---|---|---|
//! | `NGINR_TRACE_SAMPLE_PERCENT` | `0` | 0..=100; `0` полностью выключает трассировку, `>0` включает сбор |
//! | `NGINR_TRACE_SLOW_MS` | `1000` | порог «медленного» трейса, мс |
//! | `NGINR_TRACE_MAX_SPANS_PER_TRACE` | `64` | лимит спанов трейса включая root, 2..=4096 |
//! | `NGINR_TRACE_QUEUE_CAPACITY` | `1024` | ёмкость очереди батчей, 16..=65536 |
//! | `NGINR_TRACE_TIMEOUT_MS` | `2000` | таймаут одного POST, 1..=600000 |
//! | `NGINR_TRACE_ENDPOINT` | нет | полный URL OTLP/HTTP, например `http://127.0.0.1:4318/v1/traces` (без пути — `/v1/traces`); для `grpc` — `http://127.0.0.1:4317` или `https://...` (путь игнорируется) |
//! | `NGINR_TRACE_SERVICE_NAME` | `nginr` | `service.name` в resource-атрибутах |
//! | `NGINR_TRACE_PROTOCOL` | `json` | `json` (OTLP/HTTP JSON), `protobuf` (OTLP/HTTP protobuf) или `grpc` (OTLP/gRPC поверх HTTP/2) |
//! | `NGINR_TRACE_TAIL` | `errors` | `errors` — tail-сохранение ошибок/медленных/5xx даже без head-sampling; `off` — head-only: не выбранные head-сэмплированием root-спаны не создают Recorder и не пишут дочерние спаны (контекст/ID остаются для access log) |
//!
//! Некорректное значение любой переменной пишет ERROR в target `trace` и
//! оставляет трассировку выключенной. Без `NGINR_TRACE_ENDPOINT` worker не
//! делает сетевых запросов и складывает последние 64 батча во внутренний
//! буфер (hooks для тестов; в проде задайте endpoint).
//!
//! Атрибуты передаются инструментаторами явно; ядро не читает тела, заголовки
//! и не логирует значения атрибутов. Оно добавляет только `request_id` (root),
//! `outcome` и `duration_ms`.
//!
//! Типичное использование HTTP-агентом:
//!
//! ```ignore
//! let mut root = trace::start_root_with_parent("http.request", request_id, incoming);
//! let response = trace::in_context(root.context(), handle_inner(request)).await;
//! root.set_i64("http.response.status_code", 200);
//! root.finish_with(outcome);
//! ```
//!
//! Дочерние спаны внутри `in_context` создаются синхронно:
//! `let mut s = trace::start_child("upstream.connect", SpanKind::Client);`.
//! Если родитель не является текущим task-local (например, в `poll_frame` или
//! `Drop`), используйте `trace::start_child_with(&parent_ctx, name, kind)` или
//! `parent_span.start_child(name, kind)`.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Once, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{header, Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const DEFAULT_SLOW_MS: u64 = 1_000;
const DEFAULT_MAX_SPANS_PER_TRACE: usize = 64;
const DEFAULT_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_TIMEOUT_MS: u64 = 2_000;
const DEFAULT_SERVICE_NAME: &str = "nginr";
const MIN_QUEUE_CAPACITY: usize = 16;
const MAX_QUEUE_CAPACITY: usize = 65_536;
const MIN_SPANS_PER_TRACE: usize = 2;
const MAX_SPANS_PER_TRACE: usize = 4_096;
const MAX_TIMEOUT_MS: u64 = 600_000;
/// Максимум спанов в одном POST (один трейс может быть больше, если лимит
/// `NGINR_TRACE_MAX_SPANS_PER_TRACE` поднят выше; трейс не дробим).
const MAX_BATCH_SPANS: usize = 64;
const BATCH_INTERVAL: Duration = Duration::from_millis(100);
/// Ёмкость внутреннего буфера, когда endpoint не задан.
const BUFFERED_BATCHES: usize = 64;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)] as char);
        out.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn parse_hex<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = hex_nibble(bytes[index * 2])?;
        let low = hex_nibble(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

/// Строгий разбор W3C `traceparent` версии 00.
///
/// Принимается ровно 55 символов `00-<32hex>-<16hex>-<2hex>` в нижнем
/// регистре. Нулевые `trace_id`/`span_id`, другой регистр, другая версия,
/// лишние символы и пробелы отклоняются. Возвращаются `(trace_id, parent_span_id,
/// trace_flags)`; неопределённые биты flags сохраняются как есть, значим только
/// младший бит (`sampled`).
pub fn parse_traceparent(value: &str) -> Option<([u8; 16], [u8; 8], u8)> {
    let bytes = value.as_bytes();
    if bytes.len() != 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return None;
    }
    if &bytes[0..2] != b"00" {
        return None;
    }
    let trace_id = parse_hex::<16>(&bytes[3..35])?;
    let span_id = parse_hex::<8>(&bytes[36..52])?;
    let flags = parse_hex::<1>(&bytes[53..55])?[0];
    if all_zero(&trace_id) || all_zero(&span_id) {
        return None;
    }
    Some((trace_id, span_id, flags))
}

/// Границы W3C tracestate, принятые этой реализацией.
const MAX_TRACESTATE_BYTES: usize = 512;
const MAX_TRACESTATE_MEMBERS: usize = 32;
const MAX_TRACESTATE_KEY_BYTES: usize = 256;
const MAX_TRACESTATE_VALUE_BYTES: usize = 256;
/// Границы baggage (W3C допускает большие значения; здесь — осознанно
/// ограниченный, но достаточный для практики предел).
const MAX_BAGGAGE_BYTES: usize = 4096;
const MAX_BAGGAGE_MEMBERS: usize = 180;
const MAX_BAGGAGE_KEY_BYTES: usize = 256;

fn tracestate_key_char(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'*' | b'/')
}

fn valid_tracestate_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TRACESTATE_KEY_BYTES {
        return false;
    }
    match bytes.iter().position(|&byte| byte == b'@') {
        Some(at) => {
            let tenant = &bytes[..at];
            let system = &bytes[at + 1..];
            !tenant.is_empty()
                && tenant.len() <= 241
                && (tenant[0].is_ascii_lowercase() || tenant[0].is_ascii_digit())
                && tenant.iter().all(|&byte| tracestate_key_char(byte))
                && !system.is_empty()
                && system.len() <= 14
                && system[0].is_ascii_lowercase()
                && system.iter().all(|&byte| tracestate_key_char(byte))
        }
        None => {
            bytes[0].is_ascii_lowercase() && bytes.iter().all(|&byte| tracestate_key_char(byte))
        }
    }
}

fn valid_tracestate_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TRACESTATE_VALUE_BYTES {
        return false;
    }
    if bytes.last() == Some(&b' ') {
        return false;
    }
    bytes
        .iter()
        .all(|&byte| (0x20..=0x7e).contains(&byte) && byte != b',' && byte != b'=')
}

/// Провалидировать и нормализовать входящий W3C `tracestate`.
///
/// Принимается список `key=value` через запятую: не более 32 членов и 512
/// байт, ключи по правилам W3C (simple-key или tenant@system), значения —
/// printable ASCII 0x20..=0x7e без `,` и `=` и без пробела в конце. CR/LF,
/// прочие управляющие и не-ASCII символы отклоняются. OWS вокруг членов и
/// запятых удаляется; при ошибке возвращается `None` (заголовок игнорируется
/// целиком, неразобранные значения не передаются дальше).
pub fn validate_tracestate(value: &str) -> Option<String> {
    let raw = value.trim_matches([' ', '\t']);
    if raw.is_empty() || raw.len() > MAX_TRACESTATE_BYTES {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut keys: Vec<&str> = Vec::new();
    for (index, raw_member) in raw.split(',').enumerate() {
        if index >= MAX_TRACESTATE_MEMBERS {
            return None;
        }
        let member = raw_member.trim_matches([' ', '\t']);
        if member.is_empty() {
            return None;
        }
        let (key, val) = member.split_once('=')?;
        if !valid_tracestate_key(key) || !valid_tracestate_value(val) || keys.contains(&key) {
            return None;
        }
        keys.push(key);
        if index > 0 {
            out.push(',');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(val);
    }
    if out.is_empty() || out.len() > MAX_TRACESTATE_BYTES {
        return None;
    }
    Some(out)
}

fn baggage_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn valid_baggage_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_BAGGAGE_KEY_BYTES && key.bytes().all(baggage_tchar)
}

/// Значение baggage: baggage-octet (printable ASCII без пробела, `,`, `;`,
/// `=`) либо корректный percent-encoding `%HH`. Пустое значение допустимо.
fn valid_baggage_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        if !(0x21..=0x7e).contains(&byte) || matches!(byte, b',' | b';' | b'=') {
            return false;
        }
        index += 1;
    }
    true
}

/// Провалидировать и нормализовать входящий W3C `baggage` (упрощённая
/// грамматика: `key=value[;property...]` через запятую).
///
/// Значения — только safe baggage-octet или корректный `%HH`; голый `%`,
/// CR/LF, управляющие и не-ASCII символы, пробелы внутри значения
/// отклоняются. Допускаются properties (`;k=v` / `;flag`), OWS вокруг
/// разделителей. Лимиты: 4096 байт, 180 членов, ключ до 256 байт. При ошибке
/// возвращается `None` — заголовок игнорируется целиком.
pub fn validate_baggage(value: &str) -> Option<String> {
    let raw = value.trim_matches([' ', '\t']);
    if raw.is_empty() || raw.len() > MAX_BAGGAGE_BYTES {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    for (index, raw_member) in raw.split(',').enumerate() {
        if index >= MAX_BAGGAGE_MEMBERS {
            return None;
        }
        let member = raw_member.trim_matches([' ', '\t']);
        if member.is_empty() {
            return None;
        }
        let mut segments = member.split(';');
        let main = segments.next().unwrap_or("").trim_matches([' ', '\t']);
        let (key, val) = main.split_once('=')?;
        let key = key.trim_matches([' ', '\t']);
        let val = val.trim_matches([' ', '\t']);
        if !valid_baggage_key(key) || !valid_baggage_value(val) {
            return None;
        }
        if index > 0 {
            out.push(',');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(val);
        for raw_property in segments {
            let property = raw_property.trim_matches([' ', '\t']);
            if property.is_empty() {
                return None;
            }
            out.push(';');
            if let Some((property_key, property_value)) = property.split_once('=') {
                let property_key = property_key.trim_matches([' ', '\t']);
                let property_value = property_value.trim_matches([' ', '\t']);
                if !valid_baggage_key(property_key) || !valid_baggage_value(property_value) {
                    return None;
                }
                out.push_str(property_key);
                out.push('=');
                out.push_str(property_value);
            } else {
                if !valid_baggage_key(property) {
                    return None;
                }
                out.push_str(property);
            }
        }
    }
    if out.is_empty() || out.len() > MAX_BAGGAGE_BYTES {
        return None;
    }
    Some(out)
}

/// Необязательное W3C-состояние входящего запроса: `tracestate` и `baggage`.
///
/// Конструктор [`RemoteState::new`] валидирует и нормализует оба заголовка;
/// невалидный заголовок превращается в `None` (игнорируется целиком).
/// Значения baggage/tracestate не попадают в атрибуты и логи — они только
/// сохраняются в [`TraceContext`] для передачи доверенным апстримам.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteState {
    tracestate: Option<String>,
    baggage: Option<String>,
}

impl RemoteState {
    /// Создать состояние из сырых значений заголовков (каждое — опционально).
    pub fn new(tracestate: Option<&str>, baggage: Option<&str>) -> Self {
        Self {
            tracestate: tracestate.and_then(validate_tracestate),
            baggage: baggage.and_then(validate_baggage),
        }
    }

    fn from_validated(tracestate: Option<String>, baggage: Option<String>) -> Self {
        Self {
            tracestate,
            baggage,
        }
    }

    /// Нормализованный tracestate, если он был валиден.
    pub fn tracestate(&self) -> Option<&str> {
        self.tracestate.as_deref()
    }

    /// Нормализованный baggage, если он был валиден.
    pub fn baggage(&self) -> Option<&str> {
        self.baggage.as_deref()
    }

    /// Оба заголовка отсутствуют или были невалидны.
    pub fn is_empty(&self) -> bool {
        self.tracestate.is_none() && self.baggage.is_none()
    }
}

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
    fn disabled() -> Self {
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
    fn otlp_code(self) -> u8 {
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

fn outcome_is_error(outcome: &str) -> bool {
    !matches!(outcome, "" | "complete")
}

/// HTTP status серверной ошибки в явных атрибутах спана. Нужен для
/// tail-сохранения 5xx, у которых access-outcome может остаться `complete`
/// (тело ответа полностью отдано клиенту).
fn has_server_error_status(attributes: &[Attribute]) -> bool {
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
enum Emit {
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

    /// Строковый атрибут. Ключ статический; значение — явно безопасное.
    pub fn set_str(&mut self, key: &'static str, value: impl Into<String>) {
        if let Some(inner) = &mut self.inner {
            inner.data.attributes.push(Attribute {
                key,
                value: AttributeValue::Str(value.into()),
            });
        }
    }

    /// Целочисленный атрибут (OTLP `intValue`).
    pub fn set_i64(&mut self, key: &'static str, value: i64) {
        if let Some(inner) = &mut self.inner {
            inner.data.attributes.push(Attribute {
                key,
                value: AttributeValue::Int(value),
            });
        }
    }

    /// Булев атрибут.
    pub fn set_bool(&mut self, key: &'static str, value: bool) {
        if let Some(inner) = &mut self.inner {
            inner.data.attributes.push(Attribute {
                key,
                value: AttributeValue::Bool(value),
            });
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

fn remote_from_parent(parent: &Option<TraceContext>) -> RemoteState {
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
        Emit::Global,
    )
}

#[allow(clippy::too_many_arguments)]
fn root_span(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
    tail: TraceTail,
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
    let propagation = if remote.is_empty() {
        None
    } else {
        Some(Arc::new(Propagation {
            tracestate: remote.tracestate,
            baggage: remote.baggage,
        }))
    };
    let request_id = i64::try_from(request_id).unwrap_or(i64::MAX);
    let attributes = if recording {
        vec![Attribute {
            key: "request_id",
            value: AttributeValue::Int(request_id),
        }]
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

/// Разобранный адрес OTLP/HTTP-коллектора.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEndpoint {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Путь с query (начинается с `/`); по умолчанию `/v1/traces`.
    pub path: String,
}

impl TraceEndpoint {
    /// Разобрать `http(s)://host[:port][/path][?query]`. Учётные данные
    /// (`user:pass@`), фрагменты, пробелы и не-ASCII символы отклоняются.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.trim();
        let (https, rest) = if text
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        {
            (false, &text[7..])
        } else if text
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        {
            (true, &text[8..])
        } else {
            return Err("NGINR_TRACE_ENDPOINT: ожидается http:// или https://".to_string());
        };
        let split = rest.find(['/', '?', '#']);
        let authority = split.map_or(rest, |index| &rest[..index]);
        let raw_path = split.map_or("", |index| &rest[index..]);
        if raw_path.contains('#') {
            return Err("NGINR_TRACE_ENDPOINT: фрагмент недопустим".to_string());
        }
        if authority.is_empty() {
            return Err("NGINR_TRACE_ENDPOINT: пустой хост".to_string());
        }
        if authority.contains('@') {
            return Err("NGINR_TRACE_ENDPOINT: учётные данные в URL недопустимы".to_string());
        }
        let (host, port_text) = if let Some(stripped) = authority.strip_prefix('[') {
            let Some(end) = stripped.find(']') else {
                return Err("NGINR_TRACE_ENDPOINT: незакрытая скобка IPv6".to_string());
            };
            let after = &stripped[end + 1..];
            let port = if after.is_empty() {
                None
            } else if let Some(port) = after.strip_prefix(':') {
                Some(port)
            } else {
                return Err("NGINR_TRACE_ENDPOINT: некорректный IPv6-хост".to_string());
            };
            (&stripped[..end], port)
        } else {
            match authority.matches(':').count() {
                0 => (authority, None),
                1 => {
                    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
                    (host, Some(port))
                }
                _ => {
                    return Err("NGINR_TRACE_ENDPOINT: IPv6-хост заключите в [скобки]".to_string());
                }
            }
        };
        if host.is_empty()
            || host.bytes().any(|byte| {
                !(0x21..=0x7e).contains(&byte)
                    || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'[' | b']')
            })
        {
            return Err("NGINR_TRACE_ENDPOINT: некорректный хост".to_string());
        }
        let port = match port_text {
            None => {
                if https {
                    443
                } else {
                    80
                }
            }
            Some("") => return Err("NGINR_TRACE_ENDPOINT: пустой порт".to_string()),
            Some(text) => text
                .parse::<u16>()
                .ok()
                .filter(|&port| port != 0)
                .ok_or_else(|| "NGINR_TRACE_ENDPOINT: некорректный порт".to_string())?,
        };
        let path = if raw_path.is_empty() {
            "/v1/traces".to_string()
        } else if raw_path.starts_with('?') {
            format!("/{raw_path}")
        } else {
            raw_path.to_string()
        };
        if path.len() > 4096 || path.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
            return Err("NGINR_TRACE_ENDPOINT: некорректный путь".to_string());
        }
        Ok(TraceEndpoint {
            https,
            host: host.to_string(),
            port,
            path,
        })
    }

    fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Режим tail-сэмплирования (`NGINR_TRACE_TAIL`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TraceTail {
    /// Сохранять не-head-sampled трейсы при ошибке/обрыве/медленности/5xx
    /// (поведение по умолчанию).
    #[default]
    Errors,
    /// Head-only: не выбранные head-сэмплированием root-спаны не получают
    /// Recorder, их дочерние спаны — no-op; ID трейса/спана при этом остаются
    /// валидными в контексте root-спана.
    Off,
}

impl TraceTail {
    /// Строгое значение переменной окружения: `errors` или `off` (нижний регистр).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "errors" => Some(TraceTail::Errors),
            "off" => Some(TraceTail::Off),
            _ => None,
        }
    }

    /// Каноническое имя для логов и документации.
    pub fn as_str(self) -> &'static str {
        match self {
            TraceTail::Errors => "errors",
            TraceTail::Off => "off",
        }
    }
}

/// Формат тела OTLP/HTTP-запроса (`NGINR_TRACE_PROTOCOL`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TraceProtocol {
    /// OTLP/HTTP JSON (`application/json`) — формат по умолчанию.
    #[default]
    Json,
    /// Бинарный OTLP/HTTP protobuf (`application/x-protobuf`), ручной wire encoder.
    Protobuf,
    /// OTLP/gRPC поверх HTTP/2 (`application/grpc`), путь
    /// `/opentelemetry.proto.collector.trace.v1.TraceService/Export`.
    Grpc,
}

impl TraceProtocol {
    /// Строгое значение переменной окружения: `json`, `protobuf` или `grpc`
    /// (нижний регистр).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "json" => Some(TraceProtocol::Json),
            "protobuf" => Some(TraceProtocol::Protobuf),
            "grpc" => Some(TraceProtocol::Grpc),
            _ => None,
        }
    }

    /// Значение HTTP-заголовка `Content-Type` (`application/grpc` для gRPC).
    pub fn content_type(self) -> &'static str {
        match self {
            TraceProtocol::Json => "application/json",
            TraceProtocol::Protobuf => "application/x-protobuf",
            TraceProtocol::Grpc => "application/grpc",
        }
    }

    /// Каноническое имя для логов и документации.
    pub fn as_str(self) -> &'static str {
        match self {
            TraceProtocol::Json => "json",
            TraceProtocol::Protobuf => "protobuf",
            TraceProtocol::Grpc => "grpc",
        }
    }
}

/// Конфигурация трассировки (читается из окружения в [`init`]).
#[derive(Clone, Debug)]
pub struct TraceConfig {
    pub sample_percent: u8,
    pub slow_ms: u64,
    pub max_spans_per_trace: usize,
    pub queue_capacity: usize,
    pub timeout: Duration,
    pub endpoint: Option<TraceEndpoint>,
    pub service_name: String,
    pub protocol: TraceProtocol,
    pub tail: TraceTail,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            sample_percent: 0,
            slow_ms: DEFAULT_SLOW_MS,
            max_spans_per_trace: DEFAULT_MAX_SPANS_PER_TRACE,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            endpoint: None,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            protocol: TraceProtocol::Json,
            tail: TraceTail::Errors,
        }
    }
}

impl TraceConfig {
    /// Собирается ли трассировка (`NGINR_TRACE_SAMPLE_PERCENT > 0`).
    pub fn enabled(&self) -> bool {
        self.sample_percent > 0
    }

    /// Прочитать конфигурацию из переменных окружения процесса.
    pub fn from_env() -> Result<Self, String> {
        Self::parse(env_value)
    }

    fn parse<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Result<Option<String>, String>,
    {
        let percent = number_env(&get, "NGINR_TRACE_SAMPLE_PERCENT", 0)?;
        if percent > 100 {
            return Err(format!(
                "NGINR_TRACE_SAMPLE_PERCENT={percent}: допустимо 0..=100"
            ));
        }
        let slow_ms = number_env(&get, "NGINR_TRACE_SLOW_MS", DEFAULT_SLOW_MS)?;
        let max_spans = number_env(
            &get,
            "NGINR_TRACE_MAX_SPANS_PER_TRACE",
            DEFAULT_MAX_SPANS_PER_TRACE as u64,
        )?;
        let max_spans_per_trace = usize::try_from(max_spans)
            .unwrap_or(usize::MAX)
            .clamp(MIN_SPANS_PER_TRACE, MAX_SPANS_PER_TRACE);
        let queue_capacity = number_env(
            &get,
            "NGINR_TRACE_QUEUE_CAPACITY",
            DEFAULT_QUEUE_CAPACITY as u64,
        )?;
        let queue_capacity = usize::try_from(queue_capacity)
            .unwrap_or(usize::MAX)
            .clamp(MIN_QUEUE_CAPACITY, MAX_QUEUE_CAPACITY);
        let timeout_ms = number_env(&get, "NGINR_TRACE_TIMEOUT_MS", DEFAULT_TIMEOUT_MS)?;
        let timeout = Duration::from_millis(timeout_ms.clamp(1, MAX_TIMEOUT_MS));
        let protocol = match get("NGINR_TRACE_PROTOCOL")? {
            Some(raw) => TraceProtocol::parse(&raw).ok_or_else(|| {
                format!(
                    "NGINR_TRACE_PROTOCOL={:?}: допустимо json, protobuf или grpc",
                    raw.trim()
                )
            })?,
            None => TraceProtocol::Json,
        };
        let tail = match get("NGINR_TRACE_TAIL")? {
            Some(raw) => TraceTail::parse(&raw).ok_or_else(|| {
                format!(
                    "NGINR_TRACE_TAIL={:?}: допустимо errors или off",
                    raw.trim()
                )
            })?,
            None => TraceTail::Errors,
        };
        let endpoint = match get("NGINR_TRACE_ENDPOINT")? {
            Some(raw) if !raw.trim().is_empty() => Some(TraceEndpoint::parse(&raw)?),
            _ => None,
        };
        let service_name = match get("NGINR_TRACE_SERVICE_NAME")? {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("NGINR_TRACE_SERVICE_NAME: пустое значение".to_string());
                }
                if trimmed.chars().any(char::is_control) {
                    return Err(
                        "NGINR_TRACE_SERVICE_NAME: управляющие символы недопустимы".to_string()
                    );
                }
                trimmed.to_string()
            }
            None => DEFAULT_SERVICE_NAME.to_string(),
        };
        Ok(TraceConfig {
            sample_percent: u8::try_from(percent).unwrap_or(100),
            slow_ms,
            max_spans_per_trace,
            queue_capacity,
            timeout,
            endpoint,
            service_name,
            protocol,
            tail,
        })
    }
}

fn env_value(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name}: значение не в UTF-8")),
    }
}

fn number_env<F>(get: &F, name: &str, default: u64) -> Result<u64, String>
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    match get(name)? {
        None => Ok(default),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("{name}: пустое значение"));
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| format!("{name}: ожидается целое 0..={}", u64::MAX))
        }
    }
}

#[derive(Debug, Default)]
struct Counters {
    enqueued_traces: AtomicU64,
    exported_traces: AtomicU64,
    dropped_traces: AtomicU64,
    failed_exports: AtomicU64,
    dropped_spans: AtomicU64,
    exported_spans: AtomicU64,
}

static COUNTERS: Counters = Counters {
    enqueued_traces: AtomicU64::new(0),
    exported_traces: AtomicU64::new(0),
    dropped_traces: AtomicU64::new(0),
    failed_exports: AtomicU64::new(0),
    dropped_spans: AtomicU64::new(0),
    exported_spans: AtomicU64::new(0),
};

/// Счётчики ядра трассировки (монотонные, с момента старта процесса).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TraceStats {
    /// Включена ли трассировка на момент чтения.
    pub enabled: bool,
    /// Пачек принято в очередь worker-а.
    pub enqueued_traces: u64,
    /// Пачек успешно отправлено (2xx) или положено во внутренний буфер без endpoint.
    pub exported_traces: u64,
    /// Пачек отброшено из-за переполнения/закрытия очереди.
    pub dropped_traces: u64,
    /// Неудачных POST (сеть, таймаут, не-2xx).
    pub failed_exports: u64,
    /// Спанов отброшено из-за лимита спанов на трейс.
    pub dropped_spans: u64,
    /// Спанов в успешно экспортированных пачках.
    pub exported_spans: u64,
}

/// Снимок глобальных счётчиков трассировки.
pub fn stats() -> TraceStats {
    TraceStats {
        enabled: enabled(),
        enqueued_traces: COUNTERS.enqueued_traces.load(Ordering::Relaxed),
        exported_traces: COUNTERS.exported_traces.load(Ordering::Relaxed),
        dropped_traces: COUNTERS.dropped_traces.load(Ordering::Relaxed),
        failed_exports: COUNTERS.failed_exports.load(Ordering::Relaxed),
        dropped_spans: COUNTERS.dropped_spans.load(Ordering::Relaxed),
        exported_spans: COUNTERS.exported_spans.load(Ordering::Relaxed),
    }
}

/// Снимок внутреннего буфера последних батчей (до 64, старые вытесняются).
/// Буфер наполняется worker-ом только когда `NGINR_TRACE_ENDPOINT` не задан;
/// это тестовый/диагностический hook, в проде следует задать endpoint.
pub fn buffered_batches() -> Vec<TraceBatch> {
    BUFFER
        .get()
        .map(|cell| lock(cell).iter().cloned().collect())
        .unwrap_or_default()
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static CONFIG: OnceLock<TraceConfig> = OnceLock::new();
static INIT: Once = Once::new();
static SENDER: OnceLock<Mutex<Option<mpsc::Sender<TraceBatch>>>> = OnceLock::new();
static WORKER: OnceLock<Mutex<Option<JoinHandle<()>>>> = OnceLock::new();
static BUFFER: OnceLock<Mutex<VecDeque<TraceBatch>>> = OnceLock::new();

/// Инициализировать трассировку: один раз прочитать окружение, при
/// `NGINR_TRACE_SAMPLE_PERCENT > 0` запустить worker в текущем Tokio runtime.
/// Идемпотентна; вызывать из `main` после инициализации subscriber-а логов.
/// При некорректном окружении пишет ERROR (target `trace`) и остаётся выключенной.
/// Вне Tokio runtime включённая конфигурация тоже логирует ERROR и выключается.
pub fn init() {
    INIT.call_once(init_once);
}

fn init_once() {
    match TraceConfig::from_env() {
        Ok(config) => {
            let want_enabled = config.enabled();
            if CONFIG.set(config).is_err() {
                return;
            }
            let Some(config) = CONFIG.get() else {
                return;
            };
            if !want_enabled {
                tracing::debug!(target: "trace", "трассировка отключена: NGINR_TRACE_SAMPLE_PERCENT=0");
                return;
            }
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                tracing::error!(target: "trace", "трассировка отключена: init() вызван вне Tokio runtime");
                return;
            };
            let (sender, receiver) = mpsc::channel(config.queue_capacity);
            *lock(SENDER.get_or_init(|| Mutex::new(None))) = Some(sender);
            let worker = WorkerConfig {
                endpoint: config.endpoint.clone(),
                timeout: config.timeout,
                service_name: config.service_name.clone(),
                protocol: config.protocol,
                counters: &COUNTERS,
            };
            let join = handle.spawn(run_worker(receiver, worker));
            *lock(WORKER.get_or_init(|| Mutex::new(None))) = Some(join);
            ENABLED.store(true, Ordering::Release);
            tracing::info!(
                target: "trace",
                sample_percent = config.sample_percent,
                slow_ms = config.slow_ms,
                max_spans_per_trace = config.max_spans_per_trace,
                queue_capacity = config.queue_capacity,
                protocol = config.protocol.as_str(),
                tail = config.tail.as_str(),
                export = config.endpoint.is_some(),
                "трассировка включена"
            );
        }
        Err(err) => {
            tracing::error!(
                target: "trace",
                error = %err,
                "трассировка отключена: некорректная конфигурация"
            );
            let _ = CONFIG.set(TraceConfig::default());
        }
    }
}

/// Остановить приём новых корней, закрыть очередь и дождаться финального
/// сброса накопленных пачек, но не дольше `timeout`. Возвращает `true`, если
/// worker завершился штатно (успел сбросить очередь и HTTP-запросы).
/// Идемпотентна и безопасна вне runtime (тогда worker просто отменяется).
pub async fn shutdown(timeout: Duration) -> bool {
    ENABLED.store(false, Ordering::Release);
    if let Some(cell) = SENDER.get() {
        let sender = lock(cell).take();
        drop(sender);
    }
    let Some(cell) = WORKER.get() else {
        return true;
    };
    let Some(mut worker) = lock(cell).take() else {
        return true;
    };
    if tokio::runtime::Handle::try_current().is_err() {
        worker.abort();
        return false;
    }
    match tokio::time::timeout(timeout, &mut worker).await {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            tracing::debug!(target: "trace", error = %err, "worker трассировки завершился с ошибкой");
            false
        }
        Err(_) => {
            worker.abort();
            let _ = tokio::time::timeout(Duration::from_millis(100), &mut worker).await;
            tracing::debug!(target: "trace", "экспортёр трассировки не завершился за отведённое время");
            false
        }
    }
}

fn offer(sender: &mpsc::Sender<TraceBatch>, counters: &Counters, batch: TraceBatch) -> bool {
    match sender.try_send(batch) {
        Ok(()) => {
            counters.enqueued_traces.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(_) => {
            counters.dropped_traces.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// Неблокирующая постановка готового трейса в глобальную очередь. При
/// переполнении/закрытии очереди пачка отбрасывается и растёт `dropped_traces`.
fn enqueue_batch(batch: TraceBatch) {
    let Some(cell) = SENDER.get() else {
        COUNTERS.dropped_traces.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let guard = lock(cell);
    match guard.as_ref() {
        Some(sender) => {
            offer(sender, &COUNTERS, batch);
        }
        None => {
            COUNTERS.dropped_traces.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct WorkerConfig {
    endpoint: Option<TraceEndpoint>,
    timeout: Duration,
    service_name: String,
    protocol: TraceProtocol,
    counters: &'static Counters,
}

/// Единственный worker экспортёра: копит пачки до 64 спанов или 100 мс,
/// отправляет OTLP (JSON или protobuf), при закрытии очереди досбрасывает
/// остаток и выходит.
async fn run_worker(mut rx: mpsc::Receiver<TraceBatch>, cfg: WorkerConfig) {
    let mut pending: Vec<TraceBatch> = Vec::new();
    let mut pending_spans = 0usize;
    let mut closed = false;
    let mut interval = tokio::time::interval(BATCH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        if pending_spans >= MAX_BATCH_SPANS {
            flush_pending(&mut pending, &cfg).await;
            pending_spans = 0;
        }
        if closed {
            break;
        }
        tokio::select! {
            msg = rx.recv() => match msg {
                Some(batch) => {
                    if !pending.is_empty() && pending_spans + batch.spans.len() > MAX_BATCH_SPANS {
                        flush_pending(&mut pending, &cfg).await;
                        pending_spans = 0;
                    }
                    pending_spans += batch.spans.len();
                    pending.push(batch);
                }
                None => closed = true,
            },
            _ = interval.tick() => {
                if !pending.is_empty() {
                    flush_pending(&mut pending, &cfg).await;
                    pending_spans = 0;
                }
            }
        }
        // Забираем уже готовые пачки без ожидания, ограничивая размер POST.
        while !closed && pending_spans < MAX_BATCH_SPANS {
            match rx.try_recv() {
                Ok(batch) => {
                    if !pending.is_empty() && pending_spans + batch.spans.len() > MAX_BATCH_SPANS {
                        flush_pending(&mut pending, &cfg).await;
                        pending_spans = 0;
                    }
                    pending_spans += batch.spans.len();
                    pending.push(batch);
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    closed = true;
                    break;
                }
            }
        }
    }
    flush_pending(&mut pending, &cfg).await;
}

async fn flush_pending(pending: &mut Vec<TraceBatch>, cfg: &WorkerConfig) {
    if pending.is_empty() {
        return;
    }
    let batches = std::mem::take(pending);
    let traces = batches.len() as u64;
    let spans: u64 = batches.iter().map(|batch| batch.spans.len() as u64).sum();
    let Some(endpoint) = cfg.endpoint.as_ref() else {
        {
            let mut buffer = lock(BUFFER.get_or_init(|| Mutex::new(VecDeque::new())));
            for batch in batches {
                if buffer.len() >= BUFFERED_BATCHES {
                    buffer.pop_front();
                }
                buffer.push_back(batch);
            }
        }
        cfg.counters
            .exported_traces
            .fetch_add(traces, Ordering::Relaxed);
        cfg.counters
            .exported_spans
            .fetch_add(spans, Ordering::Relaxed);
        return;
    };
    // Общий внешний таймаут вокруг всего RPC/HTTP-запроса.
    let result = match cfg.protocol {
        TraceProtocol::Json => {
            let body = otlp_json(&batches, &cfg.service_name);
            let content_type = TraceProtocol::Json.content_type();
            tokio::time::timeout(cfg.timeout, post_otlp(endpoint, content_type, body)).await
        }
        TraceProtocol::Protobuf => {
            let body = otlp_protobuf(&batches, &cfg.service_name);
            let content_type = TraceProtocol::Protobuf.content_type();
            tokio::time::timeout(cfg.timeout, post_otlp(endpoint, content_type, body)).await
        }
        TraceProtocol::Grpc => {
            let message = otlp_protobuf(&batches, &cfg.service_name);
            tokio::time::timeout(cfg.timeout, post_grpc(endpoint, message)).await
        }
    };
    match result {
        Ok(Ok(())) => {
            cfg.counters
                .exported_traces
                .fetch_add(traces, Ordering::Relaxed);
            cfg.counters
                .exported_spans
                .fetch_add(spans, Ordering::Relaxed);
        }
        Ok(Err(reason)) => {
            cfg.counters.failed_exports.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(target: "trace", reason = %reason, "OTLP: экспорт не удался");
        }
        Err(_) => {
            cfg.counters.failed_exports.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(target: "trace", "OTLP: экспорт превысил таймаут");
        }
    }
}

/// Кодирование OTLP/HTTP JSON (`resourceSpans`). Каждая пачка — один
/// `resourceSpans` (один трейс, спаны сгруппированы по trace_id); resource
/// содержит `service.name`, scope — `nginr`. Для каждого спана добавляются
/// канонические атрибуты `outcome` и `duration_ms` (пользовательские с такими
/// ключами игнорируются), статус: `complete` => OK(1), остальное => Error(2).
pub fn otlp_json(batches: &[TraceBatch], service_name: &str) -> Vec<u8> {
    use serde_json::{json, Value};
    let resource = json!({
        "attributes": [
            { "key": "service.name", "value": { "stringValue": service_name } }
        ]
    });
    let mut resource_spans: Vec<Value> = Vec::with_capacity(batches.len());
    for batch in batches {
        if batch.spans.is_empty() {
            continue;
        }
        let spans: Vec<Value> = batch.spans.iter().map(otlp_span).collect();
        resource_spans.push(json!({
            "resource": resource.clone(),
            "scopeSpans": [{
                "scope": { "name": "nginr", "version": env!("CARGO_PKG_VERSION") },
                "spans": spans
            }]
        }));
    }
    let root = json!({ "resourceSpans": resource_spans });
    serde_json::to_vec(&root).unwrap_or_default()
}

fn otlp_span(span: &SpanData) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let mut attributes: Vec<Value> = Vec::with_capacity(span.attributes.len() + 2);
    for attribute in &span.attributes {
        // outcome и duration_ms — канонические, добавляются ядром ниже.
        if matches!(attribute.key, "outcome" | "duration_ms") {
            continue;
        }
        let value = match &attribute.value {
            AttributeValue::Str(text) => json!({ "stringValue": text }),
            AttributeValue::Int(number) => json!({ "intValue": number.to_string() }),
            AttributeValue::Bool(flag) => json!({ "boolValue": flag }),
        };
        attributes.push(json!({ "key": attribute.key, "value": value }));
    }
    attributes.push(json!({ "key": "outcome", "value": { "stringValue": span.outcome } }));
    attributes.push(json!({
        "key": "duration_ms",
        "value": { "intValue": span.duration_ms.to_string() }
    }));
    let mut object = Map::new();
    object.insert("traceId".into(), Value::String(hex(&span.trace_id)));
    object.insert("spanId".into(), Value::String(hex(&span.span_id)));
    if let Some(parent) = span.parent_span_id {
        object.insert("parentSpanId".into(), Value::String(hex(&parent)));
    }
    object.insert("flags".into(), json!(u32::from(span.trace_flags)));
    object.insert("name".into(), Value::String(span.name.to_string()));
    object.insert("kind".into(), json!(span.kind.otlp_code()));
    object.insert(
        "startTimeUnixNano".into(),
        Value::String(span.start_unix_nanos.to_string()),
    );
    object.insert(
        "endTimeUnixNano".into(),
        Value::String(span.end_unix_nanos.to_string()),
    );
    object.insert("attributes".into(), Value::Array(attributes));
    let status = if outcome_is_error(span.outcome) || has_server_error_status(&span.attributes) {
        json!({ "code": 2, "message": span.outcome })
    } else {
        json!({ "code": 1 })
    };
    object.insert("status".into(), status);
    Value::Object(object)
}

// Protobuf wire types: https://protobuf.dev/programming-guides/encoding/.
const PB_WIRE_VARINT: u32 = 0;
const PB_WIRE_FIXED64: u32 = 1;
const PB_WIRE_LEN: u32 = 2;
const PB_WIRE_FIXED32: u32 = 5;

/// Base-128 varint (для tag, length и varint-полей).
fn pb_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn pb_tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    pb_varint(out, u64::from((field << 3) | wire));
}

fn pb_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    pb_tag(out, field, PB_WIRE_VARINT);
    pb_varint(out, value);
}

fn pb_bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    pb_tag(out, field, PB_WIRE_LEN);
    pb_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn pb_string_field(out: &mut Vec<u8>, field: u32, value: &str) {
    pb_bytes_field(out, field, value.as_bytes());
}

fn pb_fixed64_field(out: &mut Vec<u8>, field: u32, value: u64) {
    pb_tag(out, field, PB_WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn pb_fixed32_field(out: &mut Vec<u8>, field: u32, value: u32) {
    pb_tag(out, field, PB_WIRE_FIXED32);
    out.extend_from_slice(&value.to_le_bytes());
}

/// `opentelemetry.proto.common.v1.AnyValue`: string_value=1, bool_value=2,
/// int_value=3. Для oneof скалярных полей нулевое значение (bool false,
/// int 0) всё равно сериализуется, чтобы значение было задано явно.
fn pb_any_value(value: &AttributeValue) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        AttributeValue::Str(text) => pb_string_field(&mut out, 1, text),
        AttributeValue::Bool(flag) => pb_varint_field(&mut out, 2, u64::from(*flag)),
        // int64 — varint с дополнением до 64 бит; отрицательные значения
        // кодируются как 10-байтовый two's complement.
        AttributeValue::Int(number) => pb_varint_field(&mut out, 3, *number as u64),
    }
    out
}

/// `KeyValue`: key=1, value=2 (AnyValue).
fn pb_key_value(key: &str, value: &AttributeValue) -> Vec<u8> {
    let mut out = Vec::new();
    pb_string_field(&mut out, 1, key);
    pb_bytes_field(&mut out, 2, &pb_any_value(value));
    out
}

/// `opentelemetry.proto.trace.v1.Span` (поля по актуальному opentelemetry-proto):
/// trace_id=1, span_id=2, trace_state=3 (пуст — опускаем), parent_span_id=4,
/// name=5, kind=6, start_time_unix_nano=7 (fixed64), end_time_unix_nano=8
/// (fixed64), attributes=9, status=15, flags=16 (fixed32).
fn pb_span(span: &SpanData) -> Vec<u8> {
    let mut out = Vec::new();
    pb_bytes_field(&mut out, 1, &span.trace_id);
    pb_bytes_field(&mut out, 2, &span.span_id);
    if let Some(parent) = span.parent_span_id {
        pb_bytes_field(&mut out, 4, &parent);
    }
    pb_string_field(&mut out, 5, span.name);
    pb_varint_field(&mut out, 6, u64::from(span.kind.otlp_code()));
    pb_fixed64_field(&mut out, 7, span.start_unix_nanos);
    pb_fixed64_field(&mut out, 8, span.end_unix_nanos);
    for attribute in &span.attributes {
        // outcome и duration_ms — канонические, добавляются ядром ниже.
        if matches!(attribute.key, "outcome" | "duration_ms") {
            continue;
        }
        pb_bytes_field(&mut out, 9, &pb_key_value(attribute.key, &attribute.value));
    }
    let outcome = AttributeValue::Str(span.outcome.to_string());
    pb_bytes_field(&mut out, 9, &pb_key_value("outcome", &outcome));
    let duration = AttributeValue::Int(i64::try_from(span.duration_ms).unwrap_or(i64::MAX));
    pb_bytes_field(&mut out, 9, &pb_key_value("duration_ms", &duration));
    // Status: message=2, code=3 (поле 1 зарезервировано в opentelemetry-proto).
    let mut status = Vec::new();
    if outcome_is_error(span.outcome) || has_server_error_status(&span.attributes) {
        pb_string_field(&mut status, 2, span.outcome);
        pb_varint_field(&mut status, 3, 2);
    } else {
        pb_varint_field(&mut status, 3, 1);
    }
    pb_bytes_field(&mut out, 15, &status);
    pb_fixed32_field(&mut out, 16, u32::from(span.trace_flags));
    out
}

/// Кодирование OTLP/HTTP protobuf (`ExportTraceServiceRequest`) вручную, без
/// внешних зависимостей.
///
/// Структура: `ExportTraceServiceRequest.resource_spans=1` (повторяется для
/// каждой непустой пачки — как `resourceSpans` в JSON);
/// `ResourceSpans.resource=1/scope_spans=2`; `Resource.attributes=1`;
/// `ScopeSpans.scope=1/spans=2`; `InstrumentationScope.name=1/version=2`.
/// Resource содержит `service.name = service_name`, scope — `nginr` и версию
/// крейта. Для каждого спана, как и в [`otlp_json`], добавляются канонические
/// атрибуты `outcome` (string) и `duration_ms` (int), а пользовательские
/// атрибуты с этими ключами игнорируются; `complete` даёт Status.code=1,
/// остальные исходы или HTTP status >=500 — Status.code=2 с message=outcome.
/// `TraceBatch.dropped_spans` в провод не кодируется (это диагностический счётчик).
pub fn otlp_protobuf(batches: &[TraceBatch], service_name: &str) -> Vec<u8> {
    let mut request = Vec::new();
    let service = AttributeValue::Str(service_name.to_string());
    let mut resource = Vec::new();
    pb_bytes_field(&mut resource, 1, &pb_key_value("service.name", &service));
    let mut scope = Vec::new();
    pb_string_field(&mut scope, 1, "nginr");
    pb_string_field(&mut scope, 2, env!("CARGO_PKG_VERSION"));
    for batch in batches {
        if batch.spans.is_empty() {
            continue;
        }
        let mut scope_spans = Vec::new();
        pb_bytes_field(&mut scope_spans, 1, &scope);
        for span in &batch.spans {
            pb_bytes_field(&mut scope_spans, 2, &pb_span(span));
        }
        let mut resource_spans = Vec::new();
        pb_bytes_field(&mut resource_spans, 1, &resource);
        pb_bytes_field(&mut resource_spans, 2, &scope_spans);
        pb_bytes_field(&mut request, 1, &resource_spans);
    }
    request
}

#[allow(deprecated)] // ring без post-quantum: как в crate::tls
fn tls_client_config(alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let versions: &[&SupportedProtocolVersion] =
        &[&rustls::version::TLS12, &rustls::version::TLS13];
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("ring поддерживает TLS 1.2 и TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

/// TLS-конфиг для OTLP/HTTP: без ALPN, чтобы не форсировать h2 для HTTP/1.1.
fn otlp_tls_client() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| tls_client_config(&[])))
}

/// TLS-конфиг для OTLP/gRPC: ALPN только h2 (gRPC требует HTTP/2).
fn grpc_tls_client() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| tls_client_config(&[b"h2"])))
}

/// TCP-соединение с коллектором (DNS + перебор адресов).
async fn otlp_tcp(endpoint: &TraceEndpoint) -> Result<TcpStream, String> {
    let addresses: Vec<_> = tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|_| "DNS: не удалось разрешить хост коллектора".to_string())?
        .collect();
    if addresses.is_empty() {
        return Err("DNS: у коллектора нет адресов".to_string());
    }
    let mut stream = None;
    for address in addresses {
        if let Ok(tcp) = TcpStream::connect(address).await {
            let _ = tcp.set_nodelay(true);
            stream = Some(tcp);
            break;
        }
    }
    stream.ok_or_else(|| "TCP: соединение с коллектором не установлено".to_string())
}

async fn otlp_tls(
    endpoint: &TraceEndpoint,
    tcp: TcpStream,
    config: Arc<ClientConfig>,
) -> Result<TlsStream<TcpStream>, String> {
    let name = ServerName::try_from(endpoint.host.clone())
        .map_err(|_| "TLS: некорректное имя сервера".to_string())?;
    TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .map_err(|_| "TLS: рукопожатие с коллектором не удалось".to_string())
}

/// Один OTLP POST; ошибки санитизированы (без тел ответов и URL-путей).
async fn post_otlp(
    endpoint: &TraceEndpoint,
    content_type: &'static str,
    body: Vec<u8>,
) -> Result<(), String> {
    let tcp = otlp_tcp(endpoint).await?;
    if endpoint.https {
        let tls = otlp_tls(endpoint, tcp, otlp_tls_client()).await?;
        post_http(TokioIo::new(tls), endpoint, content_type, body).await
    } else {
        post_http(TokioIo::new(tcp), endpoint, content_type, body).await
    }
}

async fn post_http<IO>(
    io: TokioIo<IO>,
    endpoint: &TraceEndpoint,
    content_type: &'static str,
    body: Vec<u8>,
) -> Result<(), String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::Builder::new()
        .handshake(io)
        .await
        .map_err(|_| "HTTP: рукопожатие с коллектором не удалось".to_string())?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri(endpoint.path.as_str())
        .header(header::HOST, endpoint.host_header())
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| "HTTP: некорректный запрос к коллектору".to_string())?;
    let result = match sender.send_request(request).await {
        Ok(response) => {
            let status = response.status();
            let _ = response.into_body().collect().await;
            if status.is_success() {
                Ok(())
            } else {
                Err(format!("HTTP: коллектор ответил {status}"))
            }
        }
        Err(_) => Err("HTTP: запрос к коллектору не выполнен".to_string()),
    };
    connection_task.abort();
    result
}

const GRPC_TRACE_EXPORT_PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";

/// OTLP/gRPC `TraceService/Export` поверх HTTP/2. `message` — уже
/// сериализованный protobuf `ExportTraceServiceRequest`; на провод уходит
/// gRPC-фрейм `[compressed=0][u32 BE length][message]`. Одно соединение на
/// POST. Успех — только HTTP 200 и `grpc-status: 0` (trailers или
/// trailers-only initial headers). Ошибки/статусы санитизированы, тело ответа
/// и payload не логируются.
async fn post_grpc(endpoint: &TraceEndpoint, message: Vec<u8>) -> Result<(), String> {
    let tcp = otlp_tcp(endpoint).await?;
    if endpoint.https {
        let tls = otlp_tls(endpoint, tcp, grpc_tls_client()).await?;
        grpc_rpc(TokioIo::new(tls), endpoint, message).await
    } else {
        grpc_rpc(TokioIo::new(tcp), endpoint, message).await
    }
}

async fn grpc_rpc<IO>(
    io: TokioIo<IO>,
    endpoint: &TraceEndpoint,
    message: Vec<u8>,
) -> Result<(), String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let len =
        u32::try_from(message.len()).map_err(|_| "gRPC: сообщение слишком велико".to_string())?;
    let mut framed = Vec::with_capacity(5 + message.len());
    framed.push(0); // gRPC compressed flag: identity (без сжатия)
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&message);

    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    let (mut sender, connection) = builder
        .handshake(io)
        .await
        .map_err(|_| "gRPC: HTTP/2 рукопожатие с коллектором не удалось".to_string())?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let scheme = if endpoint.https { "https" } else { "http" };
    // Путь gRPC-сервиса фиксирован; endpoint.path для gRPC игнорируется.
    let uri = format!(
        "{scheme}://{}{GRPC_TRACE_EXPORT_PATH}",
        endpoint.host_header()
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/grpc")
        .header("te", "trailers")
        .header("grpc-encoding", "identity")
        .header(
            header::USER_AGENT,
            concat!("nginr/", env!("CARGO_PKG_VERSION")),
        )
        .body(Full::new(Bytes::from(framed)))
        .map_err(|_| "gRPC: некорректный запрос к коллектору".to_string())?;
    let result = match sender.send_request(request).await {
        Ok(response) => {
            let status = response.status();
            let (parts, body) = response.into_parts();
            match body.collect().await {
                Err(_) => Err("gRPC: обрыв ответа коллектора".to_string()),
                Ok(_) if status != hyper::StatusCode::OK => {
                    Err(format!("gRPC: коллектор ответил HTTP {status}"))
                }
                Ok(collected) => {
                    // grpc-status приходит в trailers обычного ответа или в
                    // initial headers trailers-only ответа.
                    let code = collected
                        .trailers()
                        .and_then(|trailers| trailers.get("grpc-status"))
                        .or_else(|| parts.headers.get("grpc-status"))
                        .and_then(|value| value.to_str().ok())
                        .and_then(|text| text.trim().parse::<u32>().ok());
                    match code {
                        Some(0) => Ok(()),
                        Some(code) => Err(format!("gRPC: коллектор вернул grpc-status {code}")),
                        None => Err("gRPC: ответ коллектора без grpc-status".to_string()),
                    }
                }
            }
        }
        Err(_) => Err("gRPC: запрос к коллектору не выполнен".to_string()),
    };
    connection_task.abort();
    result
}

#[cfg(test)]
pub(crate) type Capture = Arc<Mutex<Vec<TraceBatch>>>;

/// Тестовый root в обход глобального `enabled()`/окружения: пишет пачки в
/// локальный capture-буфер. `local_head_sampled` — локальное head-решение
/// (как бросок процента); `sampled=1` родителя всё равно включает экспорт.
#[cfg(test)]
pub(crate) fn build_test_root(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
) -> (Span, Capture) {
    build_test_root_full(
        name,
        request_id,
        parent,
        RemoteState::default(),
        local_head_sampled,
        slow_ms,
        max_spans,
        TraceTail::Errors,
    )
}

/// Тестовый root с входящим W3C-состоянием (tracestate/baggage), tail=errors.
#[cfg(test)]
pub(crate) fn build_test_root_remote(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
) -> (Span, Capture) {
    build_test_root_full(
        name,
        request_id,
        parent,
        remote,
        local_head_sampled,
        slow_ms,
        max_spans,
        TraceTail::Errors,
    )
}

/// Тестовый root с выбранным режимом tail-сэмплирования.
#[cfg(test)]
pub(crate) fn build_test_root_tail(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
    tail: TraceTail,
) -> (Span, Capture) {
    build_test_root_full(
        name,
        request_id,
        parent,
        RemoteState::default(),
        local_head_sampled,
        slow_ms,
        max_spans,
        tail,
    )
}

/// Полный тестовый конструктор root-спана (в обход глобального enabled/env).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_test_root_full(
    name: &'static str,
    request_id: u64,
    parent: Option<TraceContext>,
    remote: RemoteState,
    local_head_sampled: bool,
    slow_ms: u64,
    max_spans: usize,
    tail: TraceTail,
) -> (Span, Capture) {
    let sink: Capture = Arc::new(Mutex::new(Vec::new()));
    let span = root_span(
        name,
        request_id,
        parent,
        remote,
        local_head_sampled,
        slow_ms,
        max_spans,
        tail,
        Emit::Capture(Arc::clone(&sink)),
    );
    (span, sink)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::net::SocketAddr;

    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const ZERO_TRACE: &str = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";
    const ZERO_SPAN: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01";

    fn attr<'a>(span: &'a SpanData, key: &str) -> Option<&'a AttributeValue> {
        span.attributes
            .iter()
            .find(|attribute| attribute.key == key)
            .map(|attribute| &attribute.value)
    }

    fn exported(capture: &Capture) -> Vec<TraceBatch> {
        lock(capture).clone()
    }

    #[test]
    fn traceparent_parses_strictly() {
        let (trace, span, flags) = parse_traceparent(TRACEPARENT).unwrap();
        assert_eq!(hex(&trace), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(hex(&span), "00f067aa0ba902b7");
        assert_eq!(flags, 0x01);

        // Верхний регистр, другая версия, лишние символы/пробелы, неверная длина.
        assert!(parse_traceparent(&TRACEPARENT.to_uppercase()).is_none());
        assert!(parse_traceparent(&TRACEPARENT.replacen("00-", "01-", 1)).is_none());
        assert!(parse_traceparent(&TRACEPARENT.replacen("00-", "ff-", 1)).is_none());
        assert!(parse_traceparent(&format!("{TRACEPARENT}-extra")).is_none());
        assert!(parse_traceparent(&format!(" {TRACEPARENT}")).is_none());
        assert!(parse_traceparent(&TRACEPARENT.replace('-', "")).is_none());
        assert!(parse_traceparent("").is_none());
        // Нулевые trace_id/span_id запрещены.
        assert!(parse_traceparent(ZERO_TRACE).is_none());
        assert!(parse_traceparent(ZERO_SPAN).is_none());
        // Не hex-символы.
        assert!(parse_traceparent(&TRACEPARENT.replacen("4bf9", "4bfg", 1)).is_none());
        // sampled=0 допустим, неизвестные биты flags сохраняются.
        let (_, _, flags) = parse_traceparent(&TRACEPARENT.replacen("-01", "-00", 1)).unwrap();
        assert_eq!(flags, 0);
        let (_, _, flags) = parse_traceparent(&TRACEPARENT.replacen("-01", "-09", 1)).unwrap();
        assert_eq!(flags, 0x09);
        // from_remote отклоняет нули и хранит span_id удалённого родителя.
        assert!(TraceContext::from_remote([0; 16], span, 1).is_none());
        assert!(TraceContext::from_remote(trace, [0; 8], 1).is_none());
        let remote = TraceContext::from_remote(trace, span, 1).unwrap();
        assert_eq!(remote.span_id, span);
        assert_eq!(remote.traceparent(), TRACEPARENT);
    }

    #[test]
    fn tracestate_validates_normalizes_and_bounds() {
        assert_eq!(
            validate_tracestate("rojo=1, congo=t61rcWkgMzE").as_deref(),
            Some("rojo=1,congo=t61rcWkgMzE")
        );
        assert_eq!(
            validate_tracestate("  a=1\t,\tb=2  ").as_deref(),
            Some("a=1,b=2")
        );
        assert_eq!(
            validate_tracestate("tenant@system=v_1-2/3").as_deref(),
            Some("tenant@system=v_1-2/3")
        );
        assert_eq!(
            validate_tracestate("rojo=hello world").as_deref(),
            Some("rojo=hello world")
        );
        assert_eq!(
            validate_tracestate("a/b*c-d_e=1").as_deref(),
            Some("a/b*c-d_e=1")
        );
        for bad in [
            "",
            "   ",
            "a",
            "=1",
            "a=",
            "a=1,",
            ",a=1",
            "a=1,,b=2",
            "A=1",
            "1a=1",
            "a=1,b=2,a=3",
            "a=1=2",
            "a=x,y",
            "a=tab\tvalue",
            "a=1\nb=2",
            "a=1\rb=2",
            "a=\u{00e9}",
            "a=b=c",
            "tenant@=1",
            "@system=1",
            "Tenant@sys=1",
            "a=1;b=2",
        ] {
            assert!(
                validate_tracestate(bad).is_none(),
                "tracestate должен быть отклонён: {bad:?}"
            );
        }
        // Значение >256 байт и заголовок >512 байт отклоняются.
        let long_value = format!("a={}", "b".repeat(257));
        assert!(validate_tracestate(&long_value).is_none());
        let thirty_two = (0..32)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            validate_tracestate(&thirty_two).as_deref(),
            Some(thirty_two.as_str())
        );
        let thirty_three = format!("{thirty_two},k32=v");
        assert!(validate_tracestate(&thirty_three).is_none());
        let too_long = (0..32)
            .map(|index| format!("k{index:02}=abcdefghijkl"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(too_long.len() > 512);
        assert!(validate_tracestate(&too_long).is_none());
    }

    #[test]
    fn baggage_validates_normalizes_and_bounds() {
        assert_eq!(
            validate_baggage("userId=alice%20smith, serverNode=DF%2028;prop=1").as_deref(),
            Some("userId=alice%20smith,serverNode=DF%2028;prop=1")
        );
        assert_eq!(validate_baggage("key=value").as_deref(), Some("key=value"));
        assert_eq!(validate_baggage("key=").as_deref(), Some("key="));
        assert_eq!(validate_baggage("a=b;flag").as_deref(), Some("a=b;flag"));
        assert_eq!(
            validate_baggage("a = b ; prop = x%2Fy ").as_deref(),
            Some("a=b;prop=x%2Fy")
        );
        assert_eq!(
            validate_baggage("a=hello%20world").as_deref(),
            Some("a=hello%20world")
        );
        for bad in [
            "",
            "   ",
            "a",
            "=b",
            "a=b,",
            ",a=b",
            "a=b,,c=d",
            "a=hello world",
            "a=%",
            "a=%2",
            "a=%ZZ",
            "a=b;",
            "a=b;;c=d",
            "a b=c",
            "a=b\nc=d",
            "a=b\rc=d",
            "a=\u{00e9}",
            "a=b;prop=%GG",
        ] {
            assert!(
                validate_baggage(bad).is_none(),
                "baggage должен быть отклонён: {bad:?}"
            );
        }
        let long = format!("a={}", "b".repeat(4096));
        assert!(long.len() > 4096);
        assert!(validate_baggage(&long).is_none());
        let too_many = (0..181)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(too_many.len() < 4096);
        assert!(validate_baggage(&too_many).is_none());
        let max_members = (0..180)
            .map(|index| format!("k{index}=v"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            validate_baggage(&max_members).as_deref(),
            Some(max_members.as_str())
        );
        // RemoteState: валидный tracestate сохраняется, невалидный baggage отбрасывается.
        let state = RemoteState::new(Some("rojo=1"), Some("a=%ZZ"));
        assert_eq!(state.tracestate(), Some("rojo=1"));
        assert_eq!(state.baggage(), None);
        assert!(!state.is_empty());
        assert!(RemoteState::new(Some("A=1"), Some("bad value")).is_empty());
        assert_eq!(RemoteState::default(), RemoteState::new(None, None));
    }

    #[tokio::test]
    async fn trace_state_and_baggage_are_preserved_and_inherited() {
        let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
        let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
        let state = RemoteState::new(Some("rojo=1, congo=2"), Some("userId=alice%20smith;prop=1"));
        assert_eq!(state.tracestate(), Some("rojo=1,congo=2"));
        assert_eq!(state.baggage(), Some("userId=alice%20smith;prop=1"));
        let with_state =
            TraceContext::from_remote_with_state(trace_id, remote_span, flags, state.clone())
                .unwrap();
        assert_eq!(with_state.tracestate.as_deref(), Some("rojo=1,congo=2"));
        assert_eq!(
            with_state.baggage.as_deref(),
            Some("userId=alice%20smith;prop=1")
        );
        // start_root_with_parent наследует состояние из parent-контекста.
        assert_eq!(remote_from_parent(&Some(with_state.clone())), state);
        assert_eq!(remote_from_parent(&None), RemoteState::default());

        let (root, captured) = build_test_root_remote(
            "http.request",
            7,
            Some(remote),
            state.clone(),
            true,
            1_000,
            8,
        );
        let root_ctx = root.context();
        assert_eq!(root_ctx.tracestate.as_deref(), Some("rojo=1,congo=2"));
        assert_eq!(
            root_ctx.baggage.as_deref(),
            Some("userId=alice%20smith;prop=1")
        );
        let scope_ctx = root_ctx.clone();
        let grandchild_ctx = in_context(scope_ctx, async move {
            let mut child = start_child("upstream.proxy.attempt", SpanKind::Client);
            let child_ctx = child.context();
            assert_eq!(child_ctx.tracestate, root_ctx.tracestate);
            assert_eq!(child_ctx.baggage, root_ctx.baggage);
            let grandchild = start_child_with(&child_ctx, "upstream.connect", SpanKind::Client);
            let grandchild_ctx = grandchild.context();
            assert_eq!(grandchild_ctx.tracestate.as_deref(), Some("rojo=1,congo=2"));
            assert_eq!(
                grandchild_ctx.baggage.as_deref(),
                Some("userId=alice%20smith;prop=1")
            );
            grandchild.finish();
            child.set_str("upstream.peer", "127.0.0.1:9");
            child.finish();
            grandchild_ctx
        })
        .await;
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].spans.len(), 3);
        assert_eq!(grandchild_ctx.tracestate.as_deref(), Some("rojo=1,congo=2"));
        // tracestate/baggage не попадают в OTLP-атрибуты.
        for span in &batches[0].spans {
            assert!(span.attributes.iter().all(|attribute| {
                !matches!(&attribute.value, AttributeValue::Str(text)
                    if text.contains("alice") || text.contains("rojo"))
            }));
        }
        // Без входящего состояния поля остаются None.
        let (root, _captured) = build_test_root("http.request", 9, None, true, 1_000, 8);
        let context = root.context();
        assert!(context.tracestate.is_none());
        assert!(context.baggage.is_none());
        drop(root);
    }

    #[tokio::test]
    async fn tail_off_is_head_only_but_keeps_context_ids() {
        let (mut root, captured) =
            build_test_root_tail("http.request", 10, None, false, 0, 8, TraceTail::Off);
        let context = root.context();
        assert!(context.is_valid());
        assert_ne!(context.trace_id, [0; 16]);
        assert_ne!(context.span_id, [0; 8]);
        assert!(!context.sampled);
        assert_eq!(context.flags, 0);
        assert!(!root.is_recording());
        assert!(!context.is_recording());
        assert!(parse_traceparent(&context.traceparent()).is_some());
        root.set_i64("http.response.status_code", 500);
        let scope_ctx = context.clone();
        let context_for_scope = context.clone();
        let returned_ctx = in_context(scope_ctx, async move {
            // in_context с контекстом без recorder прозрачен: CURRENT не появляется.
            assert!(current().is_none());
            let mut child = start_child("ignored.child", SpanKind::Internal);
            assert!(!child.is_recording());
            child.record_error("timeout");
            child.finish_with("error");
            let explicit =
                start_child_with(&context_for_scope, "ignored.explicit", SpanKind::Internal);
            assert!(!explicit.is_recording());
            explicit.finish();
            context_for_scope
        })
        .await;
        assert_eq!(returned_ctx.span_id, context.span_id);
        let ignored = root.start_child("ignored.in_hand", SpanKind::Client);
        assert!(!ignored.is_recording());
        ignored.finish();
        root.set_outcome("error");
        root.finish();
        assert!(
            exported(&captured).is_empty(),
            "tail=off не экспортирует не-sampled трейсы даже при ошибке"
        );

        // Head-sampled root в tail=off записывает детей и экспортируется.
        let (root, captured) =
            build_test_root_tail("http.request", 11, None, true, 1_000, 8, TraceTail::Off);
        assert!(root.is_recording());
        let scope_ctx = root.context();
        in_context(scope_ctx, async {
            let child = start_child("recorded.child", SpanKind::Internal);
            assert!(child.is_recording());
            child.finish();
        })
        .await;
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].spans.len(), 2);

        // sampled=1 удалённого родителя включает запись даже при local=false.
        let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
        let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
        let (root, captured) = build_test_root_tail(
            "http.request",
            12,
            Some(remote),
            false,
            1_000,
            8,
            TraceTail::Off,
        );
        assert!(root.is_recording());
        root.finish();
        assert_eq!(exported(&captured).len(), 1);

        // Дефолтный tail=errors по-прежнему сохраняет не-sampled ошибки.
        let (mut root, captured) =
            build_test_root_tail("http.request", 13, None, false, 1_000, 8, TraceTail::Errors);
        assert!(root.is_recording());
        root.set_outcome("error");
        root.finish();
        assert_eq!(exported(&captured).len(), 1);
    }

    #[tokio::test]
    async fn roundtrip_and_parent_child_contexts() {
        let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
        let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
        let (mut root, captured) =
            build_test_root("http.request", 7, Some(remote), false, 1_000, 8);
        let root_ctx = root.context();
        assert_eq!(root_ctx.trace_id, trace_id);
        assert_ne!(root_ctx.span_id, remote_span);
        assert_eq!(root_ctx.parent_span_id, Some(remote_span));
        assert_eq!(root_ctx.flags, 0x01);
        assert!(root_ctx.sampled);
        assert!(root_ctx.is_recording());
        assert!(root.is_recording());
        let parsed = parse_traceparent(&root_ctx.traceparent()).unwrap();
        assert_eq!(
            (parsed.0, parsed.1, parsed.2),
            (trace_id, root_ctx.span_id, 0x01)
        );
        assert!(current().is_none());

        let root_span_id = root_ctx.span_id;
        let scope_ctx = root_ctx.clone();
        let (attempt_ctx, connect_ctx, send_ctx) = in_context(scope_ctx, async move {
            let now = current().expect("CURRENT внутри scope");
            assert_eq!(now.span_id, root_span_id);
            assert_eq!(now.trace_id, trace_id);
            // Нулевой контекст не затирает внешний CURRENT.
            let preserved = in_context(TraceContext::disabled(), async {
                current().map(|context| context.span_id)
            })
            .await;
            assert_eq!(preserved, Some(root_span_id));

            let attempt = start_child("upstream.proxy.attempt", SpanKind::Client);
            let attempt_ctx = attempt.context();
            assert_eq!(attempt_ctx.parent_span_id, Some(root_span_id));
            assert_eq!(attempt_ctx.trace_id, trace_id);
            assert_ne!(attempt_ctx.span_id, root_span_id);
            assert!(attempt_ctx.sampled);
            // Синхронный явный родитель (как в Body::poll_frame).
            let connect = attempt.start_child("upstream.connect", SpanKind::Client);
            let connect_ctx = connect.context();
            assert_eq!(connect_ctx.parent_span_id, Some(attempt_ctx.span_id));
            connect.finish();
            // Вложенный in_context: CURRENT — attempt.
            let attempt_for_scope = attempt_ctx.clone();
            let send_ctx = in_context(attempt_ctx.clone(), async move {
                let send = start_child("upstream.send_headers", SpanKind::Client);
                let context = send.context();
                assert_eq!(context.parent_span_id, Some(attempt_for_scope.span_id));
                assert_eq!(current().unwrap().span_id, attempt_for_scope.span_id);
                send.finish();
                context
            })
            .await;
            attempt.finish();
            (attempt_ctx, connect_ctx, send_ctx)
        })
        .await;
        assert!(current().is_none());
        root.set_outcome("complete");
        root.finish();

        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        let spans = &batches[0].spans;
        assert_eq!(spans.len(), 4);
        let root_data = spans.iter().find(|s| s.name == "http.request").unwrap();
        let attempt = spans
            .iter()
            .find(|s| s.name == "upstream.proxy.attempt")
            .unwrap();
        let connect = spans.iter().find(|s| s.name == "upstream.connect").unwrap();
        let send = spans
            .iter()
            .find(|s| s.name == "upstream.send_headers")
            .unwrap();
        assert_eq!(root_data.span_id, root_span_id);
        assert_eq!(root_data.parent_span_id, Some(remote_span));
        assert_eq!(root_data.trace_flags, 0x01);
        assert_eq!(attempt.parent_span_id, Some(root_span_id));
        assert_eq!(attempt.span_id, attempt_ctx.span_id);
        assert_eq!(attempt.kind, SpanKind::Client);
        assert_eq!(connect.parent_span_id, Some(attempt_ctx.span_id));
        assert_eq!(connect.span_id, connect_ctx.span_id);
        assert_eq!(send.parent_span_id, Some(attempt_ctx.span_id));
        assert_eq!(send.span_id, send_ctx.span_id);
        assert_ne!(connect_ctx.span_id, send_ctx.span_id);
        assert!(spans.iter().all(|span| span.trace_id == trace_id));
    }

    #[test]
    fn sampling_and_should_export_are_deterministic() {
        assert!(!head_sampled(0, 0));
        assert!(head_sampled(1, 0));
        assert!(!head_sampled(1, 1));
        assert!(head_sampled(50, 49));
        assert!(!head_sampled(50, 50));
        assert!(head_sampled(99, 98));
        assert!(!head_sampled(99, 99));
        assert!(head_sampled(100, 12_345));

        let slow = 1_000;
        assert!(should_export(true, "complete", 0, slow));
        assert!(!should_export(false, "complete", 999, slow));
        assert!(should_export(false, "complete", 1_000, slow));
        assert!(should_export(false, "complete", 5_000, slow));
        assert!(should_export(false, "error", 0, slow));
        assert!(should_export(false, "aborted", 0, slow));
        assert!(should_export(false, "timeout", 1, slow));
        assert!(!should_export(false, "", 1, slow));
        assert!(should_export(false, "complete", 0, 0));
    }

    #[test]
    fn root_finish_and_drop_export_outcomes() {
        // Head-sampled complete.
        let (root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].spans.len(), 1);
        let data = &batches[0].spans[0];
        assert_eq!(data.outcome, "complete");
        assert_eq!(data.kind, SpanKind::Server);
        assert!(matches!(
            attr(data, "request_id"),
            Some(AttributeValue::Int(7))
        ));
        assert!(attr(data, "outcome").is_none());
        assert!(data.end_unix_nanos >= data.start_unix_nanos);

        // set_outcome + finish сохраняет исход.
        let (mut root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
        root.set_outcome("error");
        root.finish();
        assert_eq!(exported(&captured)[0].spans[0].outcome, "error");

        // finish_with перекрывает ранее заданный исход.
        let (mut root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
        root.set_outcome("complete");
        root.finish_with("error");
        assert_eq!(exported(&captured)[0].spans[0].outcome, "error");

        // Drop незавершённого — ровно один aborted (даже если исход был задан).
        let (mut root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
        root.set_outcome("error");
        drop(root);
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].spans.len(), 1);
        assert_eq!(batches[0].spans[0].outcome, "aborted");

        // Не sampled, complete и быстро — не экспортируется.
        let (root, captured) = build_test_root("http.request", 8, None, false, 1_000, 8);
        root.finish();
        assert!(exported(&captured).is_empty());

        // Не sampled, но error — tail-сохранение.
        let (mut root, captured) = build_test_root("http.request", 8, None, false, 1_000, 8);
        root.set_outcome("error");
        root.finish();
        assert_eq!(exported(&captured).len(), 1);
        assert_eq!(exported(&captured)[0].spans[0].outcome, "error");

        // Не sampled, но Drop/aborted — тоже экспортируется.
        let (root, captured) = build_test_root("http.request", 8, None, false, 1_000, 8);
        drop(root);
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].spans[0].outcome, "aborted");

        // Медленный: порог 0 => любой трейс считается медленным.
        let (root, captured) = build_test_root("http.request", 8, None, false, 0, 8);
        root.finish();
        assert_eq!(exported(&captured).len(), 1);
    }

    #[tokio::test]
    async fn server_error_status_is_exported_even_when_complete() {
        let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
        root.set_i64("http.response.status_code", 502);
        root.set_outcome("complete");
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        let value: Value = serde_json::from_slice(&otlp_json(&batches, "svc")).unwrap();
        let span = &value["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["status"]["code"], 2);

        // 4xx и посторонние ключи не считаются ошибкой для tail-сэмплирования.
        let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
        root.set_i64("http.response.status_code", 404);
        root.finish();
        assert!(exported(&captured).is_empty());
        let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
        root.set_i64("status", 503);
        root.finish();
        assert!(exported(&captured).is_empty());
        // Историческое имя атрибута тоже понимаем.
        let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
        root.set_i64("http.status_code", 500);
        root.finish();
        assert_eq!(exported(&captured).len(), 1);
        // Атрибут ребёнка не влияет на решение по root.
        let (root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
        let scope = root.context();
        in_context(scope, async {
            let mut child = start_child("child", SpanKind::Client);
            child.set_i64("http.response.status_code", 503);
            child.finish();
        })
        .await;
        root.finish();
        assert!(exported(&captured).is_empty());
    }

    #[tokio::test]
    async fn unfinished_children_are_recorded_as_aborted_once() {
        let (root, captured) = build_test_root("http.request", 1, None, true, 1_000, 8);
        let scope = root.context();
        let root_span_id = scope.span_id;
        in_context(scope, async {
            let mut finished = start_child("finished", SpanKind::Internal);
            finished.set_str("note", "ok");
            finished.finish();
            let abandoned = start_child("abandoned", SpanKind::Client);
            drop(abandoned);
            let mut error = start_child("failed", SpanKind::Client);
            error.record_error("timeout");
            error.finish();
        })
        .await;
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        let spans = &batches[0].spans;
        assert_eq!(spans.len(), 4);
        let finished = spans.iter().find(|s| s.name == "finished").unwrap();
        assert_eq!(finished.outcome, "complete");
        assert_eq!(
            attr(finished, "note"),
            Some(&AttributeValue::Str("ok".into()))
        );
        let abandoned = spans.iter().find(|s| s.name == "abandoned").unwrap();
        assert_eq!(abandoned.outcome, "aborted");
        let failed = spans.iter().find(|s| s.name == "failed").unwrap();
        assert_eq!(failed.outcome, "error");
        assert_eq!(attr(failed, "error"), Some(&AttributeValue::Bool(true)));
        assert_eq!(
            attr(failed, "error.kind"),
            Some(&AttributeValue::Str("timeout".into()))
        );
        assert_eq!(abandoned.parent_span_id, Some(root_span_id));
        // Ровно по одному span на имя — Drop не записал abandoned дважды.
        assert_eq!(spans.iter().filter(|s| s.name == "abandoned").count(), 1);
    }

    #[tokio::test]
    async fn recorder_bounds_spans_and_exports_late_children() {
        let dropped_before = stats().dropped_spans;
        let (root, captured) = build_test_root("http.request", 3, None, true, 1_000, 3);
        let scope = root.context();
        in_context(scope, async {
            for index in 0..4 {
                let mut child = start_child("child", SpanKind::Internal);
                child.set_i64("index", index);
                child.finish();
            }
        })
        .await;
        root.finish();
        {
            let batches = exported(&captured);
            assert_eq!(batches.len(), 1);
            let spans = &batches[0].spans;
            // Лимит 3 включает root: root + два первых ребёнка.
            assert_eq!(spans.len(), 3);
            assert_eq!(batches[0].dropped_spans, 2);
            let indices: Vec<i64> = spans
                .iter()
                .filter_map(|span| match attr(span, "index") {
                    Some(AttributeValue::Int(index)) => Some(*index),
                    _ => None,
                })
                .collect();
            assert_eq!(indices, vec![0, 1]);
        }
        assert_eq!(stats().dropped_spans - dropped_before, 2);

        // Поздний ребёнок после root.finish => отдельная пачка с тем же trace_id.
        let (root, captured) = build_test_root("http.request", 4, None, true, 1_000, 8);
        let scope = root.context();
        let root_span_id = scope.span_id;
        let trace_id = scope.trace_id;
        root.finish();
        assert_eq!(exported(&captured).len(), 1);
        in_context(scope.clone(), async {
            let mut late = start_child("background.task", SpanKind::Internal);
            late.set_bool("background", true);
            late.finish();
        })
        .await;
        let late_direct = start_child_with(&scope, "background.direct", SpanKind::Internal);
        late_direct.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 3);
        for batch in &batches[1..] {
            assert_eq!(batch.spans.len(), 1);
            let late = &batch.spans[0];
            assert_eq!(late.trace_id, trace_id);
            assert_eq!(late.parent_span_id, Some(root_span_id));
            assert!(matches!(late.name, "background.task" | "background.direct"));
        }

        // Если root не был экспортирован, поздние дети отбрасываются.
        let (root, captured) = build_test_root("http.request", 5, None, false, 1_000, 8);
        let scope = root.context();
        root.finish();
        in_context(scope.clone(), async {
            let late = start_child("late", SpanKind::Internal);
            late.finish();
        })
        .await;
        let late = start_child_with(&scope, "late.direct", SpanKind::Internal);
        late.finish();
        assert!(exported(&captured).is_empty());
    }

    #[tokio::test]
    async fn otlp_json_matches_otlp_http_shape() {
        let remote_line = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
        let (trace_id, remote_span, flags) = parse_traceparent(remote_line).unwrap();
        let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
        let (mut root, captured) =
            build_test_root("http.request", 42, Some(remote), false, 1_000, 8);
        let root_ctx = root.context();
        assert!(!root_ctx.sampled);
        assert_eq!(root_ctx.flags, 0);
        root.set_str("http.request.method", "GET");
        root.set_i64("http.response.status_code", 502);
        root.set_bool("smoke", true);
        root.record_error("upstream_reset");
        let scope = root.context();
        in_context(scope, async {
            let mut child = start_child("upstream.proxy.attempt", SpanKind::Client);
            child.set_str("upstream.peer", "127.0.0.1:9000");
            child.set_i64("http.response.status_code", 502);
            child.set_bool("reused_connection", false);
            child.set_str("canary", "a\"b\\c\nline");
            child.finish_with("timeout");
        })
        .await;
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].spans.len(), 2);

        let bytes = otlp_json(&batches, "my-service");
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        let resource_spans = value["resourceSpans"].as_array().unwrap();
        assert_eq!(resource_spans.len(), 1);
        let resource_attrs = resource_spans[0]["resource"]["attributes"]
            .as_array()
            .unwrap();
        assert!(resource_attrs
            .iter()
            .any(|a| a["key"] == "service.name" && a["value"]["stringValue"] == "my-service"));
        let scopes = resource_spans[0]["scopeSpans"].as_array().unwrap();
        assert_eq!(scopes.len(), 1);
        assert_eq!(scopes[0]["scope"]["name"], "nginr");
        assert_eq!(scopes[0]["scope"]["version"], env!("CARGO_PKG_VERSION"));
        let spans = scopes[0]["spans"].as_array().unwrap();
        assert_eq!(spans.len(), 2);
        let root_json = spans.iter().find(|s| s["name"] == "http.request").unwrap();
        let child_json = spans
            .iter()
            .find(|s| s["name"] == "upstream.proxy.attempt")
            .unwrap();
        assert_eq!(root_json["traceId"], hex(&trace_id));
        assert_eq!(root_json["traceId"].as_str().unwrap().len(), 32);
        assert_eq!(root_json["spanId"], hex(&root_ctx.span_id));
        assert_eq!(root_json["spanId"].as_str().unwrap().len(), 16);
        assert_eq!(root_json["parentSpanId"], hex(&remote_span));
        assert_eq!(root_json["kind"], 2);
        assert_eq!(child_json["kind"], 3);
        assert_eq!(child_json["traceId"], hex(&trace_id));
        assert_eq!(child_json["parentSpanId"], hex(&root_ctx.span_id));
        assert_eq!(child_json["flags"], 0);
        let start = root_json["startTimeUnixNano"].as_str().unwrap();
        let end = root_json["endTimeUnixNano"].as_str().unwrap();
        assert!(start.parse::<u64>().unwrap() > 0);
        assert!(end.parse::<u64>().unwrap() >= start.parse::<u64>().unwrap());
        assert_eq!(root_json["status"]["code"], 2);
        assert_eq!(root_json["status"]["message"], "error");
        assert_eq!(child_json["status"]["code"], 2);
        assert_eq!(child_json["status"]["message"], "timeout");

        let attrs = root_json["attributes"].as_array().unwrap();
        let find = |attrs: &Vec<Value>, key: &str| {
            attrs
                .iter()
                .find(|attribute| attribute["key"] == key)
                .cloned()
        };
        assert_eq!(
            find(attrs, "request_id").unwrap()["value"]["intValue"],
            "42"
        );
        assert_eq!(
            find(attrs, "http.response.status_code").unwrap()["value"]["intValue"],
            "502"
        );
        assert_eq!(find(attrs, "smoke").unwrap()["value"]["boolValue"], true);
        assert_eq!(
            find(attrs, "http.request.method").unwrap()["value"]["stringValue"],
            "GET"
        );
        assert_eq!(
            find(attrs, "outcome").unwrap()["value"]["stringValue"],
            "error"
        );
        assert!(find(attrs, "duration_ms").unwrap()["value"]["intValue"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .is_ok());
        assert_eq!(attrs.iter().filter(|a| a["key"] == "outcome").count(), 1);
        assert_eq!(
            attrs.iter().filter(|a| a["key"] == "duration_ms").count(),
            1
        );
        let child_attrs = child_json["attributes"].as_array().unwrap();
        assert_eq!(
            find(child_attrs, "canary").unwrap()["value"]["stringValue"],
            "a\"b\\c\nline"
        );
        assert_eq!(
            find(child_attrs, "reused_connection").unwrap()["value"]["boolValue"],
            false
        );
        assert_eq!(
            find(child_attrs, "upstream.peer").unwrap()["value"]["stringValue"],
            "127.0.0.1:9000"
        );
        assert_eq!(
            find(child_attrs, "outcome").unwrap()["value"]["stringValue"],
            "timeout"
        );

        // Root без родителя: parentSpanId отсутствует, complete => OK, kind=2.
        let (root, captured) = build_test_root("http.request", 43, None, true, 1_000, 8);
        root.finish();
        let ok_batches = exported(&captured);
        let ok_value: Value = serde_json::from_slice(&otlp_json(&ok_batches, "svc")).unwrap();
        let ok_span = &ok_value["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert!(ok_span.get("parentSpanId").is_none());
        assert_eq!(ok_span["status"]["code"], 1);
        assert_eq!(ok_span["kind"], 2);
        assert_eq!(
            ok_span["attributes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|a| a["key"] == "outcome")
                .count(),
            1
        );
        // Несколько пачек => несколько resourceSpans.
        let mut all = batches.clone();
        all.extend(ok_batches);
        let combined: Value = serde_json::from_slice(&otlp_json(&all, "svc")).unwrap();
        assert_eq!(combined["resourceSpans"].as_array().unwrap().len(), 2);
        // Пустой набор => пустой resourceSpans, валидный JSON.
        let empty: Value = serde_json::from_slice(&otlp_json(&[], "svc")).unwrap();
        assert_eq!(empty["resourceSpans"].as_array().unwrap().len(), 0);
    }

    /// Значение protobuf-поля, декодированное маленьким тестовым декодером.
    #[derive(Debug, Clone, PartialEq)]
    enum PB {
        Varint(u64),
        Fixed64(u64),
        Fixed32(u32),
        Bytes(Vec<u8>),
    }

    #[derive(Debug, Clone, PartialEq)]
    enum PBValue {
        Str(String),
        Bool(bool),
        Int(i64),
    }

    fn pb_read_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
        let mut value = 0u64;
        for (index, &byte) in bytes.iter().enumerate() {
            assert!(index < 10, "varint длиннее 10 байт");
            value |= u64::from(byte & 0x7f) << (7 * index);
            if byte & 0x80 == 0 {
                return Some((value, &bytes[index + 1..]));
            }
        }
        None
    }

    /// Полный wire-decode сообщения в список (field_number, value).
    fn pb_fields(mut bytes: &[u8]) -> Vec<(u32, PB)> {
        let mut fields = Vec::new();
        while !bytes.is_empty() {
            let (tag, rest) = pb_read_varint(bytes).expect("tag");
            bytes = rest;
            let field = (tag >> 3) as u32;
            let value = match tag & 0x07 {
                0 => {
                    let (value, rest) = pb_read_varint(bytes).expect("varint");
                    bytes = rest;
                    PB::Varint(value)
                }
                1 => {
                    assert!(bytes.len() >= 8, "усечённое fixed64");
                    let value = u64::from_le_bytes(bytes[..8].try_into().unwrap());
                    bytes = &bytes[8..];
                    PB::Fixed64(value)
                }
                2 => {
                    let (len, rest) = pb_read_varint(bytes).expect("length");
                    bytes = rest;
                    let len = usize::try_from(len).expect("длина помещается в usize");
                    assert!(bytes.len() >= len, "усечённое length-delimited поле");
                    let value = bytes[..len].to_vec();
                    bytes = &bytes[len..];
                    PB::Bytes(value)
                }
                5 => {
                    assert!(bytes.len() >= 4, "усечённое fixed32");
                    let value = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                    bytes = &bytes[4..];
                    PB::Fixed32(value)
                }
                other => panic!("неожиданный wire type {other}"),
            };
            fields.push((field, value));
        }
        fields
    }

    fn pb_bytes(fields: &[(u32, PB)], field: u32) -> Vec<&[u8]> {
        fields
            .iter()
            .filter(|(number, _)| *number == field)
            .filter_map(|(_, value)| match value {
                PB::Bytes(bytes) => Some(bytes.as_slice()),
                _ => None,
            })
            .collect()
    }

    fn pb_first_bytes(fields: &[(u32, PB)], field: u32) -> &[u8] {
        let all = pb_bytes(fields, field);
        assert_eq!(all.len(), 1, "ожидалось ровно одно поле {field}");
        all[0]
    }

    fn pb_str(fields: &[(u32, PB)], field: u32) -> String {
        String::from_utf8(pb_first_bytes(fields, field).to_vec()).expect("UTF-8 в строковом поле")
    }

    fn pb_varint(fields: &[(u32, PB)], field: u32) -> Option<u64> {
        fields
            .iter()
            .find(|(number, _)| *number == field)
            .and_then(|(_, value)| match value {
                PB::Varint(number) => Some(*number),
                _ => None,
            })
    }

    fn pb_fixed64(fields: &[(u32, PB)], field: u32) -> Option<u64> {
        fields
            .iter()
            .find(|(number, _)| *number == field)
            .and_then(|(_, value)| match value {
                PB::Fixed64(number) => Some(*number),
                _ => None,
            })
    }

    fn pb_fixed32(fields: &[(u32, PB)], field: u32) -> Option<u32> {
        fields
            .iter()
            .find(|(number, _)| *number == field)
            .and_then(|(_, value)| match value {
                PB::Fixed32(number) => Some(*number),
                _ => None,
            })
    }

    /// AnyValue: string_value=1, bool_value=2, int_value=3.
    fn pb_any_value(bytes: &[u8]) -> PBValue {
        let fields = pb_fields(bytes);
        if let Some(text) = pb_bytes(&fields, 1).first() {
            PBValue::Str(String::from_utf8(text.to_vec()).expect("UTF-8 AnyValue.string_value"))
        } else if let Some(flag) = pb_varint(&fields, 2) {
            PBValue::Bool(flag != 0)
        } else if let Some(number) = pb_varint(&fields, 3) {
            PBValue::Int(number as i64)
        } else {
            panic!("неизвестный AnyValue: {fields:?}");
        }
    }

    /// Все KeyValue-атрибуты repeated-поля `field` в виде (key, value).
    fn pb_attrs(fields: &[(u32, PB)], field: u32) -> Vec<(String, PBValue)> {
        pb_bytes(fields, field)
            .into_iter()
            .map(|bytes| {
                let entry = pb_fields(bytes);
                (pb_str(&entry, 1), pb_any_value(pb_first_bytes(&entry, 2)))
            })
            .collect()
    }

    fn pb_attr(attrs: &[(String, PBValue)], key: &str) -> Option<PBValue> {
        attrs
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }

    #[tokio::test]
    async fn otlp_protobuf_encodes_resource_scope_and_span_fields() {
        // ВАЖНО: актуальный opentelemetry-proto: Status.message=2, Status.code=3
        // (поле 1 зарезервировано), а не code=1.
        let remote_line = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
        let (trace_id, remote_span, flags) = parse_traceparent(remote_line).unwrap();
        let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
        let (mut root, captured) =
            build_test_root("http.request", 42, Some(remote), false, 1_000, 8);
        let root_ctx = root.context();
        root.set_str("http.request.method", "GET");
        root.set_i64("http.response.status_code", 502);
        root.set_bool("smoke", true);
        // Пользовательские outcome/duration_ms должны игнорироваться.
        root.set_str("outcome", "user-outcome");
        root.set_i64("duration_ms", 777_777);
        root.record_error("upstream_reset");
        let scope = root.context();
        in_context(scope, async {
            let mut child = start_child("upstream.proxy.attempt", SpanKind::Client);
            child.set_str("upstream.peer", "127.0.0.1:9000");
            child.set_i64("http.response.status_code", 502);
            child.set_bool("reused_connection", false);
            child.set_bool("disabled_flag", false);
            child.set_i64("delta", -5);
            child.set_str("canary", "a\"b\\c\nline");
            child.finish_with("timeout");
        })
        .await;
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        let spans = &batches[0].spans;
        assert_eq!(spans.len(), 2);
        let root_data = spans.iter().find(|s| s.name == "http.request").unwrap();
        let child_data = spans
            .iter()
            .find(|s| s.name == "upstream.proxy.attempt")
            .unwrap();

        let wire = otlp_protobuf(&batches, "my-service");
        let request = pb_fields(&wire);
        assert_eq!(request.len(), 1);
        assert_eq!(request[0].0, 1);
        let resource_spans = pb_bytes(&request, 1);
        assert_eq!(resource_spans.len(), 1);
        let rs = pb_fields(resource_spans[0]);
        assert!(
            rs.iter().all(|(field, _)| matches!(field, 1 | 2)),
            "ResourceSpans содержит только resource и scope_spans: {rs:?}"
        );
        // Resource.attributes -> service.name (кастомное имя).
        let resource = pb_fields(pb_first_bytes(&rs, 1));
        assert_eq!(
            pb_attrs(&resource, 1),
            vec![(
                "service.name".to_string(),
                PBValue::Str("my-service".to_string())
            )]
        );
        // ScopeSpans: scope (name/version) + spans.
        let scope_spans = pb_fields(pb_first_bytes(&rs, 2));
        assert!(scope_spans.iter().all(|(field, _)| matches!(field, 1 | 2)));
        let scope_fields = pb_fields(pb_first_bytes(&scope_spans, 1));
        assert_eq!(pb_str(&scope_fields, 1), "nginr");
        assert_eq!(pb_str(&scope_fields, 2), env!("CARGO_PKG_VERSION"));
        assert_eq!(scope_fields.len(), 2);
        let encoded_spans = pb_bytes(&scope_spans, 2);
        assert_eq!(encoded_spans.len(), 2);
        let decoded: Vec<Vec<(u32, PB)>> =
            encoded_spans.iter().map(|bytes| pb_fields(bytes)).collect();
        let root_pb = decoded
            .iter()
            .find(|fields| pb_str(fields, 5) == "http.request")
            .unwrap();
        let child_pb = decoded
            .iter()
            .find(|fields| pb_str(fields, 5) == "upstream.proxy.attempt")
            .unwrap();

        // Сырые байты идентификаторов: trace_id 16, span_id 8, parent 8.
        assert_eq!(pb_first_bytes(root_pb, 1), &trace_id[..]);
        assert_eq!(pb_first_bytes(root_pb, 1).len(), 16);
        assert_eq!(pb_first_bytes(root_pb, 2), &root_ctx.span_id[..]);
        assert_eq!(pb_first_bytes(root_pb, 2).len(), 8);
        assert_eq!(pb_first_bytes(root_pb, 4), &remote_span[..]);
        assert_eq!(pb_first_bytes(root_pb, 4).len(), 8);
        assert_eq!(pb_first_bytes(child_pb, 1), &trace_id[..]);
        assert_eq!(pb_first_bytes(child_pb, 4), &root_ctx.span_id[..]);
        assert_ne!(pb_first_bytes(child_pb, 2), &root_ctx.span_id[..]);
        assert_eq!(pb_first_bytes(child_pb, 2).len(), 8);
        // trace_state пуст и не сериализуется.
        for fields in [root_pb, child_pb] {
            assert!(pb_bytes(fields, 3).is_empty());
            assert!(fields.iter().all(|(field, _)| !(10..=14).contains(field)));
        }
        // Имена, kind (root Server=2, child Client=3), времена fixed64.
        assert_eq!(pb_str(root_pb, 5), "http.request");
        assert_eq!(pb_str(child_pb, 5), "upstream.proxy.attempt");
        assert_eq!(pb_varint(root_pb, 6), Some(2));
        assert_eq!(pb_varint(child_pb, 6), Some(3));
        assert_eq!(pb_fixed64(root_pb, 7), Some(root_data.start_unix_nanos));
        assert_eq!(pb_fixed64(root_pb, 8), Some(root_data.end_unix_nanos));
        assert!(root_data.end_unix_nanos >= root_data.start_unix_nanos);
        assert_eq!(pb_fixed64(child_pb, 7), Some(child_data.start_unix_nanos));
        assert_eq!(pb_fixed64(child_pb, 8), Some(child_data.end_unix_nanos));
        assert_ne!(root_data.start_unix_nanos, 0);
        // trace_flags как fixed32 (unsampled => 0).
        assert_eq!(pb_fixed32(root_pb, 16), Some(0));
        assert_eq!(pb_fixed32(child_pb, 16), Some(0));
        // Status submessage: message=2, code=3.
        let root_status = pb_fields(pb_first_bytes(root_pb, 15));
        assert_eq!(pb_varint(&root_status, 3), Some(2));
        assert_eq!(pb_str(&root_status, 2), "error");
        assert_eq!(root_status.len(), 2);
        let child_status = pb_fields(pb_first_bytes(child_pb, 15));
        assert_eq!(pb_varint(&child_status, 3), Some(2));
        assert_eq!(pb_str(&child_status, 2), "timeout");
        assert_eq!(child_status.len(), 2);
        // Атрибуты спанов: String/Int/Bool + канонические outcome/duration_ms.
        let root_attrs = pb_attrs(root_pb, 9);
        assert_eq!(pb_attr(&root_attrs, "request_id"), Some(PBValue::Int(42)));
        assert_eq!(
            pb_attr(&root_attrs, "http.request.method"),
            Some(PBValue::Str("GET".to_string()))
        );
        assert_eq!(
            pb_attr(&root_attrs, "http.response.status_code"),
            Some(PBValue::Int(502))
        );
        assert_eq!(pb_attr(&root_attrs, "smoke"), Some(PBValue::Bool(true)));
        assert_eq!(pb_attr(&root_attrs, "error"), Some(PBValue::Bool(true)));
        assert_eq!(
            pb_attr(&root_attrs, "error.kind"),
            Some(PBValue::Str("upstream_reset".to_string()))
        );
        assert_eq!(
            pb_attr(&root_attrs, "outcome"),
            Some(PBValue::Str("error".to_string()))
        );
        assert_eq!(
            pb_attr(&root_attrs, "duration_ms"),
            Some(PBValue::Int(root_data.duration_ms as i64))
        );
        assert_eq!(
            root_attrs
                .iter()
                .filter(|(key, _)| key == "outcome")
                .count(),
            1
        );
        assert_eq!(
            root_attrs
                .iter()
                .filter(|(key, _)| key == "duration_ms")
                .count(),
            1
        );
        assert!(!root_attrs
            .iter()
            .any(|(_, value)| *value == PBValue::Str("user-outcome".to_string())));

        let child_attrs = pb_attrs(child_pb, 9);
        assert_eq!(
            pb_attr(&child_attrs, "upstream.peer"),
            Some(PBValue::Str("127.0.0.1:9000".to_string()))
        );
        assert_eq!(
            pb_attr(&child_attrs, "http.response.status_code"),
            Some(PBValue::Int(502))
        );
        assert_eq!(
            pb_attr(&child_attrs, "reused_connection"),
            Some(PBValue::Bool(false))
        );
        assert_eq!(
            pb_attr(&child_attrs, "disabled_flag"),
            Some(PBValue::Bool(false))
        );
        assert_eq!(pb_attr(&child_attrs, "delta"), Some(PBValue::Int(-5)));
        assert_eq!(
            pb_attr(&child_attrs, "canary"),
            Some(PBValue::Str("a\"b\\c\nline".to_string()))
        );
        assert_eq!(
            pb_attr(&child_attrs, "outcome"),
            Some(PBValue::Str("timeout".to_string()))
        );
        assert_eq!(
            pb_attr(&child_attrs, "duration_ms"),
            Some(PBValue::Int(child_data.duration_ms as i64))
        );
        assert_eq!(
            child_attrs
                .iter()
                .filter(|(key, _)| key == "outcome")
                .count(),
            1
        );

        // Root без родителя, head-sampled, complete: parentSpanId отсутствует,
        // flags=1, kind=2, Status.code=1 без message.
        let (root, captured) = build_test_root("http.request", 43, None, true, 1_000, 8);
        root.finish();
        let ok_batches = exported(&captured);
        let ok_wire = otlp_protobuf(&ok_batches, "svc");
        let ok_request = pb_fields(&ok_wire);
        assert_eq!(pb_bytes(&ok_request, 1).len(), 1);
        let ok_rs = pb_fields(pb_first_bytes(&ok_request, 1));
        let ok_resource = pb_fields(pb_first_bytes(&ok_rs, 1));
        assert_eq!(
            pb_attrs(&ok_resource, 1),
            vec![("service.name".to_string(), PBValue::Str("svc".to_string()))]
        );
        let ok_scope = pb_fields(pb_first_bytes(&ok_rs, 2));
        let ok_spans = pb_bytes(&ok_scope, 2);
        assert_eq!(ok_spans.len(), 1);
        let ok_span = pb_fields(ok_spans[0]);
        assert!(pb_bytes(&ok_span, 4).is_empty());
        assert_eq!(pb_fixed32(&ok_span, 16), Some(1));
        assert_eq!(pb_varint(&ok_span, 6), Some(2));
        let ok_status = pb_fields(pb_first_bytes(&ok_span, 15));
        assert_eq!(pb_varint(&ok_status, 3), Some(1));
        assert!(pb_bytes(&ok_status, 2).is_empty());
        assert_eq!(pb_str(&ok_span, 5), "http.request");
        assert_eq!(
            pb_attr(&pb_attrs(&ok_span, 9), "outcome"),
            Some(PBValue::Str("complete".to_string()))
        );

        // Несколько пачек => несколько ResourceSpans верхнего уровня.
        let mut all = batches.clone();
        all.extend(ok_batches.clone());
        let combined = pb_fields(&otlp_protobuf(&all, "svc"));
        assert_eq!(pb_bytes(&combined, 1).len(), 2);
        // Пустой вход и пачка без спанов не дают ни одного поля.
        assert!(otlp_protobuf(&[], "svc").is_empty());
        assert!(otlp_protobuf(
            &[TraceBatch {
                spans: Vec::new(),
                dropped_spans: 3
            }],
            "svc"
        )
        .is_empty());
        // dropped_spans — диагностический счётчик, в провод не кодируется.
        let mut with_dropped = ok_batches.clone();
        with_dropped[0].dropped_spans = 99;
        assert_eq!(otlp_protobuf(&with_dropped, "svc"), ok_wire);
        // JSON-формат по умолчанию остался прежним и не смешивается с protobuf.
        let json_bytes = otlp_json(&ok_batches, "svc");
        assert_eq!(json_bytes.first(), Some(&b'{'));
        let json_value: Value = serde_json::from_slice(&json_bytes).unwrap();
        assert_eq!(
            json_value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
            "http.request"
        );
        assert_ne!(ok_wire, json_bytes);
    }

    #[test]
    fn config_parses_env_and_clamps_values() {
        fn lookup<'a>(
            pairs: &'a [(&'a str, &'a str)],
        ) -> impl Fn(&str) -> Result<Option<String>, String> + 'a {
            move |name| {
                Ok(pairs
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_string()))
            }
        }
        let cfg = TraceConfig::parse(lookup(&[])).unwrap();
        assert_eq!(cfg.sample_percent, 0);
        assert!(!cfg.enabled());
        assert_eq!(cfg.slow_ms, 1_000);
        assert_eq!(cfg.max_spans_per_trace, 64);
        assert_eq!(cfg.queue_capacity, 1024);
        assert_eq!(cfg.timeout, Duration::from_millis(2_000));
        assert_eq!(cfg.endpoint, None);
        assert_eq!(cfg.service_name, "nginr");
        assert_eq!(cfg.protocol, TraceProtocol::Json);
        assert_eq!(cfg.tail, TraceTail::Errors);
        assert_eq!(TraceConfig::default().endpoint, None);
        assert_eq!(TraceConfig::default().protocol, TraceProtocol::Json);
        assert_eq!(TraceConfig::default().tail, TraceTail::Errors);

        let cfg = TraceConfig::parse(lookup(&[
            ("NGINR_TRACE_SAMPLE_PERCENT", "25"),
            ("NGINR_TRACE_SLOW_MS", "500"),
            ("NGINR_TRACE_MAX_SPANS_PER_TRACE", "4"),
            ("NGINR_TRACE_QUEUE_CAPACITY", "1"),
            ("NGINR_TRACE_TIMEOUT_MS", "0"),
            ("NGINR_TRACE_ENDPOINT", "http://127.0.0.1:4318"),
            ("NGINR_TRACE_SERVICE_NAME", " api "),
            ("NGINR_TRACE_PROTOCOL", "protobuf"),
            ("NGINR_TRACE_TAIL", "off"),
        ]))
        .unwrap();
        assert_eq!(cfg.sample_percent, 25);
        assert!(cfg.enabled());
        assert_eq!(cfg.slow_ms, 500);
        assert_eq!(cfg.max_spans_per_trace, 4);
        assert_eq!(cfg.queue_capacity, 16);
        assert_eq!(cfg.timeout, Duration::from_millis(1));
        assert_eq!(cfg.service_name, "api");
        assert_eq!(cfg.protocol, TraceProtocol::Protobuf);
        assert_eq!(cfg.tail, TraceTail::Off);
        let endpoint = cfg.endpoint.unwrap();
        assert_eq!(
            endpoint,
            TraceEndpoint {
                https: false,
                host: "127.0.0.1".into(),
                port: 4318,
                path: "/v1/traces".into()
            }
        );
        assert_eq!(endpoint.host_header(), "127.0.0.1:4318");

        let endpoint =
            TraceEndpoint::parse("HTTPS://collector.example/otlp/v1/traces?x=1").unwrap();
        assert_eq!(
            endpoint,
            TraceEndpoint {
                https: true,
                host: "collector.example".into(),
                port: 443,
                path: "/otlp/v1/traces?x=1".into()
            }
        );
        assert_eq!(endpoint.host_header(), "collector.example");
        let v6 = TraceEndpoint::parse("http://[::1]:4318").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.host_header(), "[::1]:4318");
        let query = TraceEndpoint::parse("http://example:4318?foo=bar").unwrap();
        assert_eq!(query.path, "/?foo=bar");

        let cfg = TraceConfig::parse(lookup(&[
            ("NGINR_TRACE_SAMPLE_PERCENT", "1"),
            ("NGINR_TRACE_MAX_SPANS_PER_TRACE", "999999"),
            ("NGINR_TRACE_QUEUE_CAPACITY", "999999"),
            ("NGINR_TRACE_TIMEOUT_MS", "999999999"),
        ]))
        .unwrap();
        assert_eq!(cfg.max_spans_per_trace, 4_096);
        assert_eq!(cfg.queue_capacity, 65_536);
        assert_eq!(cfg.timeout, Duration::from_millis(600_000));
        let cfg = TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "100")])).unwrap();
        assert_eq!(cfg.sample_percent, 100);
        assert!(cfg.enabled());
        assert_eq!(
            TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "json")]))
                .unwrap()
                .protocol,
            TraceProtocol::Json
        );
        assert_eq!(TraceProtocol::parse("json"), Some(TraceProtocol::Json));
        assert_eq!(
            TraceProtocol::parse(" protobuf "),
            Some(TraceProtocol::Protobuf)
        );
        assert_eq!(TraceProtocol::Json.content_type(), "application/json");
        assert_eq!(TraceProtocol::Json.as_str(), "json");
        assert_eq!(
            TraceProtocol::Protobuf.content_type(),
            "application/x-protobuf"
        );
        assert_eq!(TraceProtocol::Protobuf.as_str(), "protobuf");
        assert_eq!(
            TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "grpc")]))
                .unwrap()
                .protocol,
            TraceProtocol::Grpc
        );
        assert_eq!(TraceProtocol::parse(" grpc "), Some(TraceProtocol::Grpc));
        assert_eq!(TraceProtocol::Grpc.content_type(), "application/grpc");
        assert_eq!(TraceProtocol::Grpc.as_str(), "grpc");
        assert_eq!(TraceTail::parse("off"), Some(TraceTail::Off));
        assert_eq!(TraceTail::parse(" errors "), Some(TraceTail::Errors));
        assert_eq!(TraceTail::parse("OFF"), None);
        assert_eq!(TraceTail::Errors.as_str(), "errors");
        assert_eq!(TraceTail::Off.as_str(), "off");
        assert_eq!(
            TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "errors")]))
                .unwrap()
                .tail,
            TraceTail::Errors
        );

        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "101")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "abc")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "-1")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SLOW_MS", "-1")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SLOW_MS", "")])).is_err());
        assert!(
            TraceConfig::parse(lookup(&[("NGINR_TRACE_ENDPOINT", "ftp://example/x")])).is_err()
        );
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SERVICE_NAME", "  ")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "grpcs")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "GRPC")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "JSON")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "")])).is_err());
        assert_eq!(TraceProtocol::parse("JSON"), None);
        assert_eq!(TraceProtocol::parse("protobuf2"), None);
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "on")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "OFF")])).is_err());
        assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "")])).is_err());
        assert!(TraceEndpoint::parse("http://user:pass@example/v1/traces").is_err());
        assert!(TraceEndpoint::parse("http://example:99999/v1/traces").is_err());
        assert!(TraceEndpoint::parse("http://").is_err());
        assert!(TraceEndpoint::parse("http://example/space here").is_err());
        assert!(TraceEndpoint::parse("http://example/v1/traces#frag").is_err());
        assert!(TraceEndpoint::parse("http://::1:4318").is_err());
    }

    #[tokio::test]
    async fn disabled_spans_are_noop_without_runtime() {
        assert!(
            !enabled(),
            "ожидается выключенная трассировка: не задавайте NGINR_TRACE_* в окружении тестов"
        );
        let mut root = start_root("http.request", 1);
        assert!(!root.is_recording());
        let context = root.context();
        assert_eq!(context.trace_id, [0; 16]);
        assert_eq!(context.span_id, [0; 8]);
        assert_eq!(context.parent_span_id, None);
        assert!(!context.is_valid());
        assert!(!context.is_recording());
        assert_eq!(context.trace_id_hex(), "0".repeat(32));
        assert_eq!(context.span_id_hex(), "0".repeat(16));
        assert!(context.traceparent().is_empty());
        root.set_str("key", "value");
        root.set_i64("number", 5);
        root.set_bool("flag", true);
        root.set_outcome("error");
        root.record_error("timeout");
        assert!(start_child("orphan", SpanKind::Internal)
            .context()
            .traceparent()
            .is_empty());
        let child = root.start_child("orphan.explicit", SpanKind::Client);
        assert!(!child.is_recording());
        child.finish();
        let explicit = start_child_with(&context, "orphan.free", SpanKind::Client);
        assert!(!explicit.is_recording());
        explicit.finish();
        let dropping = start_child("orphan.drop", SpanKind::Internal);
        drop(dropping);
        root.finish();

        // Нулевой контекст в in_context прозрачен: CURRENT не появляется.
        let seen = in_context(context.clone(), async { current().is_some() }).await;
        assert!(!seen);
        // Нулевой родитель для root равносилен отсутствию родителя: новый
        // trace_id и никакого parent_span_id (в реальном пути сюда попадает
        // только включённая трассировка; build_test_root обходит enabled()).
        let (no_parent, _capture) = build_test_root(
            "orphan.with.parent",
            2,
            Some(context.clone()),
            false,
            1_000,
            8,
        );
        let fresh = no_parent.context();
        assert!(fresh.is_valid());
        assert_eq!(fresh.parent_span_id, None);
        assert_ne!(fresh.trace_id, context.trace_id);
        drop(no_parent);
    }

    #[test]
    fn span_and_context_are_send_types() {
        fn assert_send<T: Send>() {}
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send::<Span>();
        assert_send_sync::<TraceContext>();
        assert_send_sync::<TraceConfig>();
        assert_send_sync::<TraceStats>();
        assert_send_sync::<TraceBatch>();
        assert_send_sync::<SpanData>();
    }

    #[tokio::test]
    async fn queue_offer_is_bounded_and_counts_drops() {
        let (tx, mut rx) = mpsc::channel::<TraceBatch>(2);
        let counters = Counters::default();
        let empty = || TraceBatch {
            spans: Vec::new(),
            dropped_spans: 0,
        };
        assert!(offer(&tx, &counters, empty()));
        assert!(offer(&tx, &counters, empty()));
        assert!(!offer(&tx, &counters, empty()));
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 2);
        assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 1);
        assert!(rx.try_recv().is_ok());
        assert!(offer(&tx, &counters, empty()));
        drop(rx);
        assert!(!offer(&tx, &counters, empty()));
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 3);
        assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 2);
    }

    fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut head_end: Option<usize> = None;
        let mut content_length = 0usize;
        loop {
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "соединение закрыто до конца HTTP-запроса");
            buf.extend_from_slice(&chunk[..read]);
            if head_end.is_none() {
                if let Some(position) = find_subslice(&buf, b"\r\n\r\n") {
                    let end = position + 4;
                    head_end = Some(end);
                    let head = String::from_utf8_lossy(&buf[..position]).to_ascii_lowercase();
                    for line in head.split("\r\n") {
                        if let Some(value) = line.strip_prefix("content-length:") {
                            content_length = value.trim().parse().unwrap();
                        }
                    }
                }
            }
            if let Some(end) = head_end {
                if buf.len() >= end + content_length {
                    let head = String::from_utf8_lossy(&buf[..end]).to_string();
                    return (head, buf[end..end + content_length].to_vec());
                }
            }
        }
    }

    async fn spawn_collector(
        status_line: &'static str,
    ) -> (SocketAddr, JoinHandle<(String, Vec<u8>)>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (head, body) = read_http_request(&mut stream).await;
            let response =
                format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            (head, body)
        });
        (address, task)
    }

    fn worker_config(address: SocketAddr, counters: &'static Counters) -> WorkerConfig {
        worker_config_with(address, counters, TraceProtocol::Json)
    }

    fn worker_config_with(
        address: SocketAddr,
        counters: &'static Counters,
        protocol: TraceProtocol,
    ) -> WorkerConfig {
        WorkerConfig {
            endpoint: Some(TraceEndpoint {
                https: false,
                host: "127.0.0.1".to_string(),
                port: address.port(),
                path: "/v1/traces".to_string(),
            }),
            timeout: Duration::from_secs(2),
            service_name: "svc-test".to_string(),
            protocol,
            counters,
        }
    }

    fn single_sample_batch() -> TraceBatch {
        let (root, captured) = build_test_root("http.request", 9, None, true, 1_000, 8);
        root.finish();
        let mut batches = lock(&captured);
        batches.pop().unwrap()
    }

    #[tokio::test]
    async fn worker_posts_otlp_json_and_counts_export() {
        let (address, server) = spawn_collector("200 OK").await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_worker(rx, worker_config(address, counters)),
        )
        .await
        .expect("worker не завершился по таймауту");
        let (head, body) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("сервер не ответил")
            .unwrap();
        assert!(head.starts_with("POST /v1/traces HTTP/1.1"), "head: {head}");
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: application/json"),
            "head: {head}"
        );
        assert!(lower.contains("content-length:"), "head: {head}");
        let value: Value = serde_json::from_slice(&body).unwrap();
        let spans = value["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0]["name"], "http.request");
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
        assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn worker_counts_failed_export_on_non_success() {
        let (address, server) = spawn_collector("503 Service Unavailable").await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_worker(rx, worker_config(address, counters)),
        )
        .await
        .expect("worker не завершился по таймауту");
        let _ = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("сервер не ответил")
            .unwrap();
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn worker_without_endpoint_buffers_internally() {
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        let config = WorkerConfig {
            endpoint: None,
            timeout: Duration::from_millis(50),
            service_name: "svc-test".to_string(),
            protocol: TraceProtocol::Json,
            counters,
        };
        tokio::time::timeout(Duration::from_secs(5), run_worker(rx, config))
            .await
            .expect("worker не завершился по таймауту");
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
        let buffered = buffered_batches();
        assert!(!buffered.is_empty());
        assert_eq!(buffered.last().unwrap().spans[0].name, "http.request");
    }

    #[tokio::test]
    async fn worker_posts_otlp_protobuf_with_content_type() {
        let (address, server) = spawn_collector("200 OK").await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_worker(
                rx,
                worker_config_with(address, counters, TraceProtocol::Protobuf),
            ),
        )
        .await
        .expect("worker не завершился по таймауту");
        let (head, body) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("сервер не ответил")
            .unwrap();
        assert!(head.starts_with("POST /v1/traces HTTP/1.1"), "head: {head}");
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: application/x-protobuf"),
            "head: {head}"
        );
        assert!(lower.contains("content-length:"), "head: {head}");
        assert_eq!(body.first(), Some(&0x0a), "ожидался field 1 wire type 2");
        let request = pb_fields(&body);
        assert_eq!(request.len(), 1);
        assert_eq!(request[0].0, 1);
        let resource_spans = pb_bytes(&request, 1);
        assert_eq!(resource_spans.len(), 1);
        let decoded = pb_fields(resource_spans[0]);
        let scope_spans = pb_fields(pb_first_bytes(&decoded, 2));
        let spans = pb_bytes(&scope_spans, 2);
        assert_eq!(spans.len(), 1);
        let span = pb_fields(spans[0]);
        assert_eq!(pb_str(&span, 5), "http.request");
        assert_eq!(pb_varint(&span, 6), Some(2));
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    }

    #[derive(Clone, Copy)]
    enum GrpcMock {
        /// 200 + trailers `grpc-status: 0`.
        Ok,
        /// 200 + trailers с заданным (не нулевым) grpc-status.
        Status(&'static str),
        /// 200 + `grpc-status` в initial headers (trailers-only ответ).
        TrailersOnly,
        /// HTTP-статус без gRPC-успеха.
        HttpResponse(u16),
        /// 200 + END_STREAM без grpc-status.
        MissingStatus,
        /// Принять запрос и не отвечать (для проверки таймаута).
        Hang,
    }

    struct GrpcCapture {
        method: String,
        path: String,
        content_type: Option<String>,
        te: Option<String>,
        grpc_encoding: Option<String>,
        body: Vec<u8>,
    }

    /// Локальный h2-мок OTLP/gRPC коллектора: принимает один поток, читает
    /// тело (gRPC-фрейм) и отвечает согласно режиму. Соединение драйвится
    /// циклом `accept`, поэтому тело читается в отдельной задаче.
    async fn spawn_grpc_collector(mode: GrpcMock) -> (SocketAddr, JoinHandle<GrpcCapture>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(socket).await.unwrap();
            let (capture_tx, capture_rx) = tokio::sync::oneshot::channel();
            let mut capture_tx = Some(capture_tx);
            let mut first = true;
            while let Some(next) = connection.accept().await {
                let Ok((request, mut respond)) = next else {
                    break;
                };
                if !first {
                    respond.send_reset(h2::Reason::CANCEL);
                    continue;
                }
                first = false;
                let capture_tx = capture_tx.take().expect("один запрос в моке");
                tokio::spawn(async move {
                    let (parts, mut body) = request.into_parts();
                    let mut bytes = Vec::new();
                    while let Some(chunk) = body.data().await {
                        let Ok(chunk) = chunk else { break };
                        bytes.extend_from_slice(&chunk);
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    let capture = GrpcCapture {
                        method: parts.method.to_string(),
                        path: parts.uri.path().to_string(),
                        content_type: parts
                            .headers
                            .get("content-type")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string),
                        te: parts
                            .headers
                            .get("te")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string),
                        grpc_encoding: parts
                            .headers
                            .get("grpc-encoding")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string),
                        body: bytes,
                    };
                    if let GrpcMock::Hang = mode {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return;
                    }
                    match mode {
                        GrpcMock::Ok | GrpcMock::Status(_) => {
                            let response = hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(response, false).unwrap();
                            let code = match mode {
                                GrpcMock::Ok => "0",
                                GrpcMock::Status(code) => code,
                                _ => unreachable!(),
                            };
                            let mut trailers = hyper::HeaderMap::new();
                            trailers.insert("grpc-status", code.parse().unwrap());
                            send.send_trailers(trailers).unwrap();
                        }
                        GrpcMock::TrailersOnly => {
                            let response = hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .header("grpc-status", "0")
                                .body(())
                                .unwrap();
                            respond.send_response(response, true).unwrap();
                        }
                        GrpcMock::MissingStatus => {
                            let response = hyper::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            respond.send_response(response, true).unwrap();
                        }
                        GrpcMock::HttpResponse(status) => {
                            let response =
                                hyper::Response::builder().status(status).body(()).unwrap();
                            respond.send_response(response, true).unwrap();
                        }
                        GrpcMock::Hang => unreachable!(),
                    }
                    let _ = capture_tx.send(capture);
                });
            }
            capture_rx
                .await
                .unwrap_or_else(|_| panic!("gRPC-мок не получил запрос"))
        });
        (address, task)
    }

    #[tokio::test]
    async fn worker_grpc_exports_protobuf_over_h2() {
        let (address, server) = spawn_grpc_collector(GrpcMock::Ok).await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_worker(
                rx,
                worker_config_with(address, counters, TraceProtocol::Grpc),
            ),
        )
        .await
        .expect("worker не завершился по таймауту");
        let capture = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("gRPC-сервер не ответил")
            .unwrap();
        assert_eq!(capture.method, "POST");
        assert_eq!(
            capture.path,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
        );
        assert_eq!(capture.content_type.as_deref(), Some("application/grpc"));
        assert_eq!(capture.te.as_deref(), Some("trailers"));
        assert_eq!(capture.grpc_encoding.as_deref(), Some("identity"));
        // gRPC framing: compressed=0, big-endian u32 length, protobuf payload.
        assert_eq!(capture.body[0], 0);
        let len = u32::from_be_bytes(capture.body[1..5].try_into().unwrap()) as usize;
        assert_eq!(len, capture.body.len() - 5);
        let request = pb_fields(&capture.body[5..]);
        assert_eq!(request.len(), 1);
        let resource_spans = pb_bytes(&request, 1);
        assert_eq!(resource_spans.len(), 1);
        let rs = pb_fields(resource_spans[0]);
        let resource = pb_fields(pb_first_bytes(&rs, 1));
        assert_eq!(
            pb_attrs(&resource, 1),
            vec![(
                "service.name".to_string(),
                PBValue::Str("svc-test".to_string())
            )]
        );
        let scope_spans = pb_fields(pb_first_bytes(&rs, 2));
        let spans = pb_bytes(&scope_spans, 2);
        assert_eq!(spans.len(), 1);
        let span = pb_fields(spans[0]);
        assert_eq!(pb_str(&span, 5), "http.request");
        assert_eq!(pb_varint(&span, 6), Some(2));
        let status = pb_fields(pb_first_bytes(&span, 15));
        assert_eq!(pb_varint(&status, 3), Some(1));
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
        assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn worker_grpc_accepts_trailers_only_grpc_status() {
        let (address, server) = spawn_grpc_collector(GrpcMock::TrailersOnly).await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_worker(
                rx,
                worker_config_with(address, counters, TraceProtocol::Grpc),
            ),
        )
        .await
        .expect("worker не завершился по таймауту");
        let capture = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("gRPC-сервер не ответил")
            .unwrap();
        assert_eq!(capture.content_type.as_deref(), Some("application/grpc"));
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn worker_grpc_failures_count_failed_exports() {
        for mode in [
            GrpcMock::Status("13"),
            GrpcMock::HttpResponse(500),
            GrpcMock::HttpResponse(204),
            GrpcMock::MissingStatus,
        ] {
            let (address, server) = spawn_grpc_collector(mode).await;
            let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
            let (tx, rx) = mpsc::channel::<TraceBatch>(8);
            assert!(offer(&tx, counters, single_sample_batch()));
            drop(tx);
            tokio::time::timeout(
                Duration::from_secs(5),
                run_worker(
                    rx,
                    worker_config_with(address, counters, TraceProtocol::Grpc),
                ),
            )
            .await
            .expect("worker не завершился по таймауту");
            let capture = tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("gRPC-сервер не ответил")
                .unwrap();
            assert!(!capture.body.is_empty());
            assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
            assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
            assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 0);
            assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
            assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn worker_grpc_timeout_counts_failed_export() {
        let (address, server) = spawn_grpc_collector(GrpcMock::Hang).await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        let mut config = worker_config_with(address, counters, TraceProtocol::Grpc);
        config.timeout = Duration::from_millis(120);
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), run_worker(rx, config))
            .await
            .expect("worker не завершился по таймауту");
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "таймаут RPC не сработал"
        );
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
        server.abort();
    }
}
