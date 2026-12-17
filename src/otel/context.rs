//! Ленивый W3C Trace Context одного HTTP-запроса.
//!
//! Контекст создаётся только при первом обращении к `$otel_*`, при
//! extract/inject/propagate или при head-sampling=true. Вне этих случаев
//! идентификаторы не генерируются.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hyper::HeaderMap;
use ring::rand::{SecureRandom, SystemRandom};

use crate::trace::{parse_traceparent, validate_tracestate};

use super::config::{OtelLevel, TraceContextMode};

const TRACEPARENT: &str = "traceparent";
const TRACESTATE: &str = "tracestate";

/// Идентификаторы и извлечённый родитель текущего запроса.
#[derive(Clone, Debug)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_id: Option<[u8; 8]>,
    pub parent_sampled: bool,
    pub tracestate: Option<String>,
}

/// Состояние OTel в `vars::Req`; переживает внутренние redirect'ы и
/// переносится в лог-фазу/финальный snapshot.
#[derive(Clone, Default)]
pub struct RequestState {
    level: OtelLevel,
    decided: bool,
    sampled: bool,
    context: Option<TraceContext>,
    /// Итоговый URI после внутренних redirect'ов (для выбора location в
    /// лог-фазе); заполняется в `http::finish`.
    pub final_uri: Option<String>,
}

impl RequestState {
    pub fn set_level(&mut self, level: &OtelLevel) {
        self.level = level.clone();
    }

    pub fn level(&self) -> &OtelLevel {
        &self.level
    }

    pub fn decided(&self) -> bool {
        self.decided
    }

    pub fn sampled(&self) -> bool {
        self.sampled
    }

    /// Решение head-sampling фиксируется один раз.
    pub fn decide(&mut self, sampled: bool) {
        if self.decided {
            return;
        }
        self.decided = true;
        self.sampled = sampled;
    }

    pub fn context(&self) -> Option<&TraceContext> {
        self.context.as_ref()
    }

    pub fn set_context(&mut self, context: TraceContext) {
        self.context = Some(context);
    }

    pub fn has_context(&self) -> bool {
        self.context.is_some()
    }

    pub fn is_active(&self) -> bool {
        self.level.present || self.decided || self.context.is_some()
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    Some(first.trim())
}

fn random_nonzero<const N: usize>() -> [u8; N] {
    let rng = SystemRandom::new();
    for _ in 0..8 {
        let mut bytes = [0u8; N];
        if rng.fill(&mut bytes).is_ok() && bytes.iter().any(|byte| *byte != 0) {
            return bytes;
        }
    }
    fallback_nonzero()
}

fn fallback_nonzero<const N: usize>() -> [u8; N] {
    static COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let seed = nanos ^ COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = ((seed >> ((index % 8) * 8)) as u8)
            .wrapping_mul(31)
            .wrapping_add(index as u8);
    }
    if out.iter().all(|byte| *byte == 0) {
        out[N - 1] = 1;
    }
    out
}

/// Создать контекст по режиму и входящим заголовкам. Генератор случайных
/// чисел вызывается только здесь.
pub fn create_context(headers: &HeaderMap, mode: TraceContextMode) -> TraceContext {
    let extract = matches!(
        mode,
        TraceContextMode::Extract | TraceContextMode::Propagate
    );
    let parent = if extract {
        single_header(headers, TRACEPARENT).and_then(parse_traceparent)
    } else {
        None
    };
    match parent {
        Some((trace_id, parent_id, flags)) => {
            let tracestate = headers
                .get(TRACESTATE)
                .and_then(|value| value.to_str().ok())
                .and_then(validate_tracestate);
            TraceContext {
                trace_id,
                span_id: random_nonzero::<8>(),
                parent_id: Some(parent_id),
                parent_sampled: flags & 0x01 != 0,
                tracestate,
            }
        }
        None => TraceContext {
            trace_id: random_nonzero::<16>(),
            span_id: random_nonzero::<8>(),
            parent_id: None,
            parent_sampled: false,
            tracestate: None,
        },
    }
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

impl TraceContext {
    pub fn trace_id_hex(&self) -> String {
        hex(&self.trace_id)
    }

    pub fn span_id_hex(&self) -> String {
        hex(&self.span_id)
    }

    pub fn parent_id_hex(&self) -> String {
        self.parent_id
            .as_ref()
            .map(|parent| hex(parent))
            .unwrap_or_default()
    }

    pub fn parent_sampled_value(&self) -> &'static str {
        if self.parent_sampled {
            "1"
        } else {
            "0"
        }
    }

    /// Исходящий `traceparent` текущего span'а; flags — только sampled.
    pub fn traceparent(&self, sampled: bool) -> String {
        format!(
            "00-{}-{}-{:02x}",
            hex(&self.trace_id),
            hex(&self.span_id),
            u8::from(sampled)
        )
    }
}

/// Заголовки, которые OTel добавляет к исходящему proxy/gRPC запросу.
#[derive(Clone, Debug)]
pub struct Injection {
    pub traceparent: String,
    pub tracestate: Option<String>,
}

impl Injection {
    pub fn pairs(&self) -> [(String, String); 2] {
        [
            ("traceparent".to_string(), self.traceparent.clone()),
            (
                "tracestate".to_string(),
                self.tracestate.clone().unwrap_or_default(),
            ),
        ]
    }
}
