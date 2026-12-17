//! Низкоуровневый helper для span-атрибутов image_filter/XSLT.
//!
//! Legacy OTel JSON-спан (`SpanNote`/`emit_span`) удалён из HTTP-пути;
//! здесь остался только общий безопасный перевод usize → i64.

pub(super) fn trace_len(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}
