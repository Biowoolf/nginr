//! Кэш FastCGI, SCGI и uWSGI на общем [`crate::proxy::CacheZone`]. Читает и
//! пишет только при включённой буферизации семейства и методе из его
//! `*_cache_methods`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderMap};
use hyper::{Method, Response, StatusCode};
use tokio::sync::watch;

use crate::http::RespBody;
use crate::proxy::{
    accel_buffering_override, cache_upstream_headers, header_cache_ttl, hit_response,
    revalidation_header_allowed, stamp_vary, valid_ttl, wait_cache_lock, CacheFillLock,
    CacheLockWait, CacheStatus, CachedHit,
};
use crate::vars::Template;

use super::transport::Fail;
use super::App;

fn full_body(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|err| match err {}).boxed()
}

/// Заголовки запроса приложения при применимом кэше: клиентские условные
/// заголовки и Range снимаются. При revalidate просроченной записи вместо
/// них подставляются ETag и Last-Modified самой записи.
pub(super) fn cache_request_headers(
    base: &HeaderMap,
    revalidate: bool,
    bypass: bool,
    stale: Option<&CachedHit>,
) -> HeaderMap {
    let cached = if revalidate && !bypass {
        stale.map(|hit| &hit.headers)
    } else {
        None
    };
    cache_upstream_headers(base, cached)
}

pub(super) fn revalidate_used(headers: &HeaderMap) -> bool {
    headers.contains_key(header::IF_NONE_MATCH) || headers.contains_key(header::IF_MODIFIED_SINCE)
}

pub(super) fn cache_applicable(app: &App, method: &Method) -> bool {
    matches!(
        app.kind,
        super::Kind::Fastcgi | super::Kind::Scgi | super::Kind::Uwsgi
    ) && app.buffering
        && app.cache.is_some()
        && app.cache_methods.iter().any(|item| item == method)
}

pub(super) fn expand_key(app: &App, req: &mut crate::vars::Req<'_>) -> Option<String> {
    req.bind("proxy_host", app.host_label.clone());
    req.expand(&app.cache_key).ok()
}

/// Условие `*_cache_bypass`/`*_no_cache`: истинно, если хотя бы
/// один аргумент после раскрытия непуст и не равен `"0"`. Ошибка раскрытия
/// считается ложью. `$proxy_host` берётся из метки приложения, как у ключа.
pub(super) fn predicate(
    app: &App,
    conditions: &[Template],
    req: &mut crate::vars::Req<'_>,
) -> bool {
    req.bind("proxy_host", app.host_label.clone());
    conditions.iter().any(
        |condition| matches!(req.expand(condition), Ok(value) if !value.is_empty() && value != "0"),
    )
}

pub(super) fn note_use(app: &App, key: &str) -> u64 {
    app.cache
        .as_ref()
        .map(|zone| zone.note_min_use(key))
        .unwrap_or(0)
}

pub(super) async fn lookup(
    app: &App,
    key: &str,
    method: &Method,
    request: &HeaderMap,
) -> Option<CachedHit> {
    let zone = app.cache.as_ref()?;
    zone.lookup_hit_matching(
        key,
        method != Method::HEAD,
        request,
        app.ignore_headers & crate::proxy::IGNORE_VARY != 0,
    )
    .await
}

pub(super) fn fresh_response(hit: CachedHit, method: &Method) -> Response<RespBody> {
    let mut response = hit_response(hit, method);
    response.extensions_mut().insert(CacheStatus::Hit);
    response
}

pub(super) fn stale_fail_allowed(app: &App, fail: Fail) -> bool {
    match fail {
        Fail::Error => app.cache_stale_error,
        Fail::Timeout => app.cache_stale_timeout,
        Fail::InvalidHeader => app.cache_stale_invalid_header,
        Fail::InvalidResponse | Fail::NotFound => false,
    }
}

pub(super) fn stale_http_allowed(app: &App, status: u16) -> bool {
    match status {
        500 => app.cache_stale_http_500,
        502 => app.cache_stale_http_502,
        503 => app.cache_stale_http_503,
        504 => app.cache_stale_http_504,
        403 => app.cache_stale_http_403,
        404 => app.cache_stale_http_404,
        429 => app.cache_stale_http_429,
        _ => false,
    }
}

pub(super) fn maybe_stale(
    req: &mut crate::vars::Req<'_>,
    stale: &mut Option<CachedHit>,
    method: &Method,
    allowed: bool,
) -> Option<Response<RespBody>> {
    if !allowed {
        return None;
    }
    let hit = stale.take()?;
    req.bind(
        "upstream_cache_status",
        CacheStatus::Stale.as_str().to_string(),
    );
    let mut response = hit_response(hit, method);
    response.extensions_mut().insert(CacheStatus::Stale);
    Some(response)
}

/// Сразу отдать просроченное тело со статусом UPDATING, не дожидаясь фона.
pub(super) fn updating_response(
    req: &mut crate::vars::Req<'_>,
    hit: CachedHit,
    method: &Method,
) -> Response<RespBody> {
    req.bind(
        "upstream_cache_status",
        CacheStatus::Updating.as_str().to_string(),
    );
    let mut response = hit_response(hit, method);
    response.extensions_mut().insert(CacheStatus::Updating);
    response
}

pub(super) fn mark_status(response: &mut Response<RespBody>, status: CacheStatus) {
    response.extensions_mut().insert(status);
}

pub(super) fn hit_from_wait(hit: crate::proxy::CachedHit, method: &Method) -> Response<RespBody> {
    let mut response = hit_response(hit, method);
    response.extensions_mut().insert(CacheStatus::Hit);
    response
}

/// Cold-miss lock семейства FastCGI/SCGI/uWSGI: HIT из ожидания, владение
/// заполнением или timeout без записи.
pub(super) async fn acquire_fill_lock(
    app: &App,
    key: &str,
    method: &Method,
) -> (Option<Response<RespBody>>, Option<CacheFillLock>, bool) {
    let Some(zone) = app.cache.as_ref() else {
        return (None, None, true);
    };
    match wait_cache_lock(
        zone,
        key,
        method != Method::HEAD,
        app.cache_lock_age,
        app.cache_lock_timeout,
    )
    .await
    {
        CacheLockWait::Hit(hit) => (Some(hit_from_wait(hit, method)), None, true),
        CacheLockWait::Holder(guard) => (None, Some(guard), true),
        CacheLockWait::Timeout => (None, None, false),
        CacheLockWait::Stale => (None, None, true),
    }
}

/// Shared with a busy-send reader: store only after the complete body is
/// known, without collecting the client stream before the first bytes.
#[derive(Clone)]
pub(super) struct BusyCacheHandle(Arc<BusyCacheSlot>);

struct BusyCacheSlot {
    tx: watch::Sender<BusyCacheState>,
    rx: Mutex<watch::Receiver<BusyCacheState>>,
}

#[derive(Clone)]
enum BusyCacheState {
    Pending,
    Skip,
    Save {
        app: Box<App>,
        key: String,
        status: u16,
        headers: HeaderMap,
        ttl: Duration,
    },
}

impl BusyCacheHandle {
    pub(super) fn new() -> Self {
        let (tx, rx) = watch::channel(BusyCacheState::Pending);
        Self(Arc::new(BusyCacheSlot {
            tx,
            rx: Mutex::new(rx),
        }))
    }

    fn arm(&self, state: BusyCacheState) {
        let _ = self.0.tx.send(state);
    }

    pub(super) fn skip(&self) {
        self.arm(BusyCacheState::Skip);
    }

    pub(super) async fn finish(&self, body: Option<&[u8]>) {
        let mut rx = self
            .0
            .rx
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        loop {
            let plan = match rx.borrow().clone() {
                BusyCacheState::Pending => None,
                BusyCacheState::Skip => Some(None),
                BusyCacheState::Save {
                    app,
                    key,
                    status,
                    headers,
                    ttl,
                } => Some(Some((app, key, status, headers, ttl))),
            };
            if let Some(plan) = plan {
                if let (Some((app, key, status, headers, ttl)), Some(body)) = (plan, body) {
                    if let Some(zone) = app.cache.as_ref() {
                        zone.store_hit(&key, status, &headers, body, ttl).await;
                    }
                }
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

pub(super) fn skip_busy_store(response: &Response<RespBody>) {
    if let Some(handle) = response.extensions().get::<BusyCacheHandle>() {
        handle.skip();
    }
}

fn busy_handle(response: &Response<RespBody>) -> Option<BusyCacheHandle> {
    response.extensions().get::<BusyCacheHandle>().cloned()
}

pub(super) async fn store_buffered(
    app: &App,
    key: &str,
    method: &Method,
    mut response: Response<RespBody>,
    save: bool,
    cache_status: CacheStatus,
    request: &HeaderMap,
) -> Response<RespBody> {
    mark_status(&mut response, cache_status);
    let busy = busy_handle(&response);
    if !save {
        if let Some(handle) = busy {
            handle.skip();
        }
        return response;
    }
    if method != Method::GET && method != Method::POST {
        if let Some(handle) = busy {
            handle.skip();
        }
        return response;
    }
    if !app.cache_methods.iter().any(|item| item == method) {
        if let Some(handle) = busy {
            handle.skip();
        }
        return response;
    }
    let status = response.status();
    // Сбой соединения/протокола nginr отдаёт как 502/504; такие ответы
    // в зону не кладём.
    if status == StatusCode::BAD_GATEWAY || status == StatusCode::GATEWAY_TIMEOUT {
        if let Some(handle) = busy {
            handle.skip();
        }
        return response;
    }
    // `*_cache_valid` remains the store gate: header TTL never stores a
    // status that has no valid rule.
    let Some(valid) = valid_ttl(&app.cache_valid, status.as_u16()) else {
        if let Some(handle) = busy {
            handle.skip();
        }
        return response;
    };
    let raw = response
        .extensions()
        .get::<super::response::UpstreamHeaders>()
        .map(|headers| headers.0.clone())
        .unwrap_or_else(|| response.headers().clone());
    // `X-Accel-Buffering: no` (unless ignored) disables store, matching
    // proxy `cache_plan`. A streamed `no` reply is not collected here.
    if accel_buffering_override(&raw, app.ignore_headers) == Some(false) {
        if let Some(handle) = busy {
            handle.skip();
        }
        return response;
    }
    let ttl = match header_cache_ttl(&raw, app.ignore_headers) {
        Ok(Some(ttl)) => ttl,
        Ok(None) => valid,
        Err(()) => {
            if let Some(handle) = busy {
                handle.skip();
            }
            return response;
        }
    };
    let Some(zone) = app.cache.as_ref() else {
        if let Some(handle) = busy {
            handle.skip();
        }
        return response;
    };
    let mut stored = response.headers().clone();
    if app.ignore_headers & crate::proxy::IGNORE_VARY == 0 {
        stamp_vary(&mut stored, request);
    }
    if let Some(handle) = busy {
        handle.arm(BusyCacheState::Save {
            app: Box::new(app.clone()),
            key: key.to_string(),
            status: status.as_u16(),
            headers: stored,
            ttl,
        });
        return response;
    }
    let (parts, body) = response.into_parts();
    let bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            let mut rebuilt = Response::from_parts(parts, full_body(Bytes::new()));
            rebuilt.extensions_mut().insert(cache_status);
            return rebuilt;
        }
    };
    zone.store_hit(key, status.as_u16(), &stored, bytes.as_ref(), ttl)
        .await;
    let mut rebuilt = Response::from_parts(parts, full_body(bytes));
    rebuilt.extensions_mut().insert(cache_status);
    rebuilt
}

/// 304 на условный revalidate: слить заголовки 304 в запись, сохранить тело
/// и исходный статус, обновить TTL и вернуть клиенту кэшированный ответ.
pub(super) async fn revalidated_response(
    app: &App,
    key: &str,
    method: &Method,
    mut hit: CachedHit,
    not_modified: &HeaderMap,
    save: bool,
    request: &HeaderMap,
) -> Response<RespBody> {
    for (name, value) in not_modified.iter() {
        if name == header::CONTENT_LENGTH || name == header::CONTENT_ENCODING {
            continue;
        }
        if !revalidation_header_allowed(name, value, app.ignore_headers) {
            continue;
        }
        hit.headers.remove(name);
        hit.headers.append(name.clone(), value.clone());
    }
    let stored_body = if method == Method::HEAD && hit.body.is_empty() {
        match lookup(app, key, &Method::GET, request).await {
            Some(full) => full.body,
            None => Bytes::new(),
        }
    } else {
        hit.body.clone()
    };
    let ttl = valid_ttl(&app.cache_valid, StatusCode::NOT_MODIFIED.as_u16())
        .or_else(|| valid_ttl(&app.cache_valid, hit.status));
    if save {
        if let (Some(zone), Some(ttl)) = (app.cache.as_ref(), ttl) {
            let mut stored = hit.headers.clone();
            if app.ignore_headers & crate::proxy::IGNORE_VARY == 0 {
                stamp_vary(&mut stored, request);
            }
            zone.store_hit(key, hit.status, &stored, stored_body.as_ref(), ttl)
                .await;
        }
    }
    let client_hit = CachedHit {
        fresh: true,
        status: hit.status,
        headers: hit.headers,
        body: hit.body,
        body_len: hit.body_len,
    };
    let mut response = hit_response(client_hit, method);
    mark_status(&mut response, CacheStatus::Revalidated);
    response
}
