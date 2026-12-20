//! Трейлеры ответа: `add_trailer` дописывает поля после тела.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Response, StatusCode};

use crate::config::AddHeader;
use crate::http::RespBody;

fn usual_status(status: u16) -> bool {
    matches!(
        status,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    )
}

fn trailer_map(status: StatusCode, trailers: &[AddHeader]) -> HeaderMap {
    let mut map = HeaderMap::new();
    let usual = usual_status(status.as_u16());
    for item in trailers {
        if !item.always && !usual {
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(item.name.as_bytes()) else {
            continue;
        };
        let Some(text) = item.value.as_static() else {
            continue;
        };
        if text.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
            continue;
        }
        let Ok(value) = HeaderValue::from_str(text) else {
            continue;
        };
        map.append(name, value);
    }
    map
}

struct TrailerBody {
    inner: RespBody,
    pending: Option<HeaderMap>,
    sent: bool,
}

impl Body for TrailerBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.sent {
            return Poll::Ready(None);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(error))),
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(existing) = frame.trailers_ref() {
                    let mut merged = existing.clone();
                    if let Some(extra) = this.pending.take() {
                        for (name, value) in extra.iter() {
                            merged.append(name.clone(), value.clone());
                        }
                    }
                    this.sent = true;
                    Poll::Ready(Some(Ok(Frame::trailers(merged))))
                } else {
                    Poll::Ready(Some(Ok(frame)))
                }
            }
            Poll::Ready(None) => {
                this.sent = true;
                match this.pending.take() {
                    Some(map) if !map.is_empty() => Poll::Ready(Some(Ok(Frame::trailers(map)))),
                    _ => Poll::Ready(None),
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.sent || (self.pending.is_none() && self.inner.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if self.pending.is_some() {
            SizeHint::default()
        } else {
            self.inner.size_hint()
        }
    }
}

/// Дописать `add_trailer` после тела. HEAD, 204 и 304 тела не несут.
pub(super) fn apply_add_trailers(
    response: Response<RespBody>,
    method: &Method,
    trailers: &[AddHeader],
) -> Response<RespBody> {
    if trailers.is_empty()
        || *method == Method::HEAD
        || matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        return response;
    }
    let map = trailer_map(response.status(), trailers);
    if map.is_empty() {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let names = map
        .keys()
        .map(|name| name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if let Ok(value) = HeaderValue::from_str(&names) {
        parts.headers.insert(hyper::header::TRAILER, value);
    }
    let body = TrailerBody {
        inner: body,
        pending: Some(map),
        sent: false,
    }
    .boxed();
    Response::from_parts(parts, body)
}

/// Поставить уже известные трейлеры после тела и объявить их имена в `Trailer`.
pub(crate) fn attach_trailer_map(
    response: Response<RespBody>,
    map: HeaderMap,
) -> Response<RespBody> {
    if map.is_empty() {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    let names = map
        .keys()
        .map(|name| name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if let Ok(value) = HeaderValue::from_str(&names) {
        parts.headers.insert(hyper::header::TRAILER, value);
    }
    let body = TrailerBody {
        inner: body,
        pending: Some(map),
        sent: false,
    }
    .boxed();
    Response::from_parts(parts, body)
}
