use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::TryStreamExt;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::{Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, ReadBuf};

use crate::config::HttpCore;
use crate::extra;

use super::static_files::open_under;
use super::{empty_body, file_headers, read_body, text_response, RespBody};

pub(super) async fn media_response(
    base: &Path,
    core: &HttpCore,
    path: &Path,
    spec: &extra::Extra,
    query: Option<&str>,
    head: bool,
) -> Option<Response<RespBody>> {
    if !spec.flv && !spec.mp4 {
        return None;
    }
    let start = query.and_then(extra::query_start)?;
    if spec.flv {
        return Some(flv_at(base, core, path, start, head).await);
    }
    let mut response = mp4_at(
        base,
        core,
        path,
        start,
        spec.mp4_key_frame,
        head,
        spec.mp4_buffer_size,
        spec.mp4_max_buffer_size,
    )
    .await;
    if !head && spec.mp4_limit_rate > 0 && response.status() == StatusCode::OK {
        response = apply_mp4_rate(response, spec);
    }
    Some(response)
}

/// Ограничивает тело MP4 тем же `Rated`, что и `limit_rate`.
/// Location `limit_rate` в `handle` может наложиться вторым слоем.
fn apply_mp4_rate(response: Response<RespBody>, spec: &extra::Extra) -> Response<RespBody> {
    crate::reply::limit_rate_body(response, spec.mp4_limit_rate, spec.mp4_limit_rate_after)
}

async fn flv_at(
    base: &Path,
    core: &HttpCore,
    path: &Path,
    start: &str,
    head: bool,
) -> Response<RespBody> {
    let Ok(offset) = extra::parse_byte_offset(start) else {
        return text_response(StatusCode::BAD_REQUEST);
    };
    let mut file = match open_under(core, base, path).await {
        Ok(file) => file,
        Err(status) => return text_response(status),
    };
    let len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if offset > len {
        return text_response(StatusCode::RANGE_NOT_SATISFIABLE);
    }
    if let Err(err) = file.seek(std::io::SeekFrom::Start(offset)).await {
        tracing::error!(%err, "файл не открыт");
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let Some(total) = (len - offset).checked_add(extra::FLV_PREFIX.len() as u64) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let body = if head {
        empty_body()
    } else {
        let reader = PrefixRead {
            prefix: extra::FLV_PREFIX,
            at: 0,
            inner: file,
        };
        StreamBody::new(read_body(reader).map_ok(Frame::data)).boxed()
    };
    file_headers(body, StatusCode::OK, "video/x-flv", total, None)
}

#[allow(clippy::too_many_arguments)]
async fn mp4_at(
    base: &Path,
    core: &HttpCore,
    path: &Path,
    start: &str,
    key_frame: bool,
    head: bool,
    buffer_size: u64,
    max_buffer_size: u64,
) -> Response<RespBody> {
    if !extra::valid_seconds(start) {
        return text_response(StatusCode::BAD_REQUEST);
    }
    let mut file = match open_under(core, base, path).await {
        Ok(file) => file,
        Err(status) => return text_response(status),
    };
    let len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let max_scan = max_buffer_size.max(buffer_size).max(1);
    if len > max_scan && buffer_size == 0 {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut take_len = len.min(buffer_size.max(1)).min(max_scan);
    let offset = loop {
        let Ok(take) = usize::try_from(take_len) else {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        };
        if let Err(err) = file.seek(std::io::SeekFrom::Start(0)).await {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let mut buf = vec![0u8; take];
        if take > 0 && file.read_exact(&mut buf).await.is_err() {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        match extra::mp4_offset_scan(&buf, len <= take_len, start, key_frame, take_len) {
            Ok(offset) => break offset,
            Err(extra::Mp4Fail::Query) => return text_response(StatusCode::BAD_REQUEST),
            Err(extra::Mp4Fail::Past) => return text_response(StatusCode::RANGE_NOT_SATISFIABLE),
            Err(extra::Mp4Fail::File) if take_len < len.min(max_scan) => {
                take_len = (take_len.saturating_mul(2)).min(len).min(max_scan);
            }
            Err(extra::Mp4Fail::File) => {
                return text_response(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    };
    if offset > len {
        return text_response(StatusCode::RANGE_NOT_SATISFIABLE);
    }
    if let Err(err) = file.seek(std::io::SeekFrom::Start(offset)).await {
        tracing::error!(%err, "файл не открыт");
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let remain = len - offset;
    let body = if head {
        empty_body()
    } else {
        StreamBody::new(read_body(file).map_ok(Frame::data)).boxed()
    };
    file_headers(body, StatusCode::OK, "video/mp4", remain, None)
}

struct PrefixRead<R> {
    prefix: [u8; 13],
    at: usize,
    inner: R,
}

impl<R: AsyncRead + Unpin> AsyncRead for PrefixRead<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.at < this.prefix.len() {
            let n = (this.prefix.len() - this.at).min(buf.remaining());
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&this.prefix[this.at..this.at + n]);
            this.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}
