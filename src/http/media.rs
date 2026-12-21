use std::io;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::TryStreamExt;
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::{Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, ReadBuf};

use crate::extra;

use super::{empty_body, file_headers, read_body, text_response, RespBody};

pub(super) async fn media_response(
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
        return Some(flv_at(path, start, head).await);
    }
    Some(mp4_at(path, start, spec.mp4_key_frame, head).await)
}

async fn flv_at(path: &Path, start: &str, head: bool) -> Response<RespBody> {
    let Ok(offset) = extra::parse_byte_offset(start) else {
        return text_response(StatusCode::BAD_REQUEST);
    };
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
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

async fn mp4_at(path: &Path, start: &str, key_frame: bool, head: bool) -> Response<RespBody> {
    if !extra::valid_seconds(start) {
        return text_response(StatusCode::BAD_REQUEST);
    }
    let mut file = match tokio::fs::File::open(path).await {
        Ok(file) => file,
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let len = match file.metadata().await {
        Ok(meta) => meta.len(),
        Err(err) => {
            tracing::error!(%err, "файл не открыт");
            return text_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let capped = len.min(extra::MP4_SCAN);
    let Ok(take) = usize::try_from(capped) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut buf = vec![0u8; take];
    if take > 0 && file.read_exact(&mut buf).await.is_err() {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let offset = match extra::mp4_offset(&buf, len <= extra::MP4_SCAN, start, key_frame) {
        Ok(offset) => offset,
        Err(extra::Mp4Fail::Query) => return text_response(StatusCode::BAD_REQUEST),
        Err(extra::Mp4Fail::Past) => return text_response(StatusCode::RANGE_NOT_SATISFIABLE),
        Err(extra::Mp4Fail::File) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    drop(buf);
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
