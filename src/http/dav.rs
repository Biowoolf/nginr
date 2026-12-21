use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{header, HeaderMap, Request, Response, StatusCode, Version};
use tokio::io::AsyncWriteExt;

use crate::config::Location;
use crate::extra;

use super::{
    content_length, empty_status, header_has_token, host_name, mapped_path, method_denied,
    page_response, stamp_userid, text_response, Ask, RespBody,
};

pub(super) async fn dav_answer(
    location: &Location,
    target_uri: &str,
    ask: &Ask,
    carried: Option<Request<Incoming>>,
    max_body: u64,
    https: bool,
    read_timeout: Duration,
) -> Response<RespBody> {
    let path = match opened_path(location, target_uri, &ask.headers) {
        Ok(path) => path,
        Err(status) => return text_response(status),
    };
    let response = match ask.method.as_str() {
        "PUT" => {
            dav_put(
                location,
                &path,
                &ask.headers,
                carried,
                max_body,
                read_timeout,
            )
            .await
        }
        "DELETE" => dav_delete(location, &path).await,
        "MKCOL" => dav_mkcol(location, &path, &ask.headers).await,
        "COPY" => dav_transfer(location, &path, &ask.headers, false).await,
        "MOVE" => dav_transfer(location, &path, &ask.headers, true).await,
        "PROPFIND" => {
            dav_propfind(
                location,
                &path,
                &ask.headers,
                carried,
                max_body,
                read_timeout,
            )
            .await
        }
        _ => method_denied(location.extra.dav),
    };
    stamp_userid(response, &location.extra, https, &ask.headers)
}

fn opened_path(
    location: &Location,
    target_uri: &str,
    headers: &HeaderMap,
) -> Result<String, StatusCode> {
    let referer = match headers.get(header::REFERER) {
        None => None,
        Some(value) => Some(value.to_str().unwrap_or("")),
    };
    if extra::referer_blocked(&location.extra, referer) {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(secret) = &location.extra.secure {
        extra::unlock_uri(target_uri, secret).map_err(|_| StatusCode::FORBIDDEN)
    } else {
        Ok(target_uri.to_string())
    }
}

fn relative_of(
    location: &Location,
    path: &str,
) -> Result<(std::path::PathBuf, String), StatusCode> {
    let files = location
        .files
        .as_ref()
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let relative = mapped_path(&files.base, &location.kind, path)?;
    Ok((files.base.path().to_path_buf(), relative))
}

fn one_text<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

async fn dav_put(
    location: &Location,
    path: &str,
    headers: &HeaderMap,
    carried: Option<Request<Incoming>>,
    max_body: u64,
    read_timeout: Duration,
) -> Response<RespBody> {
    let declared = match content_length(headers) {
        Ok(Some(len)) if len <= max_body => Some(len),
        Ok(Some(_)) => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(None) => None,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    if declared.is_some_and(|len| len > 0) && carried.is_none() {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    let access = location.extra.dav_access;
    if let Some(len) = declared {
        // Content-Length: прежний потоковый путь без буферизации клиентского
        // тела в client_body_temp_path.
        let put =
            match extra::begin_put(&root, &relative, location.extra.create_parents, access).await {
                Ok(put) => put,
                Err(status) => return text_response(status),
            };
        if len > 0 {
            let Some(request) = carried else {
                drop(put);
                return text_response(StatusCode::PAYLOAD_TOO_LARGE);
            };
            if let Err(status) = write_put(&put, request.into_body(), len).await {
                drop(put);
                return text_response(status);
            }
        }
        return commit_put(put).await;
    }
    // Без Content-Length: HTTP/1.1 Transfer-Encoding: chunked или HTTP/2 DATA.
    // В H3 тело сюда не передаётся; HTTP/1.1 без CL и TE, как и раньше,
    // отвергается 413.
    let Some(request) = carried else {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let framed = request.version() == Version::HTTP_2
        || header_has_token(headers, header::TRANSFER_ENCODING, "chunked");
    if !framed {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    // Сначала читаем тело общим client-body буфером: лимит действует по
    // фактическим байтам, большие тела уходят в client_body_temp_path и
    // удаляются при успехе, ошибке и обрыве. Назначение до конца чтения не
    // создаётся/не меняется.
    let stored = match crate::client_body::buffer_request(
        request.into_body(),
        max_body,
        &location.reply.client_body,
        read_timeout,
    )
    .await
    {
        Ok((stored, _)) => stored,
        Err(crate::client_body::BodyError::Limit) => {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(crate::client_body::BodyError::Timeout) => {
            return text_response(StatusCode::REQUEST_TIMEOUT)
        }
        Err(crate::client_body::BodyError::Io) => return text_response(StatusCode::BAD_REQUEST),
        Err(crate::client_body::BodyError::Storage) => {
            return text_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    let put = match extra::begin_put(&root, &relative, location.extra.create_parents, access).await
    {
        Ok(put) => put,
        Err(status) => return text_response(status),
    };
    if let Err(status) = write_stored(&put, &stored).await {
        drop(put);
        return text_response(status);
    }
    commit_put(put).await
}

async fn commit_put(put: extra::PendingPut) -> Response<RespBody> {
    match put.commit().await {
        Ok(fresh) => empty_status(if fresh {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }),
        Err(status) => text_response(status),
    }
}

async fn write_stored(
    put: &extra::PendingPut,
    stored: &crate::client_body::StoredBody,
) -> Result<(), StatusCode> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(put.temp_path())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    match stored {
        crate::client_body::StoredBody::Memory(bytes) => file
            .write_all(bytes)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        crate::client_body::StoredBody::Temp { file: source, len } => {
            let mut input = tokio::fs::File::open(source.path())
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let copied = tokio::io::copy(&mut input, &mut file)
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            if copied != *len {
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    }
    file.sync_all()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn write_put(put: &extra::PendingPut, body: Incoming, len: u64) -> Result<(), StatusCode> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(put.temp_path())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    write_exact(&mut file, body, len).await?;
    file.sync_all()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn write_exact(
    file: &mut tokio::fs::File,
    mut body: Incoming,
    len: u64,
) -> Result<(), StatusCode> {
    let mut left = len;
    while left > 0 {
        let Some(next) = body.frame().await else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let frame = next.map_err(|_| StatusCode::BAD_REQUEST)?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let room = usize::try_from(left).unwrap_or(data.len());
        let n = data.len().min(room);
        file.write_all(&data[..n])
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        left -= u64::try_from(n).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok(())
}

async fn dav_delete(location: &Location, path: &str) -> Response<RespBody> {
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    match extra::delete_jailed(&root, &relative, location.extra.min_delete_depth).await {
        Ok(()) => empty_status(StatusCode::NO_CONTENT),
        Err(status) => text_response(status),
    }
}

async fn dav_mkcol(location: &Location, path: &str, headers: &HeaderMap) -> Response<RespBody> {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return text_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    match content_length(headers) {
        Ok(None) | Ok(Some(0)) => {}
        Ok(Some(_)) => return text_response(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    }
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    match extra::mkcol_jailed(&root, &relative, location.extra.dav_access).await {
        Ok(()) => empty_status(StatusCode::CREATED),
        Err(status) => text_response(status),
    }
}

async fn dav_transfer(
    location: &Location,
    path: &str,
    headers: &HeaderMap,
    relocate: bool,
) -> Response<RespBody> {
    let dest_raw = match one_text(headers, "destination") {
        Ok(Some(value)) => value,
        Ok(None) | Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    let decoded = match extra::destination_path(dest_raw, host_name(headers).as_deref()) {
        Ok(path) => path,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    let Some(files) = &location.files else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let from_rel = match mapped_path(&files.base, &location.kind, path) {
        Ok(relative) => relative,
        Err(status) => return text_response(status),
    };
    let dest_rel = match mapped_path(&files.base, &location.kind, &decoded) {
        Ok(relative) => relative,
        Err(status) => return text_response(status),
    };
    let root = files.base.path();
    let result = if relocate {
        extra::move_jailed(root, &from_rel, &dest_rel).await
    } else {
        extra::copy_jailed(root, &from_rel, &dest_rel).await
    };
    match result {
        Ok(fresh) => empty_status(if fresh {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        }),
        Err(status) => text_response(status),
    }
}

async fn dav_propfind(
    location: &Location,
    path: &str,
    headers: &HeaderMap,
    carried: Option<Request<Incoming>>,
    max_body: u64,
    read_timeout: Duration,
) -> Response<RespBody> {
    let depth_raw = match one_text(headers, "depth") {
        Ok(value) => value,
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
    };
    let Some(depth) = extra::propfind_depth(depth_raw) else {
        return text_response(StatusCode::FORBIDDEN);
    };
    // Тело PROPFIND (allprop/propname/prop) маленькое; читаем его не больше
    // чем на байт сверх лимита dav.rs, чтобы отличить «ровно лимит» от
    // «больше лимита» и ответить 413, не разбирая XML.
    const PROPFIND_BODY_CAP: u64 = 64 * 1024 + 1;
    match content_length(headers) {
        Ok(Some(len)) if len >= PROPFIND_BODY_CAP => {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        _ => {}
    }
    let (root, relative) = match relative_of(location, path) {
        Ok(pair) => pair,
        Err(status) => return text_response(status),
    };
    let body = match carried {
        Some(request) => {
            let limit = max_body.min(PROPFIND_BODY_CAP);
            match crate::client_body::buffer_request(
                request.into_body(),
                limit,
                &location.reply.client_body,
                read_timeout,
            )
            .await
            {
                Ok((stored, _)) => match stored.into_bytes().await {
                    Ok(bytes) => bytes,
                    Err(_) => return text_response(StatusCode::BAD_REQUEST),
                },
                Err(crate::client_body::BodyError::Limit) => {
                    return text_response(StatusCode::PAYLOAD_TOO_LARGE)
                }
                Err(crate::client_body::BodyError::Timeout) => {
                    return text_response(StatusCode::REQUEST_TIMEOUT)
                }
                Err(crate::client_body::BodyError::Io) => {
                    return text_response(StatusCode::BAD_REQUEST)
                }
                Err(crate::client_body::BodyError::Storage) => {
                    return text_response(StatusCode::INTERNAL_SERVER_ERROR)
                }
            }
        }
        None => Bytes::new(),
    };
    match extra::propfind_xml_body(
        &root,
        &relative,
        depth,
        &body,
        location.reply.core.etag,
        &location.reply.types,
    )
    .await
    {
        Ok(body) => page_response(
            StatusCode::MULTI_STATUS,
            "application/xml; charset=utf-8",
            body,
            false,
        ),
        Err(status) => text_response(status),
    }
}
