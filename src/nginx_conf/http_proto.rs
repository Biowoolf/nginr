use super::*;

#[derive(Clone)]
pub(super) struct Http2Draft {
    pub(super) on: Option<bool>,
    pub(super) max_concurrent_streams: Option<u32>,
    pub(super) max_header_size: Option<u32>,
    pub(super) max_field_size: Option<usize>,
    pub(super) max_requests: Option<u32>,
    pub(super) chunk_size: Option<usize>,
    pub(super) idle_timeout: Option<Duration>,
    pub(super) recv_timeout: Option<Duration>,
}

pub(super) fn fresh_http2() -> Http2Draft {
    Http2Draft {
        on: None,
        max_concurrent_streams: None,
        max_header_size: None,
        max_field_size: None,
        max_requests: None,
        chunk_size: None,
        idle_timeout: None,
        recv_timeout: None,
    }
}

pub(super) fn finish_http2(
    draft: &Http2Draft,
    listen_http2: bool,
) -> Result<crate::config::Http2, ConfigError> {
    let on = match (listen_http2, draft.on) {
        (true, Some(false)) => {
            return Err(ConfigError::Invalid("http2 задан по-разному".into()));
        }
        (true, _) => true,
        (false, Some(value)) => value,
        (false, None) => false,
    };
    Ok(crate::config::Http2 {
        on,
        max_concurrent_streams: draft.max_concurrent_streams.unwrap_or(128),
        max_header_size: draft.max_header_size.unwrap_or(16 * 1024),
        max_field_size: draft.max_field_size.unwrap_or(4 * 1024),
        max_requests: draft.max_requests.unwrap_or(1000),
        chunk_size: draft.chunk_size.unwrap_or(8 * 1024),
        idle_timeout: draft
            .idle_timeout
            .unwrap_or_else(|| Duration::from_secs(180)),
        recv_timeout: draft
            .recv_timeout
            .unwrap_or_else(|| Duration::from_secs(30)),
    })
}

pub(super) fn is_http2_directive(name: &str) -> bool {
    matches!(
        name,
        "http2"
            | "http2_max_concurrent_streams"
            | "http2_max_header_size"
            | "http2_max_field_size"
            | "http2_max_requests"
            | "http2_chunk_size"
            | "http2_idle_timeout"
            | "http2_recv_timeout"
            | "http2_push"
            | "http2_push_preload"
            | "http2_max_concurrent_pushes"
    )
}

pub(super) fn apply_http2(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut Http2Draft,
) -> Result<(), ConfigError> {
    match name {
        "http2" => draft.on = Some(on_off(args, placed, name)?),
        "http2_max_concurrent_streams" => {
            let value = one_u32(args, placed)?;
            draft.max_concurrent_streams =
                Some(in_range(name, value, 1, 65_535).map_err(|err| placed.wrap(err))?);
        }
        "http2_max_header_size" => {
            let value = one_size(args, placed)?;
            let value = in_range(name, value, 1024, 1024 * 1024).map_err(|err| placed.wrap(err))?;
            draft.max_header_size = Some(
                u32::try_from(value)
                    .map_err(|_| placed.invalid("http2_max_header_size вне диапазона"))?,
            );
        }
        "http2_max_field_size" => {
            let value = one_size(args, placed)?;
            let value = in_range(name, value, 1, 1024 * 1024).map_err(|err| placed.wrap(err))?;
            draft.max_field_size = Some(
                usize::try_from(value)
                    .map_err(|_| placed.invalid("http2_max_field_size вне диапазона"))?,
            );
        }
        "http2_max_requests" => {
            let value = one_u32(args, placed)?;
            if value == 0 {
                return Err(placed.invalid("http2_max_requests вне диапазона"));
            }
            draft.max_requests = Some(value);
        }
        "http2_chunk_size" => {
            let value = one_size(args, placed)?;
            let value = in_range(name, value, 1, 1024 * 1024).map_err(|err| placed.wrap(err))?;
            draft.chunk_size = Some(
                usize::try_from(value)
                    .map_err(|_| placed.invalid("http2_chunk_size вне диапазона"))?,
            );
        }
        "http2_idle_timeout" => {
            let value = one_time(args, placed)?;
            draft.idle_timeout = Some(check_duration(name, value).map_err(|err| placed.wrap(err))?);
        }
        "http2_recv_timeout" => {
            let value = one_time(args, placed)?;
            draft.recv_timeout = Some(check_duration(name, value).map_err(|err| placed.wrap(err))?);
        }
        "http2_push" => {
            if one_string(args, placed)? != "off" {
                return Err(placed.invalid("http2_push: есть в nginx, у нас пока нет"));
            }
        }
        "http2_push_preload" => {
            if on_off(args, placed, name)? {
                return Err(placed.invalid("http2_push_preload: есть в nginx, у нас пока нет"));
            }
        }
        "http2_max_concurrent_pushes" => {
            if one_u32(args, placed)? != 0 {
                return Err(
                    placed.invalid("http2_max_concurrent_pushes: есть в nginx, у нас пока нет")
                );
            }
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct Http3Draft {
    pub(super) on: Option<bool>,
    pub(super) max_concurrent_streams: Option<u32>,
    pub(super) handshake_timeout: Option<Duration>,
}

pub(super) fn fresh_http3() -> Http3Draft {
    Http3Draft {
        on: None,
        max_concurrent_streams: None,
        handshake_timeout: None,
    }
}

pub(super) fn child_http3(parent: &Http3Draft) -> Http3Draft {
    parent.clone()
}

pub(super) fn finish_http3(draft: &Http3Draft, listen_quic: bool) -> crate::config::Http3 {
    crate::config::Http3 {
        on: listen_quic && draft.on.unwrap_or(false),
        max_concurrent_streams: draft.max_concurrent_streams.unwrap_or(128),
        handshake_timeout: draft
            .handshake_timeout
            .unwrap_or_else(|| Duration::from_secs(10)),
    }
}

pub(super) fn is_http3_directive(name: &str) -> bool {
    matches!(
        name,
        "http3"
            | "http3_max_concurrent_streams"
            | "quic_handshake_timeout"
            | "http3_hq"
            | "quic_retry"
            | "quic_host_key"
            | "quic_active_connection_id_limit"
    )
}

pub(super) fn apply_http3(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut Http3Draft,
) -> Result<(), ConfigError> {
    match name {
        "http3" => draft.on = Some(on_off(args, placed, name)?),
        "http3_max_concurrent_streams" => {
            let value = one_u32(args, placed)?;
            draft.max_concurrent_streams =
                Some(in_range(name, value, 1, 65_535).map_err(|err| placed.wrap(err))?);
        }
        "quic_handshake_timeout" => {
            let value = one_time(args, placed)?;
            draft.handshake_timeout =
                Some(check_duration(name, value).map_err(|err| placed.wrap(err))?);
        }
        "http3_hq" | "quic_retry" | "quic_host_key" | "quic_active_connection_id_limit" => {
            return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}
