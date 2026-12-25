//! Подготовка нового состояния сервера для reload без закрытия живых сокетов.

use crate::config::Config;

use super::listener::{bind_door_reusing, Door, ListenBind};
use super::ServeError;

pub(super) struct Prepared {
    pub(super) doors: Vec<Door>,
    pub(super) streams: Vec<crate::stream::Bound>,
    pub(super) mails: Vec<crate::mail::Bound>,
    pub(super) config: Config,
}

pub(super) async fn prepare(
    mut config: Config,
    old_doors: &[Door],
    old_streams: &[crate::stream::Bound],
    old_mails: &[crate::mail::Bound],
    old_config: &Config,
    retired_quic: &[quinn::Endpoint],
    retired_udp: &[crate::stream::Bound],
) -> Result<Prepared, ServeError> {
    graft_sessions(&mut config, old_config);
    let doors = bind_http_doors(&config, old_doors, retired_quic).await?;
    let streams =
        crate::stream::bind_doors_reusing_retired(&config.stream, old_streams, retired_udp)
            .await
            .map_err(|fail| match fail {
                crate::stream::BindFail::Inet { addr, source } => ServeError::Bind { addr, source },
                crate::stream::BindFail::Unix { path, source } => ServeError::Unix { path, source },
            })?;
    let mails = crate::mail::bind_doors_reusing(&config.mail, old_mails)
        .await
        .map_err(|fail| match fail {
            crate::mail::BindFail::Inet { addr, source } => ServeError::Bind { addr, source },
            crate::mail::BindFail::Unix { path, source } => ServeError::Unix { path, source },
        })?;
    if doors.is_empty() && streams.is_empty() && mails.is_empty() {
        return Err(ServeError::Bind {
            addr: config.listen,
            source: std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "нет listen"),
        });
    }
    Ok(Prepared {
        doors,
        streams,
        mails,
        config,
    })
}

async fn bind_http_doors(
    config: &Config,
    old_doors: &[Door],
    retired_quic: &[quinn::Endpoint],
) -> Result<Vec<Door>, ServeError> {
    let mut doors = Vec::new();
    if !config.serve_http {
        return Ok(doors);
    }
    let mut used = vec![false; old_doors.len()];
    doors.push(
        bind_door_reusing(
            config.listen,
            config.tls.clone(),
            config.sites.clone(),
            config.http2.clone(),
            config.http3.clone(),
            config.proxy_protocol,
            ListenBind {
                backlog: config.listen_backlog,
                ipv6only: config.listen_ipv6only,
                reuseport: config.listen_reuseport,
                rcvbuf: config.listen_rcvbuf,
                sndbuf: config.listen_sndbuf,
                so_keepalive: config.listen_so_keepalive,
                copies: config.accept_workers(),
            },
            take_reuse(old_doors, &mut used, config.listen),
            retired_quic,
        )
        .await?,
    );
    for extra in &config.others {
        doors.push(
            bind_door_reusing(
                extra.listen,
                extra.tls.clone(),
                extra.sites.clone(),
                extra.http2.clone(),
                extra.http3.clone(),
                extra.proxy_protocol,
                ListenBind {
                    backlog: extra.backlog,
                    ipv6only: extra.ipv6only,
                    reuseport: extra.reuseport,
                    rcvbuf: extra.rcvbuf,
                    sndbuf: extra.sndbuf,
                    so_keepalive: extra.so_keepalive,
                    copies: config.accept_workers(),
                },
                take_reuse(old_doors, &mut used, extra.listen),
                retired_quic,
            )
            .await?,
        );
    }
    Ok(doors)
}

fn take_reuse<'a>(
    old: &'a [Door],
    used: &mut [bool],
    listen: std::net::SocketAddr,
) -> Option<&'a Door> {
    old.iter().enumerate().find_map(|(index, door)| {
        if used[index] {
            return None;
        }
        let same = door.listen == listen
            || (listen.port() != 0 && door.local_addr == listen)
            || (listen.port() == 0 && door.listen.port() == 0 && door.listen.ip() == listen.ip());
        if same {
            used[index] = true;
            Some(door)
        } else {
            None
        }
    })
}

fn graft_sessions(config: &mut Config, old: &Config) {
    if let (Some(next), Some(previous)) = (config.tls.as_mut(), old.tls.as_ref()) {
        crate::tls::reuse_sessions(next, previous);
    }
    for extra in &mut config.others {
        let Some(previous) = old.others.iter().find(|candidate| {
            candidate.listen == extra.listen
                || (extra.listen.port() == 0
                    && candidate.listen.port() == 0
                    && candidate.listen.ip() == extra.listen.ip())
        }) else {
            continue;
        };
        if let (Some(next), Some(previous)) = (extra.tls.as_mut(), previous.tls.as_ref()) {
            crate::tls::reuse_sessions(next, previous);
        }
    }
    for spec in &mut config.stream.specs {
        let Some(previous) = old
            .stream
            .specs
            .iter()
            .find(|candidate| candidate.bind == spec.bind)
        else {
            continue;
        };
        if let (Some(next), Some(previous)) = (spec.tls.as_mut(), previous.tls.as_ref()) {
            crate::tls::reuse_sessions(next, previous);
        }
    }
    let listens: Vec<(usize, crate::mail::MailListen)> = config
        .mail
        .doors
        .iter()
        .map(|door| {
            (
                std::sync::Arc::as_ptr(&door.session) as usize,
                door.listen.clone(),
            )
        })
        .collect();
    let mut grafted = std::collections::HashMap::new();
    for door in &mut config.mail.doors {
        let key = std::sync::Arc::as_ptr(&door.session) as usize;
        if let Some(session) = grafted.get(&key) {
            door.session = std::sync::Arc::clone(session);
            continue;
        }
        let previous = listens.iter().find_map(|(candidate_key, listen)| {
            if *candidate_key != key {
                return None;
            }
            old.mail
                .doors
                .iter()
                .find(|old_door| crate::mail::same_mail_listen(&old_door.listen, listen))
        });
        let Some(previous) = previous else {
            continue;
        };
        let mut session = (*door.session).clone();
        if let (Some(next), Some(previous)) = (
            session.tls_setup.as_mut(),
            previous.session.tls_setup.as_ref(),
        ) {
            crate::tls::reuse_sessions(next, previous);
            session.tls = Some(std::sync::Arc::clone(&next.config));
        }
        let session = std::sync::Arc::new(session);
        grafted.insert(key, std::sync::Arc::clone(&session));
        door.session = session;
    }
}
