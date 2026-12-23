//! Почта IMAP, POP3 и SMTP. Логин проверяет внешний HTTP, затем байты склеиваются.
//! `listen ... ssl` и STARTTLS используют общий TLS-профиль: рукопожатие rustls
//! выполняется до приветствия либо до продолжения протокола. Своего стека TLS нет.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::future::FutureExt;
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::trace::{self, SpanKind};

mod auth;
mod backend;
mod imap;
mod pop3;
mod protocol;
mod session;
mod smtp;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_m4;
#[cfg(test)]
mod tests_m5;
#[cfg(test)]
mod tests_m6;
#[cfg(test)]
mod tests_m7;
mod tls;

use self::auth::*;
use self::backend::*;
use self::imap::*;
use self::pop3::*;
use self::protocol::*;
pub use self::session::*;
use self::smtp::*;
pub use self::tls::*;
