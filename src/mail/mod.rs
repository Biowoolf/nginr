//! Почта IMAP, POP3 и SMTP. Логин проверяет внешний HTTP, затем байты склеиваются.
//! STARTTLS — рукопожатие rustls на уже принятом соединении. Своего стека TLS нет.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::FutureExt;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::version::{TLS12, TLS13};
use rustls::ServerConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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
mod tls;

use self::auth::*;
use self::backend::*;
use self::imap::*;
use self::pop3::*;
use self::protocol::*;
pub use self::session::*;
use self::smtp::*;
pub use self::tls::*;
