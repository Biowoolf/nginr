//! Модульные тесты обратного прокси.
//!
//! Группы в каталоге `tests/` включаются через `include!`
//! в этот же модуль: путь `proxy::tests` и полные имена тестов
//! сохраняются.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::*;

include!("tests/common.rs");
include!("tests/upstream.rs");
include!("tests/cache_basics.rs");
include!("tests/mirror_slice.rs");
include!("tests/cache_stale.rs");
include!("tests/cache_lock_config.rs");
include!("tests/cache_lock.rs");
include!("tests/timeouts_pool.rs");
include!("tests/cache_storage.rs");
include!("tests/cache_hot_tier.rs");
include!("tests/cache_streaming_store.rs");
include!("tests/cache_streaming_chunked.rs");
include!("tests/phase_stats.rs");
include!("tests/trace.rs");
include!("tests/tls_upstream.rs");
include!("tests/rewrite.rs");
include!("tests/cache_policy.rs");
include!("tests/cache_fs.rs");
include!("tests/cache_refresh.rs");
include!("tests/dns.rs");
include!("tests/buffering.rs");
include!("tests/request_controls.rs");
include!("tests/error_policy.rs");
include!("tests/bind_keepalive.rs");
include!("tests/cache_loader.rs");
include!("tests/cache_manager.rs");
