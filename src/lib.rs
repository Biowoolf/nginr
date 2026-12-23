#![forbid(unsafe_code)]

mod access;
mod acme;
mod apps;
mod client_body;
mod config;
mod dns;
mod extra;
mod grpc;
mod hist;
mod http;
mod mail;
mod metrics;
pub mod otel;
mod proxy;
mod reply;
mod server;
mod stream;
mod tls;
pub mod trace;
mod vars;

pub use config::{load, Config, ConfigError};
pub use server::{ReloadError, ServeError, Server};
