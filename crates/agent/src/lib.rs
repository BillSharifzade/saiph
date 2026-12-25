//! The endpoint agent. See `docs/ARCHITECTURE.md` for how the parts fit.

pub mod alive;
pub mod attribution;
pub mod block;
pub mod buffer;
pub mod capture;
pub mod channel;
pub mod config;
pub mod control;
pub mod extension;
pub mod gateway;
pub mod hello;
pub mod identity;
pub mod intercept_ca;
#[cfg(windows)]
pub mod owner;
pub mod proxy;
pub mod state;
pub mod supervisor;
mod tls;
pub mod update;
pub mod upload;
pub mod upstream;
mod ws;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
