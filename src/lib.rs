//! PopVPN CLI rebuild library (wave6: audit-fix wave — TLS chain validation, config null/blob interop,
//! signal-safe cleanup guards, encrypted-401 decrypt, store locking/atomic writes).

pub mod api;
pub mod config;
pub mod constants;
pub mod crypto;
pub mod dns;
pub mod dto;
pub mod envelope;
pub mod failover;
pub mod guards;
pub mod health;
pub mod killswitch;
pub mod lifecycle;
pub mod preflight;
pub mod store;
pub mod tls;
pub mod watchdog;
pub mod xray;
