//! Standalone dotenv secrets vault: per-value ECIES encryption of `.env` files,
//! a local keyring, a trust store, and a managed git pre-commit plaintext guard.
//!
//! This crate is self-contained; see `support` for the local helper
//! implementations shared by the commands.
pub mod support;
pub mod trust;
pub mod vault;

pub use support::OutputFormat;
pub use trust::{TrustEntry, TrustStore, TrustStoreError};
