//! gRPC client for the DarkFi lightwallet server.
//!
//! This module provides a Rust-native tonic gRPC client that connects to
//! `darkfi-lightwalletd` and retrieves compact blocks, OMR digests, and
//! server capabilities for the mobile sync engine.
//!
//! The tonic client runs on tokio, which is bridged to the smol runtime
//! via `async_compat::Compat`. All public async methods can be called
//! from smol executors.
//!
//! Used by `sync.rs` when the lightwallet path is active.
//!
//! ## Client behavior
//!
//! - **Semantic gRPC error codes**: classify errors by retryability so the
//!   sync loop can decide whether to retry.
//! - **Startup health-check**: probe the server before accepting wallet
//!   sync requests.
//! - **Debug logging at gRPC entrypoints**: every RPC call is logged at
//!   DEBUG level with method name and timing.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod pool;
mod rpc;
#[cfg(test)]
mod tests;
mod tls;
pub(crate) use tls::ring_crypto_provider;
mod types;
mod validation;

pub use pool::*;
#[allow(unused_imports)]
use tls::*;
pub use types::*;
pub use validation::*;
