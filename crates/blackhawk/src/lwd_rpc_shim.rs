//! In-process stand-in for the few darkfid JSON-RPC methods `drk` calls while
//! building transactions.
//!
//! Upstream `drk` (DarkFi `breaking-darkfid`) asks darkfid for zkas bincodes,
//! fees, simulation, the next block height and the block target. The mobile
//! wallet has no darkfid; it talks to lightwalletd only. The old Nighthawk
//! DarkFi fork patched `drk::rpc` with process-wide fallbacks. Upstream has no
//! such hooks, so blackhawk serves those methods itself on a loopback socket
//! and hands `drk` that endpoint when no darkfid URL is configured.
//!
//! Answers:
//! - `blockchain.lookup_zkas`: circuits from the lightwalletd `LookupZkas`
//!   cache (`zkas_cache`). Callers prefetch before building.
//! - `tx.calculate_fee`: [`LIGHTWALLET_FEE_OVERESTIMATE_ATOMIC`]. `drk` adds
//!   the fee-call gas on top.
//! - `tx.simulate`: `true`. lightwalletd `SendTransaction` validates.
//! - `blockchain.best_fork_next_block_height` / `blockchain.block_target`:
//!   values from lightwalletd `GetLightInfo`, set by [`set_chain_context`].
//!   Errors when unset.
//!
//! Every other method, including `tx.broadcast`, returns "method not found",
//! so `drk` paths that need a real darkfid still fail closed.

use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddrV4, TcpListener as StdTcpListener},
    sync::{Arc, OnceLock, RwLock},
    time::Duration,
};

use async_trait::async_trait;
use darkfi::{
    rpc::{
        jsonrpc::{ErrorCode, JsonError, JsonRequest, JsonResponse, JsonResult},
        server::{listen_and_serve, RequestHandler},
        settings::RpcSettings,
        util::JsonValue,
    },
    system::{StoppableTask, StoppableTaskPtr},
    util::encoding::base64,
};
use smol::lock::{Mutex, MutexGuard, OnceCell};
use url::Url;

/// Conservative TransferV1+FeeV1 overpay returned for `tx.calculate_fee`.
/// Same value the old Nighthawk `drk` fork used without darkfid.
pub const LIGHTWALLET_FEE_OVERESTIMATE_ATOMIC: u64 = 5_000_000;

/// `(next_block_height, block_target)` from lightwalletd `GetLightInfo`.
static CHAIN_CONTEXT: OnceLock<RwLock<(Option<u32>, Option<u32>)>> = OnceLock::new();

fn chain_context_slot() -> &'static RwLock<(Option<u32>, Option<u32>)> {
    CHAIN_CONTEXT.get_or_init(|| RwLock::new((None, None)))
}

/// Install the chain height and block target `drk` DAO flows ask for.
/// `(None, None)` clears them.
pub fn set_chain_context(next_height: Option<u32>, block_target: Option<u32>) {
    if let Ok(mut slot) = chain_context_slot().write() {
        *slot = (next_height, block_target);
    }
}

fn chain_context() -> (Option<u32>, Option<u32>) {
    chain_context_slot()
        .read()
        .map(|g| *g)
        .unwrap_or((None, None))
}

struct LwdRpcShim {
    connections: Mutex<HashSet<StoppableTaskPtr>>,
}

fn number(value: u64, id: i64) -> JsonResult {
    JsonResponse::new(JsonValue::Number(value as f64), id).into()
}

fn error(code: ErrorCode, msg: String, id: i64) -> JsonResult {
    JsonError::new(code, Some(msg), id).into()
}

fn lookup_zkas(params: &JsonValue, id: i64) -> JsonResult {
    let contract_id = match params.get::<Vec<JsonValue>>().map(|v| v.as_slice()) {
        Some([JsonValue::String(s)]) => s.clone(),
        _ => {
            return error(
                ErrorCode::InvalidParams,
                "expected [contract_id]".into(),
                id,
            )
        }
    };
    let entries = crate::zkas_cache::global_zkas_cache().entries_for_contract(&contract_id);
    if entries.is_empty() {
        return error(
            ErrorCode::ServerError(-32200),
            format!("zkas cache empty for {contract_id}; LookupZkas prefetch required"),
            id,
        );
    }
    let out = entries
        .into_iter()
        .map(|(ns, bincode)| {
            JsonValue::Array(vec![
                JsonValue::String(ns),
                JsonValue::String(base64::encode(&bincode)),
            ])
        })
        .collect();
    JsonResponse::new(JsonValue::Array(out), id).into()
}

#[async_trait]
impl RequestHandler<()> for LwdRpcShim {
    async fn handle_request(&self, req: JsonRequest) -> JsonResult {
        match req.method.as_str() {
            "ping" => self.pong(req.id, req.params).await,
            "blockchain.lookup_zkas" => lookup_zkas(&req.params, req.id),
            "tx.calculate_fee" => number(LIGHTWALLET_FEE_OVERESTIMATE_ATOMIC, req.id),
            "tx.simulate" => JsonResponse::new(JsonValue::Boolean(true), req.id).into(),
            "blockchain.best_fork_next_block_height" => match chain_context().0 {
                Some(h) => number(h.into(), req.id),
                None => error(
                    ErrorCode::ServerError(-32201),
                    "next block height unknown: lightwalletd GetLightInfo not loaded".into(),
                    req.id,
                ),
            },
            "blockchain.block_target" => match chain_context().1 {
                Some(t) => number(t.into(), req.id),
                None => error(
                    ErrorCode::ServerError(-32201),
                    "block target unknown: lightwalletd GetLightInfo not loaded".into(),
                    req.id,
                ),
            },
            m => error(
                ErrorCode::MethodNotFound,
                format!("{m} needs darkfid; this wallet uses lightwalletd only"),
                req.id,
            ),
        }
    }

    async fn connections_mut(&self) -> MutexGuard<'life0, HashSet<StoppableTaskPtr>> {
        self.connections.lock().await
    }
}

static ENDPOINT: OnceCell<Url> = OnceCell::new();

/// Loopback endpoint of the shim, started on first use on the shared executor.
pub async fn endpoint() -> Result<Url, String> {
    ENDPOINT.get_or_try_init(start).await.cloned()
}

async fn start() -> Result<Url, String> {
    let ex = crate::try_shared_executor()?;

    // Reserve a free loopback port, then let DarkFi's listener bind it.
    let port = StdTcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .and_then(|l| l.local_addr())
        .map_err(|e| format!("lwd rpc shim: reserve port: {e}"))?
        .port();
    let url = Url::parse(&format!("tcp://127.0.0.1:{port}"))
        .map_err(|e| format!("lwd rpc shim url: {e}"))?;

    let settings = RpcSettings {
        listen: vec![url.clone()],
        disabled_methods: vec![],
    };
    let handler = Arc::new(LwdRpcShim {
        connections: Mutex::new(HashSet::new()),
    });
    let task = StoppableTask::new();
    task.start(
        listen_and_serve(settings, handler, None, ex.clone()),
        |res| async move {
            if let Err(e) = res {
                tracing::warn!(target: "lwd-rpc-shim", "stopped: {e}");
            }
        },
        darkfi::Error::RpcServerStopped,
        ex,
    );

    // Wait until the listener accepts, so drk's first dial succeeds.
    for _ in 0..200 {
        if smol::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return Ok(url);
        }
        smol::Timer::after(Duration::from_millis(10)).await;
    }
    Err(format!("lwd rpc shim did not start on 127.0.0.1:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use darkfi::rpc::client::RpcClient;

    #[test]
    fn shim_answers_drk_methods_and_refuses_broadcast() {
        let ex = crate::try_shared_executor().unwrap();
        smol::block_on(async {
            let url = endpoint().await.unwrap();
            let client = RpcClient::new(url, ex).await.unwrap();

            let fee = client
                .request(JsonRequest::new(
                    "tx.calculate_fee",
                    JsonValue::Array(vec![
                        JsonValue::String(String::new()),
                        JsonValue::Boolean(false),
                    ]),
                ))
                .await
                .unwrap();
            assert_eq!(
                *fee.get::<f64>().unwrap() as u64,
                LIGHTWALLET_FEE_OVERESTIMATE_ATOMIC
            );

            let sim = client
                .request(JsonRequest::new(
                    "tx.simulate",
                    JsonValue::Array(vec![JsonValue::String(String::new())]),
                ))
                .await
                .unwrap();
            assert!(*sim.get::<bool>().unwrap());

            set_chain_context(Some(1234), Some(90));
            let h = client
                .request(JsonRequest::new(
                    "blockchain.best_fork_next_block_height",
                    JsonValue::Array(vec![]),
                ))
                .await
                .unwrap();
            assert_eq!(*h.get::<f64>().unwrap() as u32, 1234);
            let t = client
                .request(JsonRequest::new(
                    "blockchain.block_target",
                    JsonValue::Array(vec![]),
                ))
                .await
                .unwrap();
            assert_eq!(*t.get::<f64>().unwrap() as u32, 90);
            set_chain_context(None, None);

            assert!(client
                .request(JsonRequest::new(
                    "tx.broadcast",
                    JsonValue::Array(vec![JsonValue::String(String::new())]),
                ))
                .await
                .is_err());
            client.stop().await;
        });
    }
}
