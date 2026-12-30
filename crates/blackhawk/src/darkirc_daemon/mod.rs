//! In-process darkirc daemon for mobile.
//!
//! The darkirc daemon runs as a background thread inside the FFI library.
//! It connects to the DarkFi P2P network and syncs the event graph (DAG).
//! Messages are passed directly to the UI via UniFFI callbacks.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};

use darkfi_serial::{deserialize_async, deserialize_async_partial, serialize_async};
use smol::Executor;
use zeroize::{Zeroize, Zeroizing};

use crate::{DarkfiWalletNativeError, DarkircEventCallback};

mod daemon;
mod delivery;
mod dm_crypto;
#[cfg(test)]
mod tests;
mod transport;
pub(crate) mod wallet_frames;

pub use daemon::*;
pub use delivery::dm_retry_delay_secs;
pub use dm_crypto::*;
use transport::*;

pub(super) const MAX_RELAYED_IDS: usize = 10_000;

pub(super) struct BoundedIdSet {
    set: HashSet<String>,
    order: VecDeque<String>,
    cap: usize,
}

impl BoundedIdSet {
    fn new(cap: usize) -> Self {
        Self {
            set: HashSet::with_capacity(cap.min(1024)),
            order: VecDeque::with_capacity(cap.min(1024)),
            cap: cap.max(1),
        }
    }

    fn insert(&mut self, id: String) -> bool {
        if self.set.contains(&id) {
            return false;
        }
        while self.set.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(id.clone());
        self.set.insert(id)
    }
}

pub(super) fn dispatch_darkirc_message(
    cb: &dyn DarkircEventCallback,
    event_id: String,
    channel: String,
    nick: String,
    message: String,
    timestamp: u64,
    is_outgoing: bool,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        cb.on_message(event_id, channel, nick, message, timestamp, is_outgoing);
    }));
}

/// Route one decrypted event: acknowledgements become `on_delivered`, texts go
/// to `on_message` (as `nhmsg:<id>` when enveloped) and incoming enveloped
/// texts are acknowledged. Every copy is acknowledged, because a resend means
/// the sender never saw the earlier acknowledgement. Wallet frames take their
/// own way ([`wallet_frames`]).
fn handle_presented(
    cb: &dyn DarkircEventCallback,
    event_id: String,
    shown: PresentedPrivmsg,
    timestamp: u64,
) {
    if let Some(id) = shown.ack_for.clone() {
        if !shown.is_outgoing {
            wallet_frames::on_ack(&shown, &id);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                cb.on_delivered(shown.channel, id);
            }));
        }
        return;
    }
    if let Some(kind) = blackhawk_chat_frames::frame_kind(&shown.msg) {
        wallet_frames::on_frame(cb, shown, kind, timestamp);
        return;
    }
    let event_id = match &shown.message_id {
        Some(id) => format!("{}{id}", delivery::EVENT_ID_PREFIX),
        None => event_id,
    };
    if let (Some(id), false) = (&shown.message_id, shown.is_outgoing) {
        queue_ack(&shown.channel, id);
    }
    dispatch_darkirc_message(
        cb,
        event_id,
        shown.channel,
        shown.nick,
        shown.msg,
        timestamp,
        shown.is_outgoing,
    );
}

/// Hard cap on queued delivery acknowledgements waiting for peer sync.
pub(super) const MAX_ACK_QUEUE: usize = MAX_RELAYED_IDS;

/// Sender half of the bounded, deduplicated acknowledgement queue.
#[derive(Clone)]
pub(super) struct AckSender {
    tx: smol::channel::Sender<(String, String)>,
    pending: Arc<Mutex<HashSet<(String, String)>>>,
}

impl AckSender {
    pub(super) fn try_send(&self, item: (String, String)) -> bool {
        let inserted = match self.pending.lock() {
            Ok(mut set) => set.insert(item.clone()),
            Err(_) => return false,
        };
        if !inserted {
            return false;
        }
        if self.tx.try_send(item.clone()).is_ok() {
            return true;
        }
        if let Ok(mut set) = self.pending.lock() {
            set.remove(&item);
        }
        false
    }
}

/// Receiver half of the bounded, deduplicated acknowledgement queue.
pub(super) struct AckReceiver {
    rx: smol::channel::Receiver<(String, String)>,
    pending: Arc<Mutex<HashSet<(String, String)>>>,
}

impl AckReceiver {
    pub(super) async fn recv(&self) -> Result<(String, String), smol::channel::RecvError> {
        let item = self.rx.recv().await?;
        if let Ok(mut set) = self.pending.lock() {
            set.remove(&item);
        }
        Ok(item)
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.rx.len()
    }
}

/// Acknowledgements waiting to be published: `(contact, message id)`.
pub(super) type AckQueue = (AckSender, AckReceiver);

/// Bounded and deduplicated by `(contact, id)` so offline/mesh-only bursts
/// cannot grow memory without bound while still holding long cached replays.
pub(super) fn ack_queue() -> AckQueue {
    let (tx, rx) = smol::channel::bounded(MAX_ACK_QUEUE);
    let pending = Arc::new(Mutex::new(HashSet::new()));
    (
        AckSender {
            tx,
            pending: Arc::clone(&pending),
        },
        AckReceiver { rx, pending },
    )
}

/// Installed by the running daemon, which drains it into DMs.
pub(super) static ACK_QUEUE: Mutex<Option<AckSender>> = Mutex::new(None);

pub(super) fn install_ack_queue(queue: &AckSender) {
    if let Ok(mut slot) = ACK_QUEUE.lock() {
        *slot = Some(queue.clone());
    }
}

/// Take `queue` out of use, unless a newer daemon has installed its own.
pub(super) fn remove_ack_queue(queue: &AckSender) {
    if let Ok(mut slot) = ACK_QUEUE.lock() {
        if (slot.as_ref()).is_some_and(|current| Arc::ptr_eq(&current.pending, &queue.pending)) {
            *slot = None;
        }
    }
}

fn queue_ack(contact: &str, id: &str) {
    let sender = ACK_QUEUE.lock().ok().and_then(|slot| slot.clone());
    if let Some(sender) = sender {
        let _ = sender.try_send((contact.to_string(), id.to_string()));
    }
}

/// Deliver DAG history to the UI, skipping ids already sent by the live relay or
/// an earlier replay. Undecryptable foreign DMs are dropped cleanly.
///
/// `seen` is locked only for the O(1) dedup insert. Holding it across
/// decryption (disk I/O) and the UI callback stalled the live relay task for
/// the whole replay, and a callback that re-entered FFI could wait on it.
pub(super) async fn replay_history(
    history: Vec<darkfi::event_graph::Event>,
    callback: &Option<Arc<dyn DarkircEventCallback>>,
    seen: &smol::lock::Mutex<BoundedIdSet>,
    generation: u64,
) {
    let Some(cb) = callback else { return };
    for ev in history {
        if this_daemon_should_exit(generation) {
            break;
        }
        let eid = ev.id().to_hex().to_string();
        if !seen.lock().await.insert(eid.clone()) {
            continue;
        }
        if let Ok((privmsg, _)) = deserialize_async_partial::<Privmsg>(ev.content()).await {
            if let Some(shown) = present_privmsg(privmsg) {
                handle_presented(cb.as_ref(), eid, shown, ev.header.timestamp);
            }
        }
    }
}

/// Daemon lifecycle states exposed to Swift/Kotlin via UniFFI.
pub(super) const STATUS_NOT_RUNNING: u8 = 0;
pub(super) const STATUS_STARTING: u8 = 1;
pub(super) const STATUS_RUNNING: u8 = 2;
pub(super) const STATUS_STOPPING: u8 = 3;
pub(super) const STATUS_FAILED: u8 = 4;

/// Global daemon state (atomically updated).
pub(super) static DAEMON_STATUS: AtomicU8 = AtomicU8::new(STATUS_NOT_RUNNING);

/// Bumped on every accepted start. A thread may publish status or clear the
/// shared session only while this still equals the generation it started with.
/// A hung `p2p.stop` otherwise stores `not_running` over the daemon that
/// replaced it.
pub(super) static DAEMON_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Monotonic milliseconds when the current stop was requested. Zero means no
/// stop is in progress. A start may replace a stop that has been pending for
/// [`STUCK_STOP_MS`] so chat cannot stay on `stopping` forever.
pub(super) static STOP_REQUESTED_MS: AtomicU64 = AtomicU64::new(0);

/// How long a stop may sit in `stopping` before the next start replaces it.
/// Upstream darkfi `48e024246` fixed the `outbound_session` retry spin on
/// `P2p::stop()`, so stops normally finish in <100ms; this remains a defensive
/// guard against stalled OS sockets / I/O and sits below the 5s Kotlin wait.
pub(super) const STUCK_STOP_MS: u64 = 3_000;

pub(super) fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    start.elapsed().as_millis() as u64
}

pub(super) fn daemon_generation_owns(owner: u64, current: u64) -> bool {
    owner == current
}

pub(super) fn this_daemon_should_exit(generation: u64) -> bool {
    if !daemon_generation_owns(generation, DAEMON_GENERATION.load(Ordering::SeqCst)) {
        return true;
    }
    DAEMON_STATUS.load(Ordering::SeqCst) == STATUS_STOPPING
}

/// A live daemon is refused. A stop that has not finished is refused until it
/// has been pending for [`STUCK_STOP_MS`]. `None` means the stop age is
/// unknown, which is treated as already stuck.
pub(crate) fn may_replace_daemon(status: u8, stop_pending_ms: Option<u64>) -> bool {
    match status {
        STATUS_RUNNING | STATUS_STARTING => false,
        STATUS_STOPPING => stop_pending_ms.unwrap_or(u64::MAX) >= STUCK_STOP_MS,
        _ => true,
    }
}

pub(super) fn stop_pending_ms() -> Option<u64> {
    let requested = STOP_REQUESTED_MS.load(Ordering::SeqCst);
    if requested == 0 {
        None
    } else {
        Some(monotonic_ms().saturating_sub(requested))
    }
}

/// Clear the lifecycle slots installed by `start_darkirc_inner` if generation
/// `generation` still owns them. Ownership is re-checked while holding both
/// write locks so an exiting daemon cannot wipe the callback or stop channel
/// of a daemon that replaced it between the check and the write.
pub(super) async fn clear_lifecycle_slots_if_owner(generation: u64) {
    let mut cb_slot = CALLBACK.write().await;
    let mut stop_slot = STOP_CHANNEL.write().await;
    if !daemon_generation_owns(generation, DAEMON_GENERATION.load(Ordering::SeqCst)) {
        return;
    }
    *cb_slot = None;
    *stop_slot = None;
    DAG_SYNCED.store(0, Ordering::Relaxed);
}

pub(super) fn publish_daemon_exit(generation: u64, failed: bool) {
    if !daemon_generation_owns(generation, DAEMON_GENERATION.load(Ordering::SeqCst)) {
        return;
    }
    if failed {
        DAEMON_STATUS.store(STATUS_FAILED, Ordering::Relaxed);
        set_phase(PHASE_FAILED);
    } else {
        DAEMON_STATUS.store(STATUS_NOT_RUNNING, Ordering::Relaxed);
        set_phase(PHASE_STOPPED);
    }
}

pub(super) fn signal_stop_channel() {
    crate::block_on(async {
        if let Some((ref tx, _)) = *STOP_CHANNEL.read().await {
            let _ = tx.try_send(());
            tx.close();
        }
    });
}

pub(super) async fn clear_session_if_owner(generation: u64) {
    release_shared_session(generation).await;
}

/// Drop the process-wide EventGraph and P2P handles.
///
/// Those handles own the datastore lock. A daemon thread that lost its
/// generation is not allowed to clear them, so a replacement start used to
/// leave the previous database open forever. Every later `open` then failed
/// and chat stayed on the error screen after the first disconnect.
pub(super) async fn release_shared_session(generation: u64) {
    let mut event_graph = EVENT_GRAPH.write().await;
    let mut p2p = P2P.write().await;
    if !daemon_generation_owns(generation, DAEMON_GENERATION.load(Ordering::SeqCst)) {
        return;
    }
    *event_graph = None;
    *p2p = None;
}

pub(super) async fn install_shared_session(
    generation: u64,
    event_graph: darkfi::event_graph::EventGraphPtr,
    p2p: darkfi::net::P2pPtr,
) {
    let mut event_graph_slot = EVENT_GRAPH.write().await;
    let mut p2p_slot = P2P.write().await;
    if !daemon_generation_owns(generation, DAEMON_GENERATION.load(Ordering::SeqCst)) {
        return;
    }
    *event_graph_slot = Some(event_graph);
    *p2p_slot = Some(p2p);
}

/// Defensive timeout guard around async teardown calls (`p2p.stop`, `prune.stop`,
/// task cancels). Upstream darkfi `48e024246` fixed the `outbound_session` spin
/// loop during `P2p::stop()`, so teardown normally completes promptly; 2s bounds
/// worst-case OS socket stalls during mobile network switches.
pub(super) async fn abandon_after<T>(
    label: &'static str,
    fut: impl std::future::Future<Output = T>,
) {
    smol::future::race(
        async move {
            let _ = fut.await;
        },
        async move {
            smol::Timer::after(std::time::Duration::from_secs(2)).await;
            tracing::warn!("darkirc {label} did not finish within 2s");
        },
    )
    .await;
}

/// Fine-grained connection phase for UI (independent of coarse DAEMON_STATUS).
pub(super) const PHASE_STOPPED: u8 = 0;
pub(super) const PHASE_STARTING: u8 = 1;
pub(super) const PHASE_WAITING_FOR_PEERS: u8 = 2;
pub(super) const PHASE_STATIC_SYNC: u8 = 3;
pub(super) const PHASE_SYNCING_DAG: u8 = 4;
pub(super) const PHASE_LOADING_HISTORY: u8 = 5;
pub(super) const PHASE_CONNECTED: u8 = 6;
pub(super) const PHASE_STOPPING: u8 = 7;
pub(super) const PHASE_FAILED: u8 = 8;

pub(super) static CONNECTION_PHASE: AtomicU8 = AtomicU8::new(PHASE_STOPPED);

pub(super) fn set_phase(phase: u8) {
    let prev = CONNECTION_PHASE.swap(phase, Ordering::Relaxed);
    if prev == phase {
        return;
    }
    crate::darkirc_daemon::daemon::write_phase_log(&format!(
        "phase {}",
        match phase {
            PHASE_STOPPED => "stopped",
            PHASE_STARTING => "starting",
            PHASE_WAITING_FOR_PEERS => "waiting_for_peers",
            PHASE_STATIC_SYNC => "static_sync",
            PHASE_SYNCING_DAG => "syncing_dag",
            PHASE_LOADING_HISTORY => "loading_history",
            PHASE_CONNECTED => "connected",
            PHASE_STOPPING => "stopping",
            PHASE_FAILED => "failed",
            _ => "other",
        }
    ));
}

pub(super) type StopChannelPair = (smol::channel::Sender<()>, smol::channel::Receiver<()>);

/// Per-lifecycle stop channel. Each `start_darkirc` installs a fresh
/// `(Sender, Receiver)` pair so a leftover stop token cannot wake the
/// next daemon. The rest of DarkIRC is still a process-wide singleton.
pub(super) static STOP_CHANNEL: std::sync::LazyLock<smol::lock::RwLock<Option<StopChannelPair>>> =
    std::sync::LazyLock::new(|| smol::lock::RwLock::new(None));

/// UI callback registered at `start_darkirc`. Kept globally so
/// `send_chat_message` can self-echo even if `event_pub` delivery races
/// across executors (common mobile failure: Connected but own "hi" missing).
pub(super) static CALLBACK: std::sync::LazyLock<
    smol::lock::RwLock<Option<Arc<dyn DarkircEventCallback>>>,
> = std::sync::LazyLock::new(|| smol::lock::RwLock::new(None));

/// Set after static_sync + sync_selected + history replay finish.
pub(super) static DAG_SYNCED: AtomicU8 = AtomicU8::new(0);

/// Global handles for sending messages
pub(super) static EVENT_GRAPH: std::sync::LazyLock<
    smol::lock::RwLock<Option<darkfi::event_graph::EventGraphPtr>>,
> = std::sync::LazyLock::new(|| smol::lock::RwLock::new(None));
pub(super) static P2P: std::sync::LazyLock<smol::lock::RwLock<Option<darkfi::net::P2pPtr>>> =
    std::sync::LazyLock::new(|| smol::lock::RwLock::new(None));

/// Event ids ingested from BLE so the relay task does not mesh-gossip them
/// again (originator already sealed to neighbors).
pub(super) static MESH_SOURCED: std::sync::LazyLock<Mutex<HashSet<[u8; 16]>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

/// DarkFi-app HUD uses three outbound slots. Same density here (not the video overlay).
pub(super) const OUTBOUND_HUD_SLOTS: usize = 3;
pub(super) const OUTBOUND_SLOTS_FILE: &str = "outbound_slots.json";

pub(super) static DATASTORE_PATH: std::sync::LazyLock<std::sync::RwLock<Option<PathBuf>>> =
    std::sync::LazyLock::new(|| std::sync::RwLock::new(None));

pub(super) fn set_datastore_path(path: PathBuf) {
    if let Ok(mut g) = DATASTORE_PATH.write() {
        *g = Some(path);
    }
}

pub(super) fn current_datastore_path() -> Option<PathBuf> {
    DATASTORE_PATH.read().ok().and_then(|g| g.clone())
}

pub(super) fn format_outbound_slots_json(connected: usize, handshake: bool) -> String {
    let mut parts = Vec::with_capacity(OUTBOUND_HUD_SLOTS);
    for i in 0..OUTBOUND_HUD_SLOTS {
        let state = if i < connected {
            "connected"
        } else if handshake {
            "handshake"
        } else {
            "sleeping"
        };
        parts.push(format!("{{\"slot\":{i},\"state\":\"{state}\"}}"));
    }
    format!("[{}]", parts.join(","))
}

pub(super) fn snapshot_connected_peer_count() -> usize {
    let Some(guard) = P2P.try_read() else {
        return 0;
    };
    let Some(p2p) = guard.as_ref() else {
        return 0;
    };
    p2p.hosts()
        .peers()
        .into_iter()
        .take(OUTBOUND_HUD_SLOTS)
        .count()
}

pub(super) fn connecting_for_hud() -> bool {
    matches!(
        CONNECTION_PHASE.load(Ordering::Relaxed),
        PHASE_STARTING
            | PHASE_WAITING_FOR_PEERS
            | PHASE_STATIC_SYNC
            | PHASE_SYNCING_DAG
            | PHASE_LOADING_HISTORY
    )
}

/// Live outbound HUD slots as JSON (three slots: connected / connecting / sleeping).
pub fn darkirc_outbound_slots() -> String {
    let connected = snapshot_connected_peer_count();
    let handshake = connected == 0 && connecting_for_hud();
    format_outbound_slots_json(connected, handshake)
}

/// Re-trigger lilith seed sync + outbound session reload (Kotlin/Swift reconnect nudge).
pub fn darkirc_nudge_peers() {
    crate::block_on(async {
        let p2p = P2P.read().await.clone();
        let Some(p2p) = p2p else {
            return;
        };
        tracing::info!("darkirc: explicit peer-discovery nudge from UI");
        p2p.clone().seed().await;
        p2p.clone().reload().await;
        publish_outbound_slots();
    });
}

pub(super) fn publish_outbound_slots() {
    let json = darkirc_outbound_slots();
    let Some(dir) = current_datastore_path() else {
        return;
    };
    let dest = dir.join(OUTBOUND_SLOTS_FILE);
    let tmp = dir.join("outbound_slots.json.tmp");
    if std::fs::write(&tmp, json.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, dest);
    }
}
