use super::*;

pub(super) fn mesh_event_id16(event: &darkfi::event_graph::Event) -> [u8; 16] {
    let mut id = [0u8; 16];
    id.copy_from_slice(&event.id().as_bytes()[..16]);
    id
}

pub(super) async fn mesh_gossip_event(event: &darkfi::event_graph::Event, blob: &[u8]) {
    let ev_bytes = serialize_async(event).await;
    let Ok(payload) = crate::mesh::encode_mesh_event(&ev_bytes, blob) else {
        return;
    };
    let _ = crate::mesh::mesh_publish_event(mesh_event_id16(event), payload);
}

/// Largest event content that DarkIRC peers take from each other. They drop a
/// peer that serves more, so an event from the mesh must not bring it in.
pub(super) const MAX_EVENT_CONTENT_BYTES: usize = 4 * 1024;
/// Largest RLN proof that DarkIRC peers take from each other.
pub(super) const MAX_RLN_BLOB_BYTES: usize = 8299;

/// Whether an event from a mesh neighbour may go into the DAG.
pub(super) fn mesh_event_fits(event: &darkfi::event_graph::Event, blob: &[u8]) -> bool {
    event.content().len() <= MAX_EVENT_CONTENT_BYTES && blob.len() <= MAX_RLN_BLOB_BYTES
}

/// Whether the DAG has the messages this event answers to. The event graph
/// stores a header before it looks at the message, so a header whose event it
/// then refuses would stay there for good.
async fn mesh_parents_are_known(
    eg: &darkfi::event_graph::EventGraph,
    event: &darkfi::event_graph::Event,
) -> bool {
    for parent in &event.header.parents {
        if *parent != darkfi::event_graph::NULL_ID
            && !matches!(eg.fetch_event_from_dags(parent).await, Ok(Some(_)))
        {
            return false;
        }
    }
    true
}

pub(super) async fn drain_mesh_inbound(eg: &darkfi::event_graph::EventGraph) {
    while let Some((_id, payload)) = crate::mesh::mesh_pop_inbound_event() {
        let Ok((ev_bytes, blob)) = crate::mesh::decode_mesh_event(&payload) else {
            continue;
        };
        let Ok(event) = deserialize_async::<darkfi::event_graph::Event>(&ev_bytes).await else {
            continue;
        };
        let id16 = mesh_event_id16(&event);
        match admit_mesh_event(eg, event, blob).await {
            Ok(true) => mark_mesh_sourced(id16),
            Ok(false) => {}
            Err(e) => tracing::debug!("mesh ingest skipped: {e}"),
        }
    }
}

/// Put an event from a mesh neighbour into the DAG. True when it is new.
pub(super) async fn admit_mesh_event(
    eg: &darkfi::event_graph::EventGraph,
    event: darkfi::event_graph::Event,
    blob: Vec<u8>,
) -> darkfi::Result<bool> {
    if !mesh_event_fits(&event, &blob)
        || !event.validate_new()
        || !mesh_parents_are_known(eg, &event).await
    {
        return Ok(false);
    }
    let dag_name = eg.current_genesis.read().await.header.timestamp.to_string();
    eg.header_dag_insert(vec![event.header.clone()], &dag_name)
        .await?;
    let ids = eg.ingest_mesh_event(event, blob, &dag_name).await?;
    Ok(!ids.is_empty())
}

pub(super) fn mark_mesh_sourced(id: [u8; 16]) {
    if let Ok(mut g) = MESH_SOURCED.lock() {
        g.insert(id);
        if g.len() > 4096 {
            g.clear();
        }
    }
}

pub(super) fn is_mesh_sourced(id: [u8; 16]) -> bool {
    MESH_SOURCED
        .lock()
        .ok()
        .map(|g| g.contains(&id))
        .unwrap_or(false)
}

/// Forwards `tracing` events into Android logcat.
///
/// darkfi's `net`/`event_graph` modules log through the `tracing` facade, while
/// `android_logger` only backs the `log` facade. Without this bridge none of
/// the P2P/DAG-sync diagnostics reach logcat, which makes connection failures
/// effectively invisible on-device.
pub(super) struct LogcatWriter;

impl std::io::Write for LogcatWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let line = String::from_utf8_lossy(buf);
        let trimmed = line.trim_end();
        if !trimmed.is_empty() {
            write_logcat(trimmed);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Writes to logcat in release builds too, because [write_logcat] stays silent
/// there and a stuck phone otherwise has nothing to read. Pass fixed phase and
/// failure tokens only (see [failure_token]): never error text, paths or peer
/// addresses, since logcat is readable by the OS, bugreports and `adb`.
#[cfg(target_os = "android")]
pub(super) fn write_phase_log(line: &str) {
    let Ok(text) = std::ffi::CString::new(line.replace('\0', " ")) else {
        return;
    };
    unsafe {
        android_log_sys::__android_log_write(
            android_log_sys::LogPriority::INFO as std::os::raw::c_int,
            c"darkfi-phase".as_ptr(),
            text.as_ptr(),
        );
    }
}

#[cfg(not(target_os = "android"))]
pub(super) fn write_phase_log(line: &str) {
    tracing::info!("{line}");
}

/// Reduces a daemon error to its stage name, for [write_phase_log]. Daemon
/// errors read `"<stage>: <cause>"` and the cause can hold paths or peer and
/// bind addresses, so only a short stage made of letters, digits, spaces and
/// dashes is kept, as `p2p-start`; anything else becomes `unknown`.
pub(super) fn failure_token(error: &str) -> String {
    let stage = error.split(':').next().unwrap_or("").trim();
    let plain = !stage.is_empty()
        && stage.len() <= 32
        && stage
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-');
    if !plain {
        return "unknown".into();
    }
    stage.to_ascii_lowercase().replace(' ', "-")
}

/// `log` macros are compiled out of release builds (darkfi's drk enables
/// `log/release_max_level_off`). Debug builds write to liblog directly.
/// Release builds write nothing: logcat is readable by the OS, bugreports,
/// and `adb`, and upstream P2P lines include peer addresses.
#[cfg(target_os = "android")]
pub(super) fn write_logcat(line: &str) {
    if !cfg!(debug_assertions) {
        return;
    }
    let Ok(text) = std::ffi::CString::new(line.replace('\0', " ")) else {
        return;
    };
    // SAFETY: both pointers are valid NUL-terminated strings for the duration of the call.
    unsafe {
        android_log_sys::__android_log_write(
            android_log_sys::LogPriority::INFO as std::os::raw::c_int,
            c"darkfi-net".as_ptr(),
            text.as_ptr(),
        );
    }
}

#[cfg(target_os = "ios")]
pub(super) fn write_logcat(line: &str) {
    // stderr is captured into the iOS unified log and sysdiagnose. Release
    // builds stay silent so peer and wallet diagnostics are not collected.
    if !cfg!(debug_assertions) {
        return;
    }
    eprintln!("[darkfi-net] {line}");
}

#[cfg(all(not(target_os = "android"), not(target_os = "ios")))]
pub(super) fn write_logcat(line: &str) {
    if !cfg!(debug_assertions) {
        return;
    }
    eprintln!("[darkfi-net] {line}");
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogcatWriter {
    type Writer = LogcatWriter;
    fn make_writer(&'a self) -> Self::Writer {
        LogcatWriter
    }
}

pub(super) static LOGGING_INIT: std::sync::Once = std::sync::Once::new();

pub(crate) fn init_logging() {
    LOGGING_INIT.call_once(|| {
        // `log` backend (rustls/kvdb use it).
        // Release: off. Debug: INFO for development diagnostics.
        // Shipping clients must not write peer or wallet lines to the OS log.
        let (max_level, filter_spec) = if cfg!(debug_assertions) {
            (log::LevelFilter::Debug, "info,rustls=off,kvdb=off,kvdb_overlay=off,mio=off,polling=off,async_io=off,want=off")
        } else {
            (log::LevelFilter::Off, "off")
        };
        #[cfg(target_os = "android")]
        {
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(max_level)
                    .with_tag("blackhawk")
                    .with_filter(
                        android_logger::FilterBuilder::new()
                            .parse(filter_spec)
                            .build(),
                    ),
            );
        }
        #[cfg(not(target_os = "android"))]
        let _ = (max_level, filter_spec);

        // `tracing` backend (darkfi net/event_graph).
        // Debug: INFO for P2P/DAG diagnostics. Release: off, including Nym.
        let level = if cfg!(debug_assertions) { "info" } else { "off" };
        let filter = tracing_subscriber::EnvFilter::new(level);
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(LogcatWriter)
            .with_ansi(false)
            .with_target(true)
            .without_time()
            .try_init();
    });
}

/// Returns the current daemon status as a string.
pub fn darkirc_status() -> String {
    match DAEMON_STATUS.load(Ordering::Relaxed) {
        STATUS_NOT_RUNNING => "not_running",
        STATUS_STARTING => "starting",
        STATUS_RUNNING => "running",
        STATUS_STOPPING => "stopping",
        STATUS_FAILED => "failed",
        _ => "unknown",
    }
    .to_string()
}

/// Fine-grained connection / DAG-sync phase for UI progress text.
///
/// Values: `stopped` | `starting` | `waiting_for_peers` | `static_sync` |
/// `syncing_dag` | `loading_history` | `connected` | `stopping` | `failed`.
pub fn darkirc_connection_phase() -> String {
    match DAEMON_STATUS.load(Ordering::Relaxed) {
        STATUS_FAILED => return "failed".to_string(),
        STATUS_STOPPING => return "stopping".to_string(),
        STATUS_NOT_RUNNING if CONNECTION_PHASE.load(Ordering::Relaxed) != PHASE_FAILED => {
            return "stopped".to_string();
        }
        _ => {}
    }
    match CONNECTION_PHASE.load(Ordering::Relaxed) {
        PHASE_STARTING => "starting",
        PHASE_WAITING_FOR_PEERS => "waiting_for_peers",
        PHASE_STATIC_SYNC => "static_sync",
        PHASE_SYNCING_DAG => "syncing_dag",
        PHASE_LOADING_HISTORY => "loading_history",
        PHASE_CONNECTED => "connected",
        PHASE_STOPPING => "stopping",
        PHASE_FAILED => "failed",
        _ => "stopped",
    }
    .to_string()
}

/// Start the darkirc daemon on a background thread.
///
/// `transport` follows the app's network choice:
/// - `Nym`: clearnet `tcp+tls` seeds and discovered peers are dialled through
///   the in-process Nym SOCKS5 proxy on `127.0.0.1:socks_port` (`socks5+tls`
///   mixing). Onion-only peers are unreachable over Nym and are skipped.
/// - `Tor`: the onion seeds through the in-process Arti SOCKS5 proxy, with
///   `tor` peers mixed through it, so every connection stays inside Tor.
/// - `Direct`: clearnet `tcp+tls` seeds; `socks_port` is ignored.
///
/// For `Nym`/`Tor` the proxy must already carry traffic (the app layer waits
/// on it) before this is called.
pub fn start_darkirc(
    datastore_path: String,
    transport: crate::DarkircTransport,
    socks_port: u16,
    callback: Option<Box<dyn DarkircEventCallback>>,
) -> Result<(), DarkfiWalletNativeError> {
    crate::panic_fence::catch_wallet("start_darkirc", || {
        start_darkirc_inner(datastore_path, transport, socks_port, callback)
    })
}

pub(super) fn start_darkirc_inner(
    datastore_path: String,
    transport: crate::DarkircTransport,
    socks_port: u16,
    callback: Option<Box<dyn DarkircEventCallback>>,
) -> Result<(), DarkfiWalletNativeError> {
    if transport == crate::DarkircTransport::Direct && crate::transport_manager::direct_disabled() {
        return Err(DarkfiWalletNativeError::ConnectionFailed(
            "Direct connections are disabled in Advanced settings".into(),
        ));
    }
    let mut current = DAEMON_STATUS.load(Ordering::SeqCst);
    loop {
        let pending = stop_pending_ms();
        if !may_replace_daemon(current, pending) {
            if current == STATUS_STOPPING {
                // The first stop signal can be lost if it is sent before the
                // daemon installs its channel. Send it again, then let the
                // caller retry once the stop has been pending long enough.
                signal_stop_channel();
            }
            return Err(DarkfiWalletNativeError::NativeDrkUnavailable(format!(
                "darkirc cannot start, current status: {}",
                darkirc_status()
            )));
        }
        if current == STATUS_STOPPING {
            signal_stop_channel();
            tracing::warn!(
                "darkirc stop still pending after {}ms; replacing the daemon",
                pending.unwrap_or(STUCK_STOP_MS)
            );
        }
        match DAEMON_STATUS.compare_exchange_weak(
            current,
            STATUS_STARTING,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(x) => current = x,
        }
    }
    let generation = DAEMON_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    STOP_REQUESTED_MS.store(0, Ordering::SeqCst);
    init_logging();

    let db_path = PathBuf::from(&datastore_path);
    set_datastore_path(db_path.clone());
    let cb: Option<Arc<dyn DarkircEventCallback>> = callback.map(Arc::from);
    DAG_SYNCED.store(0, Ordering::Relaxed);
    set_phase(PHASE_STARTING);

    // Fresh stop channel for this daemon lifecycle so a leftover token
    // from the previous run cannot wake the new wait loops.
    let (stop_tx, stop_rx) = smol::channel::bounded(1);
    crate::block_on(async {
        *STOP_CHANNEL.write().await = Some((stop_tx, stop_rx.clone()));
    });

    // Register callback before spawning so early sends (once RUNNING) can echo.
    crate::block_on(async {
        *CALLBACK.write().await = cb.clone();
    });

    std::thread::Builder::new()
        .name("darkirc".to_string())
        .spawn({
            let daemon_stop_rx = stop_rx;
            move || {
                // Wrap the entire daemon body in catch_unwind so DAEMON_STATUS
                // is always reset, even on panics. Without this, a panic leaves
                // the status stuck at STARTING/RUNNING and all subsequent
                // start_darkirc calls are permanently rejected. A thread that
                // no longer owns `generation` must not write that status: the
                // start that replaced a hung stop already published its own.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let ex = Arc::new(Executor::new());
                    let ex_clone = ex.clone();

                    // M4: Use a stop signal so worker threads exit cleanly when the
                    // main daemon finishes, instead of blocking on pending::<()>()
                    // which can deadlock if executor tasks are stuck on I/O.
                    let (worker_stop_tx, worker_stop_rx) = smol::channel::bounded::<()>(1);

                    let result = easy_parallel::Parallel::new()
                        .each(0..4, |_| {
                            let stop = worker_stop_rx.clone();
                            smol::block_on(ex_clone.run(async move {
                                let _ = stop.recv().await;
                            }))
                        })
                        .finish(|| {
                            // Drive the daemon on the same executor as P2P tasks.
                            // A bare block_on never polls `ex`, so session setup
                            // can wait forever for a spawn that nobody runs.
                            smol::block_on(ex.run(async {
                                let result = run_darkirc_daemon(
                                    db_path,
                                    transport,
                                    socks_port,
                                    ex.clone(),
                                    cb,
                                    daemon_stop_rx,
                                    generation,
                                )
                                .await;
                                drop(worker_stop_tx);
                                result
                            }))
                        })
                        .1;
                    result
                }));

                let failed = match outcome {
                    Ok(Ok(())) => false,
                    Ok(Err(e)) => {
                        tracing::error!("darkirc daemon failed: {e}");
                        write_phase_log(&format!("fail {}", failure_token(&e)));
                        true
                    }
                    Err(_) => {
                        tracing::error!(
                            "darkirc daemon thread panicked — forcing status to FAILED"
                        );
                        smol::block_on(clear_session_if_owner(generation));
                        true
                    }
                };

                // Clear this lifecycle's callback and stop channel *before*
                // publishing the exit status. Publishing first let a new start
                // win the CAS and install its own slots, which this thread then
                // overwrote with `None`. Ownership is re-checked under the locks.
                smol::block_on(clear_lifecycle_slots_if_owner(generation));
                publish_daemon_exit(generation, failed);
            }
        })
        .map_err(|e| {
            crate::block_on(clear_lifecycle_slots_if_owner(generation));
            if daemon_generation_owns(generation, DAEMON_GENERATION.load(Ordering::SeqCst)) {
                DAEMON_STATUS.store(STATUS_FAILED, Ordering::Relaxed);
                set_phase(PHASE_FAILED);
            }
            DarkfiWalletNativeError::NativeDrkUnavailable(format!(
                "failed to spawn darkirc thread: {e}"
            ))
        })?;

    Ok(())
}

/// Stop the darkirc daemon gracefully.
pub fn stop_darkirc() -> Result<(), DarkfiWalletNativeError> {
    let mut current = DAEMON_STATUS.load(Ordering::SeqCst);
    loop {
        if current == STATUS_NOT_RUNNING {
            return Ok(());
        }
        if current == STATUS_FAILED {
            // The daemon thread has already exited. `stopping` with no thread
            // never publishes `not_running`, so the next start waits out the
            // stuck-stop timeout and then fails to reopen the datastore.
            match DAEMON_STATUS.compare_exchange_weak(
                STATUS_FAILED,
                STATUS_NOT_RUNNING,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    set_phase(PHASE_STOPPED);
                    STOP_REQUESTED_MS.store(0, Ordering::SeqCst);
                    return Ok(());
                }
                Err(observed) => {
                    current = observed;
                    continue;
                }
            }
        }
        if current == STATUS_STOPPING {
            // Already stopping is not a reason to drop the signal. The thread
            // may not have installed the channel yet, or the first send lost
            // the race. A second stop has to reach it.
            signal_stop_channel();
            return Ok(());
        }
        match DAEMON_STATUS.compare_exchange_weak(
            current,
            STATUS_STOPPING,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(x) => current = x,
        }
    }

    STOP_REQUESTED_MS.store(monotonic_ms().max(1), Ordering::SeqCst);
    set_phase(PHASE_STOPPING);
    signal_stop_channel();
    crate::mesh::notify_mesh_wake();
    Ok(())
}

/// Send a chat message natively
/// Send a DM or channel message. Returns the delivery id when the contact
/// acknowledges delivery (a Nighthawk contact, text message), otherwise `""`.
/// Keep the text queued until `on_delivered` reports that id.
pub fn send_chat_message(
    channel: String,
    nick: String,
    message: String,
) -> Result<String, DarkfiWalletNativeError> {
    crate::panic_fence::catch_wallet("send_chat_message", || {
        send_chat_message_inner(channel, nick, message, None)
    })
}

/// Send a queued, unacknowledged DM again under its original delivery id, so
/// the recipient shows one message. Pace calls with [`dm_retry_delay_secs`].
pub fn resend_chat_message(
    channel: String,
    nick: String,
    message: String,
    message_id: String,
) -> Result<(), DarkfiWalletNativeError> {
    crate::panic_fence::catch_wallet("resend_chat_message", || {
        if !super::delivery::is_message_id(&message_id) {
            return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
                "message_id must be 16 lowercase hex characters".into(),
            ));
        }
        send_chat_message_inner(channel, nick, message, Some(message_id)).map(|_| ())
    })
}

pub(super) fn send_chat_message_inner(
    channel: String,
    nick: String,
    message: String,
    resend_id: Option<String>,
) -> Result<String, DarkfiWalletNativeError> {
    let current = DAEMON_STATUS.load(Ordering::Relaxed);
    if current != STATUS_RUNNING {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "darkirc daemon is not running".to_string(),
        ));
    }
    if DAG_SYNCED.load(Ordering::Relaxed) != 1 {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "darkirc DAG is not synced yet; wait until connected".to_string(),
        ));
    }

    let trimmed_channel = channel.trim();
    if trimmed_channel.starts_with('#')
        && (!(2..=MAX_NICK_LEN).contains(&trimmed_channel.len()) || nick.len() > MAX_NICK_LEN)
    {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(format!(
            "a channel and a name can have at most {MAX_NICK_LEN} characters"
        )));
    }
    if channel.len() > MAX_PRIVMSG_FIELD_LEN
        || nick.len() > MAX_PRIVMSG_FIELD_LEN
        || message.len() > MAX_PRIVMSG_FIELD_LEN
    {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "channel, nick, and message must be at most 512 bytes".into(),
        ));
    }

    if blackhawk_chat_frames::frame_kind(&message).is_some() {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "a chat message cannot start like a wallet message".into(),
        ));
    }

    let ratchet = dm_contact_uses_ratchet(&channel);
    let delivery_id = match (super::delivery::wants_ack(&message, ratchet), resend_id) {
        (true, Some(id)) => Some(id),
        (true, None) => Some(super::delivery::new_message_id()),
        (false, Some(_)) => {
            return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
                "this contact cannot acknowledge delivery; nothing to resend".into(),
            ))
        }
        (false, None) => None,
    };
    let payload = match &delivery_id {
        Some(id) => super::delivery::wrap(id, &message),
        None => message.clone(),
    };

    crate::block_on(async move {
        note_live_chat_activity();
        if let Ok(mut slot) = LAST_SELF_NICK.lock() {
            *slot = nick.clone();
        }
        let published = publish_dm(&channel, &nick, payload).await?;

        // Direct self-echo to the UI callback. `event_pub` also notifies the
        // relay task, but that path can miss on mobile when notify races
        // across the send `block_on` executor and the daemon executor —
        // leaving Connected UI with no visible message. Dedup is by event id.
        // Clone the callback and release `CALLBACK` before crossing into
        // Kotlin/Swift: a callback that calls `start_darkirc` takes the
        // write lock and would deadlock on this thread.
        let event_id = match &delivery_id {
            Some(id) => format!("{}{id}", super::delivery::EVENT_ID_PREFIX),
            None => published.event_id.clone(),
        };
        let cb = CALLBACK.read().await.clone();
        if let Some(cb) = cb {
            dispatch_darkirc_message(
                cb.as_ref(),
                event_id,
                published.echo_channel,
                nick.clone(),
                message,
                published.timestamp,
                true,
            );
        }

        tracing::info!("send_chat_message ok event={}", published.event_id);
        Ok(delivery_id.unwrap_or_default())
    })
}

/// A DM or channel message inserted into the DAG and broadcast.
pub(super) struct PublishedDm {
    pub(super) event_id: String,
    pub(super) echo_channel: String,
    pub(super) timestamp: u64,
}

/// Encrypt `payload` for `channel`, insert it into the DAG and broadcast it.
pub(super) async fn publish_dm(
    channel: &str,
    nick: &str,
    payload: String,
) -> Result<PublishedDm, DarkfiWalletNativeError> {
    // Clone the handles and drop the read guards at once. Holding them
    // across DAG insert, broadcast and the UI callback deadlocked teardown
    // (`release_shared_session` takes both write locks) and any callback
    // that re-entered FFI behind a queued writer.
    let handles = {
        let eg_lock = EVENT_GRAPH.read().await;
        let p2p_lock = P2P.read().await;
        match (&*eg_lock, &*p2p_lock) {
            (Some(eg), Some(p2p)) => Some((eg.clone(), p2p.clone())),
            _ => None,
        }
    };
    let Some((eg, p2p)) = handles else {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "EventGraph or P2P not initialized".to_string(),
        ));
    };
    let mut msg = new_privmsg(channel.to_string(), nick.to_string(), payload);
    let echo_channel = match try_encrypt_privmsg(&mut msg) {
        Ok(resolved) => resolved,
        Err(e) => return Err(DarkfiWalletNativeError::NativeDrkUnavailable(e)),
    };

    let serialized_msg = serialize_async(&msg).await;
    if serialized_msg.len() > MAX_EVENT_CONTENT_BYTES {
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(format!(
            "encoded chat message exceeds {} bytes",
            MAX_EVENT_CONTENT_BYTES
        )));
    }
    let event = match darkfi::event_graph::Event::new(serialized_msg, &eg).await {
        Ok(ev) => ev,
        Err(e) => {
            tracing::error!("Failed building Event: {}", e);
            return Err(DarkfiWalletNativeError::NativeDrkUnavailable(format!(
                "Event::new failed: {}",
                e
            )));
        }
    };
    let event_id = event.id().to_hex().to_string();
    let event_ts = event.header.timestamp;

    // The DAG is keyed by the current genesis timestamp, NOT the channel.
    let dag_name = eg.current_genesis.read().await.header.timestamp.to_string();

    // Public insert path used by upstream darkirc (`insert_signal_with_blob`):
    // header insert + optional RLN blob verify + body commit.
    // `dag_insert` is crate-private; with RLN disabled the blob is empty.
    let blob: Vec<u8> = Vec::new();
    let inserted = match eg.insert_signal_with_blob(&event, &blob, &dag_name).await {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!("Failed inserting signal event to DAG: {}", e);
            return Err(DarkfiWalletNativeError::NativeDrkUnavailable(format!(
                "insert_signal_with_blob failed: {}",
                e
            )));
        }
    };

    // Empty insert = silent skip (missing header / NULL parents / dup).
    // Treat as failure so the UI does not clear the compose box thinking
    // the send succeeded while nothing was relayed.
    if inserted.is_empty() {
        tracing::error!("insert_signal_with_blob returned no ids (event skipped)");
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(
            "insert_signal_with_blob skipped event (empty result)".to_string(),
        ));
    }

    mesh_gossip_event(&event, &blob).await;

    if let Err(e) = p2p
        .broadcast(&darkfi::event_graph::proto::EventPut(event, blob))
        .await
    {
        tracing::error!("Event broadcast was not admitted: {}", e);
        return Err(DarkfiWalletNativeError::NativeDrkUnavailable(format!(
            "EventPut broadcast failed: {}",
            e
        )));
    }

    Ok(PublishedDm {
        event_id,
        echo_channel,
        timestamp: event_ts,
    })
}

/// How often a queued acknowledgement rechecks for a synced DAG with peers.
const ACK_PEER_POLL: std::time::Duration = std::time::Duration::from_millis(500);

/// True once the DAG is synced and at least one peer is connected.
pub(super) async fn ack_peers_ready() -> bool {
    if DAG_SYNCED.load(Ordering::Relaxed) != 1 {
        return false;
    }
    P2P.read()
        .await
        .as_ref()
        .is_some_and(|p2p| p2p.is_connected())
}

/// Publish queued delivery acknowledgements until the daemon stops.
///
/// Each one waits for [`ack_peers_ready`]: publishing advances the ratchet, and
/// the cached history replayed before peer connect would otherwise spend those
/// message keys on events no peer receives.
pub(super) async fn run_ack_sender(acks: AckReceiver) {
    while let Ok((contact, id)) = acks.recv().await {
        while !ack_peers_ready().await {
            smol::Timer::after(ACK_PEER_POLL).await;
        }
        let nick = LAST_SELF_NICK.lock().map(|g| g.clone()).unwrap_or_default();
        if let Err(e) = publish_dm(&contact, &nick, super::delivery::ack(&id)).await {
            tracing::warn!(target: "darkirc", "delivery ack not sent: {e:?}");
        }
    }
}

pub(super) struct FailedProtocol(String);

impl darkfi::net::protocol::protocol_base::ProtocolBase for FailedProtocol {
    fn start<'life0, 'async_trait>(
        self: Arc<Self>,
        _executor: Arc<Executor<'life0>>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = darkfi::Result<()>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move { Err(darkfi::Error::Custom(self.0.clone())) })
    }

    fn name(&self) -> &'static str {
        "ProtocolEventGraphInitFailed"
    }
}

/// The actual darkirc daemon loop. Runs until stopped or error.
pub(super) async fn run_darkirc_daemon(
    datastore_path: PathBuf,
    transport: crate::DarkircTransport,
    socks_port: u16,
    ex: Arc<Executor<'static>>,
    callback: Option<Arc<dyn DarkircEventCallback>>,
    stop_rx: smol::channel::Receiver<()>,
    generation: u64,
) -> Result<(), String> {
    use darkfi::{
        event_graph::{proto::ProtocolEventGraph, EventGraph, EventGraphConfig},
        net::{
            session::SESSION_DEFAULT,
            settings::{NetworkProfile, Settings},
            P2p,
        },
    };
    use kvdb_overlay::Database;

    // The previous generation's EventGraph keeps the datastore lock. Drop it
    // before open, and keep retrying while that thread is still tearing down.
    std::fs::create_dir_all(&datastore_path).map_err(|e| format!("create datastore: {e}"))?;
    release_shared_session(generation).await;
    let mut kvdb_result = Database::open_default(&datastore_path);
    if kvdb_result.is_err() {
        for _ in 0..40 {
            if this_daemon_should_exit(generation) {
                return Ok(());
            }
            release_shared_session(generation).await;
            sleep_or_stop(&stop_rx, std::time::Duration::from_millis(500)).await;
            if this_daemon_should_exit(generation) {
                return Ok(());
            }
            kvdb_result = Database::open_default(&datastore_path);
            if kvdb_result.is_ok() {
                break;
            }
        }
    }
    let kvdb = kvdb_result.map_err(|e| format!("open kvdb: {e}"))?;
    write_phase_log("db-open");

    // Seeds and the outbound transport profile are chosen by `transport`. Both
    // sets come straight from upstream `bin/darkirc/darkirc_config.toml` at
    // tip 57397a9e0 (network moved from :25551/:25552 to :9600/:9601 with new
    // onion addresses in July 2026):
    //   - clearnet: the `tcp+tls` lilith seeds on :9600.
    //   - tor: the `socks5://127.0.0.1:<port>/<onion>:9601` seeds, dialled
    //     through the Guardian `tor-android` SOCKS5 proxy (no in-process arti
    //     on Android; the `p2p-socks5` darkfi feature has no extra deps).
    // Seeds are used for peer discovery (fetch the address book, then
    // disconnect); real outbound connections are then opened to discovered
    // peers over the same active profile, so with the `socks5` profile every
    // connection stays inside Tor.
    let plan = transport_plan(transport, socks_port);
    let profile_name = plan.profile_name;
    let seeds = plan.seeds.clone();

    let mut p2p_settings = Settings {
        app_name: "darkirc".to_string(),
        app_version: semver::Version::new(0, 5, 1),
        // The live darkirc network now uses the per-network magic bytes from
        // `darkirc_config.toml` ([251, 229, 199, 181]). Verified 2026-07-22:
        // seeds on lilith0/1.dark.fi:9600 complete the handshake and full
        // 24-DAG evgr2 sync with these bytes (the pre-Dec-2025 network used
        // the darkfi DEFAULT magic bytes on :25551, which no longer works).
        magic_bytes: darkfi::net::settings::MagicBytes([251, 229, 199, 181]),
        seeds,
        // ManualSession refuses any peer that is also a seed, so listing the
        // lilith URLs here would no-op. Seed sync is kicked explicitly after
        // `p2p.start()` instead.
        peers: vec![],
        outbound_connections: 5,
        inbound_connections: 2,
        // We are a leaf client connecting to public seeds. Strict banning makes
        // a single odd frame from a seed permanently blacklist it (and the
        // blacklist is sticky for the process), which starved us of the only
        // reachable seed. Relaxed matches how seed-facing nodes behave.
        ban_policy: darkfi::net::settings::BanPolicy::Relaxed,
        ..Settings::default()
    };

    // Tor circuits are slow to build, so use the longer upstream tor timeouts
    // for the SOCKS profile; clearnet keeps the snappier values.
    let mut profile = if plan.slow_links {
        NetworkProfile::tor_default()
    } else {
        NetworkProfile {
            outbound_connect_timeout: 40,
            channel_handshake_timeout: 30,
            ..Default::default()
        }
    };
    if plan.slow_links {
        // Onion and mixnet handshakes (circuit build + version exchange) can exceed the
        // 65s tor default on mobile networks; give them headroom.
        profile.outbound_connect_timeout = 90;
        profile.channel_handshake_timeout = 75;
    }
    p2p_settings
        .profiles
        .insert(profile_name.to_string(), profile);
    p2p_settings.active_profiles = vec![profile_name.to_string()];

    // Tor path: peers advertise `tor://…onion` addresses. Without mixing,
    // those hosts are darklisted (socks5 != tor) and `is_connected()` never
    // becomes true, so DAG sync never starts. Enable transport mixing through
    // the local SOCKS5 proxy (matches upstream darkirc socks5+tor mixing).
    p2p_settings.mixed_profiles = plan.mixed_profiles;
    p2p_settings.tor_socks5_proxy = plan.tor_socks5_proxy;
    p2p_settings.nym_socks5_proxy = plan.nym_socks5_proxy;

    let p2p = P2p::new(p2p_settings, ex.clone())
        .await
        .map_err(|e| format!("P2P init: {e}"))?;

    let replay_path = datastore_path.join("replay");
    std::fs::create_dir_all(&replay_path).map_err(|e| format!("create replay dir: {e}"))?;

    // Match live darkirc consensus params; RLN stays off on mobile (no
    // proving keys / identity). Sync mode is chosen per-call below.
    let eg_config = EventGraphConfig {
        initial_genesis: DARKIRC_INITIAL_GENESIS,
        hours_rotation: DARKIRC_HOURS_ROTATION,
        genesis_contents: DARKIRC_GENESIS_CONTENTS.to_vec(),
        rln_enabled: false,
        pregenerated_identity_commitments: Vec::new(),
        max_dags: Some(DARKIRC_MAX_DAGS),
    };

    let event_graph = match smol::future::race(
        async {
            wait_for_stop(&stop_rx).await;
            None
        },
        async {
            Some(
                EventGraph::new(
                    p2p.clone(),
                    kvdb.clone(),
                    replay_path.clone(),
                    false, // replay_mode
                    eg_config,
                    ex.clone(),
                )
                .await,
            )
        },
    )
    .await
    {
        None => {
            abandon_after("p2p.stop", p2p.stop()).await;
            clear_session_if_owner(generation).await;
            let _ = kvdb.flush_default_mode_async().await;
            return Ok(());
        }
        Some(Ok(graph)) => graph,
        Some(Err(e)) => {
            abandon_after("p2p.stop", p2p.stop()).await;
            clear_session_if_owner(generation).await;
            let _ = kvdb.flush_default_mode_async().await;
            return Err(format!("EventGraph init: {e}"));
        }
    };
    let prune_task = event_graph.prune_task.get();

    if this_daemon_should_exit(generation) {
        abandon_after("p2p.stop", p2p.stop()).await;
        // The prune task's future holds the EventGraph.
        if let Some(prune) = prune_task {
            abandon_after("prune.stop", prune.stop()).await;
        }
        clear_session_if_owner(generation).await;
        let _ = kvdb.flush_default_mode_async().await;
        return Ok(());
    }

    // The registry lives inside P2P and the EventGraph holds P2P, so a strong
    // capture here is a reference cycle: neither is ever dropped, the DAG
    // store keeps its lock after an in-process stop, and every later start
    // fails to open it. Hold the graph weakly. A channel that attaches after
    // the graph is gone is refused.
    let event_graph_weak = Arc::downgrade(&event_graph);
    let registry = p2p.protocol_registry();
    registry
        .register(SESSION_DEFAULT, move |channel, _| {
            let eg = event_graph_weak.upgrade();
            async move {
                match eg {
                    Some(eg) => match ProtocolEventGraph::init(eg, channel.clone()).await {
                        Ok(proto) => proto,
                        Err(e) => {
                            tracing::error!("ProtocolEventGraph::init failed: {e}");
                            channel.stop().await;
                            Arc::new(FailedProtocol(format!("ProtocolEventGraph::init: {e}")))
                        }
                    },
                    None => {
                        channel.stop().await;
                        Arc::new(FailedProtocol("EventGraph stopped".into()))
                    }
                }
            }
        })
        .await;

    // Save globals only while this generation still owns the daemon. A start
    // that replaced a hung stop must keep the session it just installed.
    install_shared_session(generation, event_graph.clone(), p2p.clone()).await;

    let p2p_started = smol::future::race(
        async {
            wait_for_stop(&stop_rx).await;
            None
        },
        async { Some(p2p.clone().start().await) },
    )
    .await;
    match p2p_started {
        None => {
            abandon_after("p2p.stop", p2p.stop()).await;
            if let Some(prune) = prune_task {
                abandon_after("prune.stop", prune.stop()).await;
            }
            clear_session_if_owner(generation).await;
            let _ = kvdb.flush_default_mode_async().await;
            return Ok(());
        }
        Some(Err(e)) => {
            abandon_after("p2p.stop", p2p.stop()).await;
            if let Some(prune) = prune_task {
                abandon_after("prune.stop", prune.stop()).await;
            }
            clear_session_if_owner(generation).await;
            let _ = kvdb.flush_default_mode_async().await;
            return Err(format!("P2P start: {e}"));
        }
        Some(Ok(())) => {}
    }

    DAEMON_STATUS.store(STATUS_RUNNING, Ordering::Relaxed);
    set_phase(PHASE_WAITING_FOR_PEERS);
    // Do not await seed sync here: a missed notify used to leave us at 0
    // peers, but waiting inline kept the UI on `starting` for the whole dial.
    let p2p_seed = p2p.clone();
    ex.spawn(async move {
        p2p_seed.seed().await;
    })
    .detach();
    tracing::info!(
        "darkirc daemon started over {:?} ({}) transport, syncing DAG...",
        transport,
        profile_name
    );

    let dags_count =
        (DARKIRC_DAGS_COUNT.load(Ordering::Relaxed) as usize).clamp(1, DARKIRC_MAX_DAGS);
    let fast_mode = DARKIRC_FAST_MODE.load(Ordering::Relaxed);
    let comms_timeout = 5u64;
    const DAG_REFRESH_SECS: u64 = 3600;

    // Relay events — track bounded relayed IDs so history replay skips them.
    let relayed_ids: Arc<smol::lock::Mutex<BoundedIdSet>> =
        Arc::new(smol::lock::Mutex::new(BoundedIdSet::new(MAX_RELAYED_IDS)));
    // Delivery acknowledgements are published off the relay task.
    let (ack_tx, ack_rx) = ack_queue();
    install_ack_queue(&ack_tx);
    let ack_task = ex.spawn(run_ack_sender(ack_rx));
    let wallet_task = ex.spawn(super::wallet_frames::run_wallet_frames(callback.clone()));
    let ev_sub = event_graph.event_pub.clone().subscribe().await;
    let cb_clone = callback.clone();
    let relayed_ids_clone = Arc::clone(&relayed_ids);
    let relay_task = ex.spawn(async move {
        loop {
            let ev = ev_sub.receive().await;
            note_live_chat_activity();
            if !is_mesh_sourced(mesh_event_id16(&ev)) {
                mesh_gossip_event(&ev, &[]).await;
            }
            if let Some(cb) = &cb_clone {
                if let Ok((privmsg, _)) = deserialize_async_partial::<Privmsg>(ev.content()).await {
                    let eid = ev.id().to_hex().to_string();
                    relayed_ids_clone.lock().await.insert(eid.clone());
                    if let Some(shown) = present_privmsg(privmsg) {
                        handle_presented(cb.as_ref(), eid, shown, ev.header.timestamp);
                    }
                }
            }
        }
    });

    let mesh_eg = event_graph.clone();
    let mesh_stop_rx = stop_rx.clone();
    let mesh_generation = generation;
    let mesh_task = ex.spawn(async move {
        loop {
            if this_daemon_should_exit(mesh_generation) {
                break;
            }
            if crate::transport_manager::mesh_enabled() {
                drain_mesh_inbound(&mesh_eg).await;
            }
            // Every inbound enqueue (`mesh_ingest_link_bytes`) and mesh toggle
            // notifies the bounded(1) wake channel, so a packet that lands
            // mid-drain leaves a token and the next wait returns at once.
            smol::future::race(
                wait_for_stop(&mesh_stop_rx),
                crate::mesh::wait_for_mesh_wake(),
            )
            .await;
        }
    });

    // Show the locally stored DAG right away; peer connect over Nym/Tor takes
    // tens of seconds. The post-sync replay below skips these ids.
    match event_graph.order_events().await {
        Ok(cached) => {
            tracing::info!(
                "darkirc daemon replaying {} cached events before peer sync",
                cached.len()
            );
            replay_history(cached, &callback, &relayed_ids, generation).await;
        }
        Err(e) => tracing::warn!("darkirc daemon cached history unavailable: {e}"),
    }

    // Sync while connected; on peer loss, wait briefly and retry so background
    // suspensions that drop sockets can recover without a full daemon restart.
    // Failed sync steps always retry (do not park in the monitor loop).
    let mut logged_waiting = false;
    let mut peer_wait_ticks: u64 = 0;
    loop {
        if this_daemon_should_exit(generation) {
            break;
        }

        if !p2p.is_connected() {
            set_phase(PHASE_WAITING_FOR_PEERS);
            peer_wait_ticks = peer_wait_ticks.saturating_add(1);
            if !logged_waiting {
                tracing::info!("darkirc daemon waiting for P2P peers...");
                logged_waiting = true;
            }
            // Mobile radios and Doze can stall outbound dials; re-notify seed
            // sync periodically so we do not sit at 0 peers until a full restart.
            if peer_wait_ticks == 1 || peer_wait_ticks.is_multiple_of(15) {
                tracing::info!(
                    "darkirc: nudging seed discovery ({}s without peers)",
                    peer_wait_ticks
                );
                p2p.clone().seed().await;
                publish_outbound_slots();
            }
            // `is_connected` is a cheap local check; poll it often so sync
            // starts as soon as the first channel is up.
            sleep_or_stop(&stop_rx, std::time::Duration::from_secs(1)).await;
            continue;
        }
        logged_waiting = false;
        peer_wait_ticks = 0;

        set_phase(PHASE_STATIC_SYNC);
        tracing::info!("darkirc daemon connected, waiting for static sync...");
        let static_res = smol::future::race(
            async {
                wait_for_stop(&stop_rx).await;
                None
            },
            async { Some(event_graph.static_sync().await) },
        )
        .await;
        match static_res {
            None => break,
            Some(Err(_)) => {
                tracing::warn!("darkirc daemon static_sync failed — retrying");
                set_phase(PHASE_WAITING_FOR_PEERS);
                sleep_or_stop(&stop_rx, std::time::Duration::from_secs(comms_timeout)).await;
                continue;
            }
            Some(Ok(())) => {}
        }

        set_phase(PHASE_SYNCING_DAG);
        tracing::info!("darkirc daemon static sync complete. Starting sync_selected...");
        // Full body sync, or in fast mode headers for every retained DAG plus
        // best-effort bodies for the current one (see sync_dags_for_live_relay).
        let sync_res = smol::future::race(
            async {
                wait_for_stop(&stop_rx).await;
                None
            },
            async { Some(sync_dags_for_live_relay(&event_graph, dags_count, fast_mode).await) },
        )
        .await;
        match sync_res {
            None => break,
            Some(Err(_)) => {
                tracing::warn!("darkirc daemon sync_selected failed — retrying");
                set_phase(PHASE_WAITING_FOR_PEERS);
                sleep_or_stop(&stop_rx, std::time::Duration::from_secs(comms_timeout)).await;
                continue;
            }
            Some(Ok(())) => {}
        }

        set_phase(PHASE_LOADING_HISTORY);
        tracing::info!("darkirc daemon sync_selected complete. Fetching historical events...");
        let order_res = smol::future::race(
            async {
                wait_for_stop(&stop_rx).await;
                None
            },
            async { Some(event_graph.order_events().await) },
        )
        .await;
        let history = match order_res {
            None => break,
            Some(Ok(events)) => events,
            Some(Err(e)) => {
                tracing::error!("darkirc daemon order_events failed: {e}");
                set_phase(PHASE_WAITING_FOR_PEERS);
                sleep_or_stop(&stop_rx, std::time::Duration::from_secs(comms_timeout)).await;
                continue;
            }
        };
        tracing::info!("darkirc daemon fetched {} historical events", history.len());
        replay_history(history, &callback, &relayed_ids, generation).await;
        if this_daemon_should_exit(generation) {
            break;
        }
        DAG_SYNCED.store(1, Ordering::Relaxed);
        set_phase(PHASE_CONNECTED);
        publish_outbound_slots();
        tracing::info!("darkirc daemon DAG synced and history replayed");

        // Monitor until stop or loss of all peers, then outer loop resyncs.
        // Periodic sync_selected covers missed live relays / DAG rotation.
        // Track both monotonic Instant and wall-clock SystemTime: on Android,
        // Instant pauses during deep sleep (Doze), so wall-clock skew > 1h
        // also triggers a DAG rotation refresh on wake.
        let net_sub = p2p.hosts().subscribe_disconnect().await;
        let mut last_dag_refresh = std::time::Instant::now();
        let mut last_dag_refresh_wall = std::time::SystemTime::now();
        let mut last_catch_up = std::time::Instant::now();
        let mut catch_up_secs = LIVE_CATCH_UP_SECS;
        LIVE_CHAT_ACTIVITY.store(false, Ordering::Relaxed);
        loop {
            if this_daemon_should_exit(generation) {
                break;
            }
            if !p2p.is_connected() {
                tracing::info!("darkirc daemon disconnected (0 peers), preparing resync...");
                DAG_SYNCED.store(0, Ordering::Relaxed);
                set_phase(PHASE_WAITING_FOR_PEERS);
                break;
            }

            let catch_up_wait = std::time::Duration::from_secs(catch_up_secs)
                .saturating_sub(last_catch_up.elapsed());
            let stop_or_disc = smol::future::race(
                async {
                    let _ = net_sub.receive().await;
                    "disconnect"
                },
                smol::future::race(
                    async {
                        wait_for_stop(&stop_rx).await;
                        "stop"
                    },
                    async {
                        smol::Timer::after(catch_up_wait).await;
                        "timer"
                    },
                ),
            )
            .await;

            if stop_or_disc == "stop" || this_daemon_should_exit(generation) {
                break;
            }

            if stop_or_disc == "disconnect" && !p2p.is_connected() {
                tracing::info!("darkirc daemon detected disconnection, preparing resync...");
                DAG_SYNCED.store(0, Ordering::Relaxed);
                set_phase(PHASE_WAITING_FOR_PEERS);
                break;
            }

            if stop_or_disc == "timer" {
                last_catch_up = std::time::Instant::now();
                publish_outbound_slots();
            }

            let mono_elapsed = last_dag_refresh.elapsed();
            let wall_elapsed = std::time::SystemTime::now()
                .duration_since(last_dag_refresh_wall)
                .ok();
            let refresh_due = needs_dag_refresh(
                mono_elapsed,
                wall_elapsed,
                std::time::Duration::from_secs(DAG_REFRESH_SECS),
            );
            if stop_or_disc == "timer" && refresh_due {
                let refresh_res = smol::future::race(
                    async {
                        wait_for_stop(&stop_rx).await;
                        None
                    },
                    async {
                        Some(sync_dags_for_live_relay(&event_graph, dags_count, fast_mode).await)
                    },
                )
                .await;
                match refresh_res {
                    None => break,
                    Some(Ok(())) => {
                        last_dag_refresh = std::time::Instant::now();
                        last_dag_refresh_wall = std::time::SystemTime::now();
                        tracing::info!("darkirc daemon periodic sync_selected ok");
                    }
                    Some(Err(e)) => {
                        tracing::warn!("darkirc daemon periodic sync_selected failed: {e}");
                    }
                }
            } else if stop_or_disc == "timer" {
                // A live EventPut whose parent bodies we lack is skipped by
                // `dag_insert` and never reaches `event_pub`. Peers still
                // advertise it as a tip, so a current-DAG sync pulls it (and
                // its parents) and the relay task delivers it. Without this a
                // dropped DM or call frame only showed up after the hourly
                // refresh, or never.
                // Bounded: each run asks every peer for tips and, when a body is
                // missing, re-fetches the current DAG's missing set. Capped by a
                // timeout, and backed off while the chat is idle (see
                // next_catch_up_secs) so a quiet connection is not polled every 5s.
                let catch_up = smol::future::race(
                    async {
                        wait_for_stop(&stop_rx).await;
                        None
                    },
                    smol::future::race(
                        async {
                            Some(Some(
                                event_graph.sync_selected(BODY_SYNC_CURRENT_DAGS).await,
                            ))
                        },
                        async {
                            smol::Timer::after(std::time::Duration::from_secs(
                                LIVE_CATCH_UP_TIMEOUT_SECS,
                            ))
                            .await;
                            Some(None)
                        },
                    ),
                )
                .await;
                match catch_up {
                    None => break,
                    Some(Some(Ok(()))) => {}
                    Some(Some(Err(e))) => tracing::debug!("darkirc live catch-up sync: {e}"),
                    Some(None) => tracing::debug!("darkirc live catch-up sync timed out"),
                }
                // Measure the next interval from the end of this run, not its start.
                last_catch_up = std::time::Instant::now();
                catch_up_secs = next_catch_up_secs(
                    catch_up_secs,
                    LIVE_CHAT_ACTIVITY.swap(false, Ordering::Relaxed),
                );
            }
        }

        if this_daemon_should_exit(generation) {
            break;
        }

        if !p2p.is_connected() {
            sleep_or_stop(&stop_rx, std::time::Duration::from_secs(comms_timeout)).await;
        }
    }

    abandon_after("p2p.stop", p2p.stop()).await;
    if let Some(prune) = prune_task {
        abandon_after("prune.stop", prune.stop()).await;
    }
    abandon_after("mesh.cancel", mesh_task.cancel()).await;
    abandon_after("relay.cancel", relay_task.cancel()).await;
    remove_ack_queue(&ack_tx);
    abandon_after("acks.cancel", ack_task.cancel()).await;
    abandon_after("wallet_frames.cancel", wallet_task.cancel()).await;

    clear_session_if_owner(generation).await;

    let _ = kvdb.flush_default_mode_async().await;
    Ok(())
}

/// Shortest interval between live catch-up syncs of the current DAG, used
/// while the chat is active, so events skipped on live relay still arrive.
pub(super) const LIVE_CATCH_UP_SECS: u64 = 5;

/// Longest interval between live catch-up syncs once the chat is idle.
pub(super) const LIVE_CATCH_UP_MAX_SECS: u64 = 120;

/// Upper bound on one catch-up run, so it cannot hold the monitor loop for a
/// full outbound connect timeout.
pub(super) const LIVE_CATCH_UP_TIMEOUT_SECS: u64 = 30;

/// Set by live relay and by sends; resets the catch-up interval to
/// [LIVE_CATCH_UP_SECS] because a skipped event is likeliest mid-conversation.
pub(super) static LIVE_CHAT_ACTIVITY: AtomicBool = AtomicBool::new(false);

pub(super) fn note_live_chat_activity() {
    LIVE_CHAT_ACTIVITY.store(true, Ordering::Relaxed);
}

/// Next catch-up interval: back to the minimum after chat activity, otherwise
/// doubled up to [LIVE_CATCH_UP_MAX_SECS].
pub(super) fn next_catch_up_secs(current_secs: u64, chat_active: bool) -> u64 {
    if chat_active {
        LIVE_CATCH_UP_SECS
    } else {
        current_secs
            .saturating_mul(2)
            .clamp(LIVE_CATCH_UP_SECS, LIVE_CATCH_UP_MAX_SECS)
    }
}

/// Number of newest DAGs whose bodies are always pulled, even in fast mode.
pub(super) const BODY_SYNC_CURRENT_DAGS: usize = 1;

/// DAGs to sync with bodies for a given mode: fast mode keeps older DAGs
/// header-only but always fetches bodies for the current rotation DAG.
pub(super) fn body_sync_dag_count(dags_count: usize, fast_mode: bool) -> usize {
    if fast_mode {
        BODY_SYNC_CURRENT_DAGS.min(dags_count.max(1))
    } else {
        dags_count.max(1)
    }
}

/// Sync DAGs so live relay can commit new events.
///
/// `dag_insert` only commits an event when every parent body is in the local
/// `main_tree` (`parents_have_bodies`); `ProtocolEventGraph` fetches parents
/// only when the *header* is missing. A header-only sync therefore left the
/// current DAG full of tips we knew by header, and every live DM whose
/// parents were among them was dropped before `event_pub`. Fast mode now
/// syncs headers for the retained DAGs and bodies for the newest one.
///
/// In fast mode the body sync is best effort: one body that no peer serves
/// (peers that are themselves header-only) fails the whole `sync_selected`,
/// and treating that as fatal kept the daemon out of Connected forever. The
/// live catch-up and hourly refresh retry it.
pub(super) async fn sync_dags_for_live_relay(
    event_graph: &darkfi::event_graph::EventGraph,
    dags_count: usize,
    fast_mode: bool,
) -> darkfi::Result<()> {
    if !fast_mode {
        return event_graph
            .sync_selected(body_sync_dag_count(dags_count, false))
            .await;
    }
    event_graph.sync_selected_headers(dags_count).await?;
    if let Err(e) = event_graph
        .sync_selected(body_sync_dag_count(dags_count, true))
        .await
    {
        tracing::warn!("darkirc fast mode: current DAG body sync incomplete: {e}");
    }
    Ok(())
}

pub(super) fn needs_dag_refresh(
    mono_elapsed: std::time::Duration,
    wall_elapsed: Option<std::time::Duration>,
    threshold: std::time::Duration,
) -> bool {
    if mono_elapsed >= threshold {
        return true;
    }
    wall_elapsed.is_some_and(|w| w >= threshold || w.saturating_sub(mono_elapsed) >= threshold)
}
