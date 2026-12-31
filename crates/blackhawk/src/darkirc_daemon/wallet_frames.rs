//! Wallet frames in Double Ratchet chats: `NHCLUE1:` and `NHPAY1:`.
//!
//! The apps see only payment notices that the wallet took in. Everything else
//! happens here, the same way on every platform:
//!
//! - An incoming frame waits in [`INBOX`] until a wallet is open. It is
//!   acknowledged once the wallet stored or refused it, so a frame that is lost
//!   with the process is sent again by the contact.
//! - An outgoing frame is stored in the wallet database, and sent again until the
//!   contact acknowledges it or a week has passed.
//!
//! Only the ratchet carries these frames. In a public channel or a stock
//! DarkIRC chat they are dropped, so the apps can trust what they are given.

use std::collections::BTreeMap;

use blackhawk_chat_frames::{
    transfer_id, ClueKeyAssembler, ClueKeyBundle, ClueKeyFrame, FrameKind, PaymentNotice as Notice,
    CLUE_KEY_FRAMES,
};

use super::*;
use crate::clue_keys::{index_key, store_read, store_remove, store_write, ClueKeyError};
use crate::lightwallet_client::unix_now;
use crate::payment_notice::Received;
use crate::sync::{payment_meta_key, unwrap_payment_meta};
use crate::DrkPtr;

const OUTBOX_TREE: &str = "chat_wallet_outbox";
const SHARED_TREE: &str = "chat_shared_clue_keys";

/// Frames that wait for a wallet, from one contact and from all.
const MAX_INBOX_PER_PEER: usize = 64;
const MAX_INBOX: usize = 256;
/// Frames that wait for an acknowledgement.
const MAX_OUTBOX: usize = 512;
/// Bundles that were refused, so that their repeats are only acknowledged.
const MAX_REFUSED: usize = 256;

const GIVE_UP_SECS: u64 = 7 * 24 * 60 * 60;
/// Waits before a clue key frame is sent again. Nine of them go out together,
/// so they are repeated less often than texts.
const CLUE_KEY_RETRY_SECS: [u64; 6] = [60, 600, 3600, 6 * 3600, 12 * 3600, 24 * 3600];

const TICK: std::time::Duration = std::time::Duration::from_secs(5);

/// The open wallet. The worker holds the lock while it uses the wallet, so
/// that [`unlink_wallet`] returns only when it has let go of the database.
static WALLET: smol::lock::Mutex<Option<DrkPtr>> = smol::lock::Mutex::new(None);

pub(crate) fn link_wallet(drk: Option<DrkPtr>) {
    crate::block_on(async { *WALLET.lock().await = drk });
    wake();
}

/// Let go of `drk`, unless another wallet was opened since.
pub(crate) fn unlink_wallet(drk: &DrkPtr) {
    crate::block_on(async {
        let mut linked = WALLET.lock().await;
        if linked.as_ref().is_some_and(|open| Arc::ptr_eq(open, drk)) {
            *linked = None;
        }
    });
}

type MessageId = [u8; 16];

fn message_id(id: &str) -> Option<MessageId> {
    super::delivery::is_message_id(id)
        .then(|| id.as_bytes().try_into().ok())
        .flatten()
}

/// A frame from a contact, or an acknowledgement of one of ours.
#[derive(Clone)]
struct Incoming {
    peer: [u8; 32],
    channel: String,
    id: MessageId,
    /// `None` for an acknowledgement.
    frame: Option<(FrameKind, String)>,
    timestamp: u64,
}

static INBOX: Mutex<Vec<Incoming>> = Mutex::new(Vec::new());

static WAKE: std::sync::LazyLock<(smol::channel::Sender<()>, smol::channel::Receiver<()>)> =
    std::sync::LazyLock::new(|| smol::channel::bounded(1));

fn wake() {
    let _ = WAKE.0.try_send(());
}

/// Queue without growing past the limits. A frame that is dropped here was not
/// acknowledged, so it comes again.
fn enqueue(item: Incoming) {
    let mut inbox = INBOX.lock().unwrap_or_else(|e| e.into_inner());
    let same = |other: &&Incoming| other.peer == item.peer;
    let of_peer = inbox.iter().filter(same).count();
    let known = inbox
        .iter()
        .filter(same)
        .any(|other| other.id == item.id && other.frame.is_some() == item.frame.is_some());
    if known || of_peer >= MAX_INBOX_PER_PEER || inbox.len() >= MAX_INBOX {
        return;
    }
    inbox.push(item);
    drop(inbox);
    wake();
}

/// The contact acknowledged a message, which may be one of our frames.
pub(super) fn on_ack(shown: &PresentedPrivmsg, id: &str) {
    if let (Some(peer), Some(id)) = (shown.peer, message_id(id)) {
        enqueue(Incoming {
            peer,
            channel: shown.channel.clone(),
            id,
            frame: None,
            timestamp: 0,
        });
    }
}

/// Route a message that is a wallet frame.
pub(super) fn on_frame(
    cb: &dyn DarkircEventCallback,
    shown: PresentedPrivmsg,
    kind: FrameKind,
    timestamp: u64,
) {
    let id = shown.message_id.as_deref().and_then(message_id);
    let (Some(peer), Some(id)) = (shown.peer, id) else {
        tracing::debug!(target: "darkirc", "wallet frame outside the ratchet dropped");
        return;
    };
    if !shown.is_outgoing {
        enqueue(Incoming {
            peer,
            channel: shown.channel,
            id,
            frame: Some((kind, shown.msg)),
            timestamp,
        });
    } else if kind == FrameKind::PaymentNotice {
        show(
            cb,
            &id,
            shown.channel,
            shown.nick,
            shown.msg,
            timestamp,
            true,
        );
    }
}

fn show(
    cb: &dyn DarkircEventCallback,
    id: &MessageId,
    channel: String,
    nick: String,
    message: String,
    timestamp: u64,
    is_outgoing: bool,
) {
    let id = String::from_utf8_lossy(id);
    let event_id = format!("{}{id}", super::delivery::EVENT_ID_PREFIX);
    dispatch_darkirc_message(cb, event_id, channel, nick, message, timestamp, is_outgoing);
}

/// What the wallet did with an incoming frame.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Finished: acknowledge these messages.
    Done(Vec<MessageId>),
    /// Show the notice, then acknowledge it.
    Show,
    /// Do not acknowledge: more frames are needed, or there is no room now.
    Wait,
}

/// State between two frames. It is lost with the process, which is why frames
/// of an unfinished clue key are not acknowledged.
struct Receiver {
    assembler: ClueKeyAssembler<MessageId>,
    refused: BoundedIdSet,
}

impl Default for Receiver {
    fn default() -> Self {
        Self {
            assembler: ClueKeyAssembler::default(),
            refused: BoundedIdSet::new(MAX_REFUSED),
        }
    }
}

impl Receiver {
    /// An error means that the wallet could not store it now.
    async fn receive(
        &mut self,
        drk: &drk::Drk,
        item: &Incoming,
        now: u64,
    ) -> Result<Outcome, String> {
        let Some((kind, text)) = &item.frame else {
            delivered(drk, &item.peer, &item.id)?;
            return Ok(Outcome::Done(Vec::new()));
        };
        match kind {
            FrameKind::PaymentNotice => receive_notice(drk, item, text, now).await,
            FrameKind::ClueKey => self.receive_clue_key(drk, item, text, now),
        }
    }

    fn receive_clue_key(
        &mut self,
        drk: &drk::Drk,
        item: &Incoming,
        text: &str,
        now: u64,
    ) -> Result<Outcome, String> {
        let done = Ok(Outcome::Done(vec![item.id]));
        let frame = match ClueKeyFrame::parse(text) {
            Ok(frame) => frame,
            Err(e) => {
                tracing::warn!(target: "darkirc", "clue key frame refused: {e}");
                return done;
            }
        };
        let bundle_name = format!("{:?}{:?}", item.peer, frame.id);
        if self.refused.set.contains(&bundle_name)
            || crate::clue_keys::has_contact_clue_key(drk, &item.peer, &frame.id)?
        {
            return done;
        }
        let Some(completed) = self.assembler.add(&item.peer, &frame, item.id, now) else {
            return Ok(Outcome::Wait);
        };
        let accepted = completed
            .bundle
            .map_err(|e| ClueKeyError::Unverified(e.to_string()))
            .and_then(|bundle| crate::clue_keys::accept_contact_clue_key(drk, &item.peer, &bundle));
        match accepted {
            Ok(_) => {}
            // The frames are gone here, and the contact sends all of them again.
            Err(ClueKeyError::Store(e)) => return Err(e),
            Err(ClueKeyError::WrongNetwork) => {
                tracing::debug!(target: "darkirc", "clue key of a contact is for another network; leaving unacknowledged");
                return Ok(Outcome::Wait);
            }
            Err(e) => {
                tracing::warn!(target: "darkirc", "clue key of a contact refused: {e}");
                self.refused.insert(bundle_name);
            }
        }
        Ok(Outcome::Done(completed.tags))
    }
}

async fn receive_notice(
    drk: &drk::Drk,
    item: &Incoming,
    text: &str,
    now: u64,
) -> Result<Outcome, String> {
    let done = Outcome::Done(vec![item.id]);
    let notice = match Notice::parse(text) {
        Ok(notice) => notice,
        Err(e) => {
            tracing::warn!(target: "darkirc", "payment notice refused: {e}");
            return Ok(done);
        }
    };
    let received = crate::payment_notice::receive(drk, &item.peer, &item.id, &notice, now).await?;
    Ok(match received {
        Received::Show => Outcome::Show,
        Received::Full | Received::WrongNetwork => Outcome::Wait,
        Received::Duplicate => done,
        Received::Refused(reason) => {
            tracing::warn!(target: "darkirc", "payment notice refused: {reason}");
            done
        }
    })
}

/// Tag of the clue key that a frame belongs to: address and key version.
const GROUP_LEN: usize = 32 + 8;
type Group = [u8; GROUP_LEN];

/// A frame that the contact has not acknowledged.
struct Outgoing {
    peer: [u8; 32],
    id: MessageId,
    created: u64,
    next: u64,
    attempt: u32,
    /// `None` for a payment notice.
    group: Option<Group>,
    text: String,
}

impl Outgoing {
    fn new(
        peer: &[u8; 32],
        unique: &[u8],
        group: Option<Group>,
        text: String,
        now: u64,
    ) -> Result<Self, String> {
        // Sharing the same thing twice gives the same ids, so that neither side
        // shows or stores it twice.
        let id = index_key("nighthawk chat wallet frame ids v1", &[peer, unique])?;
        let hex: String = id[..8].iter().map(|b| format!("{b:02x}")).collect();
        Ok(Self {
            peer: *peer,
            id: message_id(&hex).ok_or("message id")?,
            created: now,
            next: now,
            attempt: 0,
            group,
            text,
        })
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = [&self.peer[..], &self.id].concat();
        out.extend_from_slice(&self.created.to_le_bytes());
        out.extend_from_slice(&self.next.to_le_bytes());
        out.extend_from_slice(&self.attempt.to_le_bytes());
        out.push(u8::from(self.group.is_some()));
        out.extend_from_slice(&self.group.unwrap_or([0; GROUP_LEN]));
        out.extend_from_slice(self.text.as_bytes());
        out
    }

    fn from_bytes(raw: &[u8]) -> Option<Self> {
        let (peer, rest) = raw.split_first_chunk()?;
        let (id, rest) = rest.split_first_chunk()?;
        let (created, rest) = rest.split_first_chunk()?;
        let (next, rest) = rest.split_first_chunk()?;
        let (attempt, rest) = rest.split_first_chunk()?;
        let (has_group, rest) = rest.split_first()?;
        let (group, text) = rest.split_first_chunk()?;
        Some(Self {
            peer: *peer,
            id: *id,
            created: u64::from_le_bytes(*created),
            next: u64::from_le_bytes(*next),
            attempt: u32::from_le_bytes(*attempt),
            group: (*has_group != 0).then_some(*group),
            text: std::str::from_utf8(text).ok()?.to_string(),
        })
    }

    fn index(&self) -> Result<[u8; 32], String> {
        outbox_index(&self.peer, &self.id)
    }

    fn save(&self, drk: &drk::Drk) -> Result<(), String> {
        store_write(drk, OUTBOX_TREE, &self.index()?, &self.to_bytes())
    }

    /// Wait before the next copy, after this one. `None`: give up.
    fn retry_delay(&self) -> Option<u64> {
        if self.group.is_none() {
            return super::delivery::dm_retry_delay_secs(self.attempt);
        }
        let last = CLUE_KEY_RETRY_SECS.len() - 1;
        Some(CLUE_KEY_RETRY_SECS[(self.attempt as usize).min(last)])
    }

    fn is_due(&self, now: u64) -> bool {
        // After a clock that was set back, send instead of waiting for it.
        now >= self.next || self.next - now > GIVE_UP_SECS
    }

    fn is_over(&self, now: u64) -> bool {
        now.saturating_sub(self.created) >= GIVE_UP_SECS || self.retry_delay().is_none()
    }
}

fn outbox_index(peer: &[u8; 32], id: &MessageId) -> Result<[u8; 32], String> {
    index_key("nighthawk chat wallet outbox v1", &[peer, id])
}

fn outbox(drk: &drk::Drk) -> Result<Vec<Outgoing>, String> {
    let tree = drk
        .cache
        .kvdb
        .open_tree_default(OUTBOX_TREE)
        .map_err(|e| format!("read chat outbox: {e}"))?;
    let mut waiting = Vec::new();
    for row in tree.iter() {
        let (_key, blob) = row.map_err(|e| format!("read chat outbox: {e}"))?;
        if payment_meta_key().is_none() {
            return Err("payment metadata encryption key unavailable".into());
        }
        let read = unwrap_payment_meta(blob.as_slice()).ok();
        match read.and_then(|raw| Outgoing::from_bytes(&raw)) {
            Some(frame) => waiting.push(frame),
            None => {
                // Keep the row. A missing key or a transient decrypt failure
                // must not destroy a queued wallet frame.
                tracing::warn!(
                    target: "darkirc",
                    "unreadable chat outbox entry left in place"
                );
            }
        }
    }
    // Frames of one clue key in order, whatever the database order is.
    waiting.sort_by_key(|frame| frame.created);
    Ok(waiting)
}

fn put_into_outbox(drk: &drk::Drk, frames: &[Outgoing]) -> Result<(), String> {
    if outbox(drk)?.len() + frames.len() > MAX_OUTBOX {
        return Err("too many wallet messages wait for contacts who are offline".into());
    }
    frames.iter().try_for_each(|frame| frame.save(drk))
}

fn shared_index(peer: &[u8; 32], address: &[u8]) -> Result<[u8; 32], String> {
    index_key("nighthawk chat shared clue keys v1", &[peer, address])
}

/// The contact has one of our frames.
fn delivered(drk: &drk::Drk, peer: &[u8; 32], id: &MessageId) -> Result<(), String> {
    let index = outbox_index(peer, id)?;
    let Some(raw) = store_read(drk, OUTBOX_TREE, &index)? else {
        return Ok(());
    };
    let group = Outgoing::from_bytes(&raw).and_then(|frame| frame.group);
    store_remove(drk, OUTBOX_TREE, &index)?;
    if let Some(group) = group {
        let same = |frame: &Outgoing| frame.peer == *peer && frame.group == Some(group);
        if !outbox(drk)?.iter().any(same) {
            let (address, version) = group.split_at(32);
            store_write(drk, SHARED_TREE, &shared_index(peer, address)?, version)?;
        }
    }
    Ok(())
}

/// Queue the clue key of the wallet address `address` for a contact. `false`
/// when the contact has it already, or it is on its way.
pub(super) async fn queue_clue_key(
    drk: &drk::Drk,
    peer: &[u8; 32],
    address: &str,
    now: u64,
) -> Result<bool, String> {
    let recipient = *crate::transactions::parse_recipient(drk, address)?.public_key();
    let secret = drk
        .get_money_secrets()
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|secret| darkfi_sdk::crypto::PublicKey::from_secret(*secret) == recipient)
        .ok_or("not an address of this wallet")?;
    let network = crate::transactions::network_byte(drk);
    let detection = crate::clue_keys::detection_secret(drk).await?;
    let entry = crate::clue_keys::own_clue_key(drk, network, &detection, &secret)?;

    let version = entry.key_version.to_le_bytes();
    let last = store_read(
        drk,
        SHARED_TREE,
        &shared_index(peer, &entry.payment_pubkey)?,
    )?;
    let mut group = [0; GROUP_LEN];
    group[..32].copy_from_slice(&entry.payment_pubkey);
    group[32..].copy_from_slice(&version);
    let on_its_way = |frame: &Outgoing| frame.peer == *peer && frame.group == Some(group);
    if last.as_deref() == Some(&version[..]) || outbox(drk)?.iter().any(on_its_way) {
        return Ok(false);
    }
    let bundle = ClueKeyBundle { network, entry };
    let id = transfer_id(&bundle.to_bytes().map_err(|e| e.to_string())?);
    let frames = bundle
        .to_frames()
        .map_err(|e| e.to_string())?
        .into_iter()
        .enumerate()
        .map(|(index, text)| {
            let unique = [&id[..], &[index as u8]].concat();
            Outgoing::new(peer, &unique, Some(group), text, now)
        })
        .collect::<Result<Vec<_>, String>>()?;
    debug_assert_eq!(frames.len(), CLUE_KEY_FRAMES);
    put_into_outbox(drk, &frames)?;
    Ok(true)
}

/// Queue the notice of a payment that this wallet made.
fn queue_notice(
    drk: &drk::Drk,
    peer: &[u8; 32],
    tx_hash: &str,
    now: u64,
) -> Result<Outgoing, String> {
    use std::str::FromStr;
    let hash = darkfi_sdk::tx::TransactionHash::from_str(tx_hash.trim())
        .map_err(|e| format!("transaction hash: {e}"))?;
    let notice = crate::payment_notice::sent(drk, &hash.0)?
        .ok_or("this wallet has no payment with that transaction hash")?;
    let frame = Outgoing::new(peer, &hash.0, None, notice.to_frame(), now)?;
    put_into_outbox(drk, std::slice::from_ref(&frame))?;
    Ok(frame)
}

fn ratchet_peer(contact: &str) -> Result<([u8; 32], String), DarkfiWalletNativeError> {
    dm_contact_ratchet_key(contact).ok_or_else(|| {
        DarkfiWalletNativeError::NativeDrkUnavailable(
            "wallet messages need a Nighthawk contact whose signed card was added".into(),
        )
    })
}

pub(crate) async fn share_clue_key(
    drk: &drk::Drk,
    contact: &str,
    address: &str,
) -> Result<bool, DarkfiWalletNativeError> {
    let (peer, _) = ratchet_peer(contact)?;
    let queued = queue_clue_key(drk, &peer, address, unix_now())
        .await
        .map_err(DarkfiWalletNativeError::native)?;
    wake();
    Ok(queued)
}

pub(crate) async fn send_payment_notice(
    drk: &drk::Drk,
    contact: &str,
    tx_hash: &str,
) -> Result<(), DarkfiWalletNativeError> {
    let (peer, channel) = ratchet_peer(contact)?;
    let frame =
        queue_notice(drk, &peer, tx_hash, unix_now()).map_err(DarkfiWalletNativeError::native)?;
    wake();
    // The chat shows it at once, also before the network is connected.
    let cb = CALLBACK.read().await.clone();
    if let Some(cb) = cb {
        let nick = LAST_SELF_NICK.lock().map(|g| g.clone()).unwrap_or_default();
        let timestamp = unix_now().saturating_mul(1000);
        show(
            cb.as_ref(),
            &frame.id,
            channel,
            nick,
            frame.text,
            timestamp,
            true,
        );
    }
    Ok(())
}

/// Take the frames that are due, and note when each is due again. Frames for a
/// contact that is not registered now wait without using up a try.
fn take_due(
    drk: &drk::Drk,
    contacts: &BTreeMap<[u8; 32], String>,
    now: u64,
) -> Result<Vec<(String, Outgoing)>, String> {
    let mut due = Vec::new();
    for mut frame in outbox(drk)? {
        if frame.is_over(now) {
            store_remove(drk, OUTBOX_TREE, &frame.index()?)?;
            continue;
        }
        let Some(name) = contacts.get(&frame.peer) else {
            continue;
        };
        if !frame.is_due(now) {
            continue;
        }
        frame.next = now.saturating_add(frame.retry_delay().unwrap_or(GIVE_UP_SECS));
        frame.attempt = frame.attempt.saturating_add(1);
        frame.save(drk)?;
        due.push((name.clone(), frame));
    }
    Ok(due)
}

/// Work through [`INBOX`] with the open wallet.
async fn receive_all(
    receiver: &mut Receiver,
    drk: &drk::Drk,
    now: u64,
) -> Vec<(Incoming, Outcome)> {
    let items = std::mem::take(&mut *INBOX.lock().unwrap_or_else(|e| e.into_inner()));
    let mut results = Vec::new();
    for item in items {
        match receiver.receive(drk, &item, now).await {
            Ok(outcome) => results.push((item, outcome)),
            Err(e) => {
                tracing::debug!(target: "darkirc", "wallet frame kept for later: {e}");
                enqueue_again(item);
            }
        }
    }
    results
}

/// Back into the queue, without waking the worker for it at once.
fn enqueue_again(item: Incoming) {
    let mut inbox = INBOX.lock().unwrap_or_else(|e| e.into_inner());
    if inbox.len() < MAX_INBOX {
        inbox.push(item);
    }
}

/// Runs with the daemon: takes in frames, and sends those that are due.
pub(super) async fn run_wallet_frames(cb: Option<Arc<dyn DarkircEventCallback>>) {
    let mut receiver = Receiver::default();
    loop {
        smol::future::race(
            async {
                let _ = WAKE.1.recv().await;
            },
            async {
                smol::Timer::after(TICK).await;
            },
        )
        .await;
        let ready = ack_peers_ready().await;
        let (results, due) = {
            let wallet = WALLET.lock().await;
            let Some(drk) = wallet.as_ref() else {
                continue;
            };
            let now = unix_now();
            let has_mail = !INBOX.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
            let results = if has_mail {
                receive_all(&mut receiver, &*drk.write().await, now).await
            } else {
                Vec::new()
            };
            let due = if ready {
                take_due(&*drk.read().await, &ratchet_contacts(), now)
            } else {
                Ok(Vec::new())
            };
            (results, due)
        };
        for (item, outcome) in results {
            finish(cb.as_deref(), item, outcome);
        }
        let due = due.unwrap_or_else(|e| {
            tracing::debug!(target: "darkirc", "chat outbox not read: {e}");
            Vec::new()
        });
        for (contact, frame) in due {
            let nick = LAST_SELF_NICK.lock().map(|g| g.clone()).unwrap_or_default();
            let id = String::from_utf8_lossy(&frame.id);
            let payload = super::delivery::wrap(&id, &frame.text);
            if let Err(e) = publish_dm(&contact, &nick, payload).await {
                tracing::warn!(target: "darkirc", "wallet frame not sent: {e:?}");
            }
        }
    }
}

/// Show first, then acknowledge: the contact repeats what was not shown.
fn finish(cb: Option<&dyn DarkircEventCallback>, item: Incoming, outcome: Outcome) {
    let ids = match outcome {
        Outcome::Wait => return,
        Outcome::Done(ids) => ids,
        Outcome::Show => {
            if let (Some(cb), Some((_, text))) = (cb, item.frame) {
                let nick = item.channel.clone();
                let channel = item.channel.clone();
                show(cb, &item.id, channel, nick, text, item.timestamp, false);
            }
            vec![item.id]
        }
    };
    for id in ids {
        queue_ack(&item.channel, &String::from_utf8_lossy(&id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::tests::with_test_wallet;
    use crate::sync::unifomr_v4_tests::{signed_entry, wallet_and_payee};

    const PEER: [u8; 32] = [3; 32];
    const NOW: u64 = 1_800_000_000;

    fn contacts() -> BTreeMap<[u8; 32], String> {
        [(PEER, String::from("bob"))].into()
    }

    fn incoming(frame: &Outgoing) -> Incoming {
        Incoming {
            peer: PEER,
            channel: "bob".into(),
            id: frame.id,
            frame: blackhawk_chat_frames::frame_kind(&frame.text)
                .map(|kind| (kind, frame.text.clone())),
            timestamp: 1,
        }
    }

    fn acked(frame: &Outgoing) -> Incoming {
        Incoming {
            frame: None,
            ..incoming(frame)
        }
    }

    fn due(drk: &drk::Drk, now: u64) -> Vec<Outgoing> {
        let due = take_due(drk, &contacts(), now).unwrap();
        due.into_iter().map(|(_, frame)| frame).collect()
    }

    #[test]
    fn a_clue_key_is_repeated_until_the_contact_has_all_of_it() {
        with_test_wallet("frames-clue", async |drk, _| {
            let me = wallet_and_payee(&drk).await;
            let address = crate::encode_address(drk.network, me.keys.public);
            assert!(queue_clue_key(&drk, &PEER, &address, NOW).await.unwrap());
            assert!(!queue_clue_key(&drk, &PEER, &address, NOW).await.unwrap());

            // It waits for a contact who is not registered now.
            assert!(take_due(&drk, &BTreeMap::new(), NOW).unwrap().is_empty());
            let sent = due(&drk, NOW);
            assert_eq!(sent.len(), CLUE_KEY_FRAMES);
            assert!(due(&drk, NOW + 59).is_empty());
            let again = due(&drk, NOW + 60);
            let ids = |frames: &[Outgoing]| {
                let ids = frames.iter().map(|frame| frame.id);
                ids.collect::<std::collections::BTreeSet<_>>()
            };
            assert_eq!(ids(&again), ids(&sent));
            assert_eq!(ids(&sent).len(), CLUE_KEY_FRAMES);

            // The other side acknowledges nothing until it stored the key, and
            // then everything, also what comes again after a restart.
            let mut receiver = Receiver::default();
            let (last, first) = sent.split_last().unwrap();
            for frame in first {
                let outcome = receiver.receive(&drk, &incoming(frame), NOW).await;
                assert_eq!(outcome, Ok(Outcome::Wait));
            }
            let outcome = receiver.receive(&drk, &incoming(last), NOW).await;
            let Ok(Outcome::Done(tags)) = outcome else {
                panic!("{outcome:?}");
            };
            assert_eq!(tags.len(), CLUE_KEY_FRAMES);
            let outcome = Receiver::default()
                .receive(&drk, &incoming(&sent[4]), NOW)
                .await;
            assert_eq!(outcome, Ok(Outcome::Done(vec![sent[4].id])));

            // Another contact cannot acknowledge it.
            let stranger = Incoming {
                peer: [4; 32],
                ..acked(&sent[0])
            };
            receiver.receive(&drk, &stranger, NOW).await.unwrap();
            assert_eq!(outbox(&drk).unwrap().len(), CLUE_KEY_FRAMES);
            for frame in first {
                receiver.receive(&drk, &acked(frame), NOW).await.unwrap();
            }
            let rest = due(&drk, NOW + 24 * 3600);
            assert_eq!(ids(&rest), [last.id].into());
            receiver.receive(&drk, &acked(last), NOW).await.unwrap();
            assert!(outbox(&drk).unwrap().is_empty());
            // The contact has it. Another contact does not.
            assert!(!queue_clue_key(&drk, &PEER, &address, NOW).await.unwrap());
            assert!(queue_clue_key(&drk, &[4; 32], &address, NOW).await.unwrap());

            // Nothing is sent for ever.
            let other = [([4; 32], String::from("eve"))].into();
            assert_eq!(take_due(&drk, &other, NOW).unwrap().len(), CLUE_KEY_FRAMES);
            assert!(take_due(&drk, &other, NOW + GIVE_UP_SECS)
                .unwrap()
                .is_empty());
            assert!(outbox(&drk).unwrap().is_empty());
            let foreign = darkfi_sdk::crypto::Keypair::random(&mut rand::rngs::OsRng);
            let foreign = crate::encode_address(drk.network, foreign.public);
            assert!(queue_clue_key(&drk, &PEER, &foreign, NOW).await.is_err());
        });
    }

    #[test]
    fn a_forged_clue_key_is_refused_once_and_not_asked_for_again() {
        with_test_wallet("frames-forged", async |drk, _| {
            wallet_and_payee(&drk).await;
            let owner = darkfi_sdk::crypto::SecretKey::random(&mut rand::rngs::OsRng);
            let mut entry = signed_entry(&owner, 1, 1);
            entry.payment_pubkey[0] ^= 1;
            let bundle = ClueKeyBundle { network: 1, entry };
            let frames: Vec<Outgoing> = bundle
                .to_frames()
                .unwrap()
                .into_iter()
                .enumerate()
                .map(|(i, text)| Outgoing::new(&PEER, &[i as u8], None, text, NOW).unwrap())
                .collect();
            let mut receiver = Receiver::default();
            let mut finished = Vec::new();
            for frame in &frames {
                match receiver.receive(&drk, &incoming(frame), NOW).await.unwrap() {
                    Outcome::Done(ids) => finished = ids,
                    other => assert_eq!(other, Outcome::Wait),
                }
            }
            assert_eq!(finished.len(), CLUE_KEY_FRAMES);
            let outcome = receiver.receive(&drk, &incoming(&frames[2]), NOW).await;
            assert_eq!(outcome, Ok(Outcome::Done(vec![frames[2].id])));
        });
    }

    #[test]
    fn wrong_network_clue_key_and_notice_are_not_acknowledged() {
        with_test_wallet("frames-wrong-network", async |drk, _| {
            let me = wallet_and_payee(&drk).await;
            let owner = darkfi_sdk::crypto::SecretKey::random(&mut rand::rngs::OsRng);
            let bundle = ClueKeyBundle {
                network: 0,
                entry: signed_entry(&owner, 0, 1),
            };
            let frames: Vec<Outgoing> = bundle
                .to_frames()
                .unwrap()
                .into_iter()
                .enumerate()
                .map(|(i, text)| Outgoing::new(&PEER, &[i as u8], None, text, NOW).unwrap())
                .collect();
            let mut receiver = Receiver::default();
            for _round in 0..2 {
                for frame in &frames {
                    let outcome = receiver.receive(&drk, &incoming(frame), NOW).await;
                    assert_eq!(outcome, Ok(Outcome::Wait));
                }
            }

            let notice = Notice {
                network: 0,
                tx_hash: [8; 32],
                hint_height: 5,
                recipient: me.keys.public.to_bytes(),
                value: 9,
                token_id: darkfi_money_contract::model::DARK_TOKEN_ID.to_bytes(),
                coin_blind: [0; 32],
            };
            let notice_frame = Outgoing::new(&PEER, &[99], None, notice.to_frame(), NOW).unwrap();
            let outcome = receiver.receive(&drk, &incoming(&notice_frame), NOW).await;
            assert_eq!(outcome, Ok(Outcome::Wait));
        });
    }

    #[test]
    fn a_notice_goes_out_only_for_a_payment_of_this_wallet() {
        with_test_wallet("frames-notice", async |drk, _| {
            let me = wallet_and_payee(&drk).await;
            let hash = darkfi_sdk::tx::TransactionHash([6; 32]);
            let refused = queue_notice(&drk, &PEER, &hash.to_string(), NOW);
            assert!(refused.is_err());
            assert!(queue_notice(&drk, &PEER, "no hash", NOW).is_err());
            let notice = Notice {
                network: 1,
                tx_hash: hash.0,
                hint_height: 5,
                recipient: me.keys.public.to_bytes(),
                value: 9,
                token_id: darkfi_money_contract::model::DARK_TOKEN_ID.to_bytes(),
                coin_blind: [0; 32],
            };
            crate::payment_notice::remember_sent(&drk, &notice).unwrap();
            let first = queue_notice(&drk, &PEER, &hash.to_string(), NOW).unwrap();
            let second = queue_notice(&drk, &PEER, &hash.to_string(), NOW).unwrap();
            assert_eq!(first.id, second.id);
            assert_eq!(outbox(&drk).unwrap().len(), 1);
            let sent = due(&drk, NOW);
            assert_eq!(sent[0].text, notice.to_frame());
            let shown = crate::payment_notice::describe_frame(&drk, &sent[0].text)
                .await
                .unwrap();
            assert!(shown.is_outgoing);
            assert_eq!(shown.status, crate::PaymentNoticeStatus::Sent);

            let mut receiver = Receiver::default();
            let outcome = receiver.receive(&drk, &incoming(&sent[0]), NOW).await;
            assert_eq!(outcome, Ok(Outcome::Show));
            receiver.receive(&drk, &acked(&sent[0]), NOW).await.unwrap();
            assert!(outbox(&drk).unwrap().is_empty());
        });
    }

    #[derive(Default)]
    struct Shown(Mutex<Vec<(String, String, bool)>>);

    impl DarkircEventCallback for Shown {
        fn on_message(
            &self,
            event_id: String,
            _: String,
            _: String,
            message: String,
            _: u64,
            is_outgoing: bool,
        ) {
            let row = (event_id, message, is_outgoing);
            self.0.lock().unwrap().push(row);
        }

        fn on_delivered(&self, _: String, _: String) {}
    }

    /// The only test that uses the process-wide [`INBOX`].
    #[test]
    fn frames_reach_the_wallet_only_through_the_ratchet() {
        let shown = Shown::default();
        let id = "00112233445566aa";
        let presented = |peer, msg: &str, is_outgoing| PresentedPrivmsg {
            peer,
            channel: "bob".into(),
            nick: "bob".into(),
            msg: msg.into(),
            is_outgoing,
            message_id: Some(id.into()),
            ack_for: None,
        };
        let give = |message| super::super::handle_presented(&shown, "event".into(), message, 1);
        let waiting = || INBOX.lock().unwrap().len();
        // A channel or a stock chat: neither shown nor used.
        give(presented(None, "NHPAY1:x", false));
        give(presented(None, "NHCLUE1:x", false));
        // Our own clue key is not chat text.
        give(presented(Some(PEER), "NHCLUE1:x", true));
        assert_eq!((shown.0.lock().unwrap().len(), waiting()), (0, 0));
        // Our own notice is.
        give(presented(Some(PEER), "NHPAY1:x", true));
        let row = (format!("nhmsg:{id}"), String::from("NHPAY1:x"), true);
        assert_eq!(*shown.0.lock().unwrap(), [row]);
        // From a contact it goes to the wallet first, once.
        give(presented(Some(PEER), "NHPAY1:x", false));
        give(presented(Some(PEER), "NHPAY1:x", false));
        assert_eq!((shown.0.lock().unwrap().len(), waiting()), (1, 1));

        // One contact cannot take all the room.
        for i in 0..MAX_INBOX_PER_PEER + 10 {
            let mut message = presented(Some(PEER), "NHPAY1:x", false);
            message.message_id = Some(format!("{i:016x}"));
            give(message);
        }
        assert_eq!(waiting(), MAX_INBOX_PER_PEER);
        INBOX.lock().unwrap().clear();
    }

    #[test]
    fn users_cannot_send_wallet_frame_prefixes() {
        struct Restore(u8, u8);
        impl Drop for Restore {
            fn drop(&mut self) {
                DAEMON_STATUS.store(self.0, Ordering::SeqCst);
                DAG_SYNCED.store(self.1, Ordering::SeqCst);
            }
        }
        let _restore = Restore(
            DAEMON_STATUS.swap(STATUS_RUNNING, Ordering::SeqCst),
            DAG_SYNCED.swap(1, Ordering::SeqCst),
        );
        for bad in ["NHCLUE1:abc", "  NHCLUE1:abc", "NHPAY1:abc", "\tNHPAY1:abc"] {
            let err = send_chat_message_inner("bob".into(), "alice".into(), bad.into(), None)
                .unwrap_err()
                .to_string();
            assert!(err.contains("wallet message"), "{bad}: {err}");
        }
    }

    #[test]
    fn outgoing_notice_becomes_verified_once_mined_and_unknown_is_expired() {
        with_test_wallet("frames-notice-state", async |drk, _| {
            let me = wallet_and_payee(&drk).await;
            let tx = darkfi::tx::Transaction {
                calls: Vec::new(),
                proofs: Vec::new(),
                signatures: Vec::new(),
            };
            let sent = Notice {
                network: 1,
                tx_hash: tx.hash().0,
                hint_height: 5,
                recipient: me.keys.public.to_bytes(),
                value: 9,
                token_id: darkfi_money_contract::model::DARK_TOKEN_ID.to_bytes(),
                coin_blind: [0; 32],
            };
            crate::payment_notice::remember_sent(&drk, &sent).unwrap();
            let before = crate::payment_notice::describe_frame(&drk, &sent.to_frame())
                .await
                .unwrap();
            assert!(before.is_outgoing);
            assert_eq!(before.status, crate::PaymentNoticeStatus::Sent);
            assert_eq!(before.verified_height, None);

            drk.put_tx_history_record(&tx, "Confirmed", Some(42))
                .await
                .unwrap();
            let after = crate::payment_notice::describe_frame(&drk, &sent.to_frame())
                .await
                .unwrap();
            assert!(after.is_outgoing);
            assert_eq!(after.status, crate::PaymentNoticeStatus::Verified);
            assert_eq!(after.verified_height, Some(42));

            let unknown = Notice {
                tx_hash: [9; 32],
                coin_blind: [1; 32],
                ..sent
            };
            let expired = crate::payment_notice::describe_frame(&drk, &unknown.to_frame())
                .await
                .unwrap();
            assert!(!expired.is_outgoing);
            assert_eq!(expired.status, crate::PaymentNoticeStatus::Expired);
            assert_eq!(expired.verified_height, None);
        });
    }

    /// Count raw outbox rows, including ones that cannot be decrypted.
    fn outbox_tree_len(drk: &drk::Drk) -> usize {
        drk.cache
            .kvdb
            .open_tree_default(OUTBOX_TREE)
            .unwrap()
            .len()
            .unwrap()
    }

    /// An undecryptable outbox row stays on disk and does not hide readable frames.
    #[test]
    fn undecryptable_outbox_row_is_kept() {
        with_test_wallet("frames-outbox-keep", async |drk, _| {
            crate::sync::set_payment_meta_key(crate::sync::TEST_META_KEY);
            let frame = Outgoing::new(&PEER, &[1], None, String::from("NHPAY1:keep"), NOW).unwrap();
            frame.save(&drk).unwrap();

            let tree = drk.cache.kvdb.open_tree_default(OUTBOX_TREE).unwrap();
            tree.insert(&[0x11; 32], b"undecryptable-outbox-row")
                .unwrap();
            assert_eq!(outbox_tree_len(&drk), 2);

            let waiting = outbox(&drk).unwrap();
            assert_eq!(waiting.len(), 1);
            assert_eq!(waiting[0].id, frame.id);
            assert_eq!(outbox_tree_len(&drk), 2);
        });
    }
}
