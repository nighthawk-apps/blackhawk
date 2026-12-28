//! Pure-Rust RFC 5389 / RFC 5766 TURN client helper for Nighthawk calls, over
//! the call's UDP socket or, in relay-proxy mode, a Tor/Nym stream
//! ([`crate::turn_stream`]).
//!
//! Handles `turn:` / `turns:` URI parsing, STUN Allocate with RFC 5389
//! long-term credentials (`REALM` + `NONCE` + `MESSAGE-INTEGRITY`), verified
//! `MESSAGE-INTEGRITY` on Allocate success responses, `Refresh` and
//! `CreatePermission` with `438 Stale Nonce` retries, `Send Indication`
//! wrapping, and `Data Indication` unwrapping over the call's shared UDP
//! socket. [`StunBinding`] asks a server for the call's public address, which
//! direct calls need to get through a home router.

use std::collections::{HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use rand::RngExt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::media::TurnCredentials;
use crate::turn_stream::{StreamTarget, REDACTED};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_HEADER_LEN: usize = 20;

const MSG_BINDING_REQ: u16 = 0x0001;
const MSG_BINDING_RES: u16 = 0x0101;
const MSG_ALLOCATE_REQ: u16 = 0x0003;
const MSG_ALLOCATE_RES: u16 = 0x0103;
const MSG_ALLOCATE_ERR: u16 = 0x0113;
const MSG_REFRESH_REQ: u16 = 0x0004;
const MSG_REFRESH_RES: u16 = 0x0104;
const MSG_REFRESH_ERR: u16 = 0x0114;
const MSG_SEND_INDICATION: u16 = 0x0016;
const MSG_DATA_INDICATION: u16 = 0x0017;
const MSG_CREATE_PERM_REQ: u16 = 0x0008;
const MSG_CREATE_PERM_RES: u16 = 0x0108;
const MSG_CREATE_PERM_ERR: u16 = 0x0118;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_FINGERPRINT: u16 = 0x8028;

const TRANSPORT_UDP_BYTES: [u8; 4] = [17, 0, 0, 0];

const ERR_UNAUTHORIZED: u16 = 401;
/// The server has no allocation for our address (Refresh, CreatePermission), or
/// already has one (Allocate).
const ERR_ALLOCATION_MISMATCH: u16 = 437;
const ERR_STALE_NONCE: u16 = 438;
const MESSAGE_INTEGRITY_LEN: usize = 20;
/// RFC 5389 §15.7 / §15.8: REALM and NONCE are under 128 characters.
const MAX_REALM_NONCE_BYTES: usize = 763;
/// Permissions expire after 300 s (RFC 5766 §8) and Send indications do not
/// extend them, so they are refreshed well before.
const PERMISSION_REFRESH: Duration = Duration::from_secs(180);
/// How long the server keeps an allocation that is not refreshed.
const ALLOCATION_LIFETIME_S: u32 = 600;
/// Outstanding CreatePermission transactions remembered to match responses.
const MAX_PERMISSION_TXNS: usize = 64;

/// Gap between Binding requests while no answer has come.
const BINDING_RETRY: Duration = Duration::from_millis(500);
/// NATs forget an idle UDP mapping after as little as 30 s.
const BINDING_REFRESH: Duration = Duration::from_secs(20);
/// Requests without an answer before the server is given up on.
const MAX_BINDING_ATTEMPTS: u32 = 20;

/// Parsed STUN or TURN server endpoint + optional embedded credentials.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ParsedTurnUri {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// A `turn:`/`turns:` relay, not a `stun:` server that only reports addresses.
    pub(crate) is_relay: bool,
    pub(crate) is_tls: bool,
    /// `?transport=tcp` was requested (TURN over TCP, RFC 6062 / RFC 5766 §2.1).
    pub(crate) wants_tcp: bool,
    pub(crate) username: Option<String>,
    pub(crate) password: Option<String>,
}

impl ParsedTurnUri {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        let (scheme, _) = lower.split_once(':')?;
        let (is_relay, is_tls) = match scheme {
            "turn" => (true, false),
            "turns" => (true, true),
            "stun" => (false, false),
            "stuns" => (false, true),
            _ => return None,
        };
        let rest = &trimmed[scheme.len() + 1..];
        let rest = rest.strip_prefix("//").unwrap_or(rest);
        // Split the credentials off first: a password may hold any character,
        // `?` and `@` included.
        let (userinfo, rest) = match rest.rsplit_once('@') {
            Some((u, r)) => (Some(u), r),
            None => (None, rest),
        };
        let (hostport, query) = rest.split_once('?').unwrap_or((rest, ""));
        let wants_tcp = query.split('&').any(|kv| {
            kv.split_once('=').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("transport") && v.eq_ignore_ascii_case("tcp")
            })
        });
        let (username, password) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((user, pass)) => (Some(user.to_string()), Some(pass.to_string())),
                None => (Some(u.to_string()), None),
            },
            None => (None, None),
        };
        let default_port = if is_tls { 5349 } else { 3478 };
        let (host, port) = if let Some(after_bracket) = hostport.strip_prefix('[') {
            let (h, tail) = after_bracket.split_once(']')?;
            let p = if let Some(port_str) = tail.strip_prefix(':') {
                port_str.parse::<u16>().ok()?
            } else if tail.is_empty() {
                default_port
            } else {
                return None;
            };
            (h.to_string(), p)
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let p = p_str.parse::<u16>().ok()?;
            (h.to_string(), p)
        } else {
            (hostport.to_string(), default_port)
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            host,
            port,
            is_relay,
            is_tls,
            wants_tcp,
            username,
            password,
        })
    }

    /// Only plain UDP goes over the call's shared socket. `turns:` (TLS over
    /// TCP) and `?transport=tcp` need a stream, so they must never be sent as
    /// cleartext UDP.
    pub(crate) fn is_plain_udp(&self) -> bool {
        !self.is_tls && !self.wants_tcp
    }

    /// The server's address: one this device has a route to, IPv4 before IPv6.
    pub(crate) fn resolve_socket_addr(&self) -> Option<SocketAddr> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, self.port));
        }
        (self.host.as_str(), self.port)
            .to_socket_addrs()
            .ok()?
            .min_by_key(|addr| (source_ip(*addr).is_none(), addr.is_ipv6()))
    }
}

/// The local address the OS would send from to reach `to`; `None` without a
/// route. Connecting a UDP socket sends nothing.
pub(crate) fn source_ip(to: SocketAddr) -> Option<IpAddr> {
    let socket = UdpSocket::bind(SocketAddr::new(any_ip(to.is_ipv6()), 0)).ok()?;
    socket.connect(to).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

pub(crate) fn any_ip(v6: bool) -> IpAddr {
    if v6 {
        Ipv6Addr::UNSPECIFIED.into()
    } else {
        Ipv4Addr::UNSPECIFIED.into()
    }
}

impl fmt::Debug for ParsedTurnUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedTurnUri")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("is_relay", &self.is_relay)
            .field("is_tls", &self.is_tls)
            .field("wants_tcp", &self.wants_tcp)
            .field("username", &self.username.as_ref().map(|_| REDACTED))
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// Pure-Rust TURN client state operating over the session's shared UDP socket.
/// The credentials are wiped from memory on drop and never printed by `Debug`.
pub(crate) struct TurnClient {
    server_addr: SocketAddr,
    stream_target: Option<StreamTarget>,
    username: String,
    password: String,
    realm: Option<String>,
    nonce: Option<String>,
    relayed_addr: Option<SocketAddr>,
    last_allocate_tx: Option<Instant>,
    last_refresh_tx: Option<Instant>,
    /// Bumped whenever the server hands out a new nonce. Requests remember the
    /// generation they were signed with, so a `438 Stale Nonce` is retried
    /// only when we now hold a newer nonce than the request carried.
    nonce_gen: u64,
    /// Nonce generation used when building the currently outstanding Allocate.
    allocate_nonce_gen: u64,
    /// Whether the outstanding Allocate was signed with our credentials.
    allocate_signed: bool,
    /// The server holds an older allocation for our address: give that up first.
    allocation_leftover: bool,
    /// The outstanding Refresh and its nonce generation.
    refresh_txn: Option<([u8; 12], u64)>,
    permitted_peers: HashSet<SocketAddr>,
    /// Outstanding CreatePermission transactions: peer and nonce generation.
    permission_txns: VecDeque<([u8; 12], SocketAddr, u64)>,
    /// Peers whose CreatePermission met a stale nonce: resent on the next poll.
    permission_retries: Vec<SocketAddr>,
    last_permission_refresh: Option<Instant>,
    txn_id: [u8; 12],
}

impl fmt::Debug for TurnClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnClient")
            .field("server_addr", &self.server_addr)
            .field("stream_target", &self.stream_target)
            .field("username", &REDACTED)
            .field("password", &REDACTED)
            .field("realm", &self.realm)
            .field("nonce", &self.nonce.as_ref().map(|_| REDACTED))
            .field("relayed_addr", &self.relayed_addr)
            .field("permitted_peers", &self.permitted_peers.len())
            .finish_non_exhaustive()
    }
}

impl Drop for TurnClient {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
        self.nonce.zeroize();
    }
}

impl ZeroizeOnDrop for TurnClient {}

impl TurnClient {
    /// The TURN client for the call's UDP socket: the first plain `turn:` entry.
    pub(crate) fn from_config(
        ice_servers: &[String],
        explicit_creds: Option<&TurnCredentials>,
    ) -> Option<Self> {
        for raw in ice_servers {
            let Some(parsed) = ParsedTurnUri::parse(raw) else {
                continue;
            };
            // Only plain UDP TURN goes over the UDP socket. Sending a `turns:` or
            // TCP entry over UDP would put the STUN/TURN exchange (username, realm,
            // nonce, MESSAGE-INTEGRITY) in cleartext where TLS was configured, and a
            // TLS-only listener never answers, so the relay would silently fail.
            // Skip those before any DNS lookup and use the next UDP `turn:` entry.
            if !parsed.is_relay || !parsed.is_plain_udp() {
                continue;
            }
            let Some(server_addr) = parsed.resolve_socket_addr() else {
                continue;
            };
            return Some(Self::new(parsed, server_addr, explicit_creds, None));
        }
        None
    }

    /// The TURN client for relay-proxy mode: the first `turns:` entry, reached
    /// as a TLS stream through Tor or Nym. Cleartext `turn:?transport=tcp` is
    /// refused: the exit would see the TURN username, realm and nonce, and could
    /// rewrite every unauthenticated response. The host is not resolved here;
    /// the proxy does that. TURN packets from the stream are attributed to
    /// [`Self::server_addr`], a placeholder.
    pub(crate) fn from_config_for_stream(
        ice_servers: &[String],
        explicit_creds: Option<&TurnCredentials>,
    ) -> Option<Self> {
        let pick = ice_servers
            .iter()
            .filter_map(|raw| ParsedTurnUri::parse(raw))
            .find(|p| p.is_relay && p.is_tls)?;
        let target = StreamTarget {
            host: pick.host.clone(),
            port: pick.port,
            tls: pick.is_tls,
        };
        let placeholder = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), pick.port);
        Some(Self::new(pick, placeholder, explicit_creds, Some(target)))
    }

    fn new(
        mut parsed: ParsedTurnUri,
        server_addr: SocketAddr,
        explicit_creds: Option<&TurnCredentials>,
        stream_target: Option<StreamTarget>,
    ) -> Self {
        let (username, password) = match explicit_creds {
            Some(c) => (c.username.clone(), c.credential.clone()),
            None => (
                parsed.username.take().unwrap_or_default(),
                parsed.password.take().unwrap_or_default(),
            ),
        };
        parsed.username.zeroize();
        parsed.password.zeroize();
        Self {
            server_addr,
            stream_target,
            username,
            password,
            realm: None,
            nonce: None,
            relayed_addr: None,
            last_allocate_tx: None,
            last_refresh_tx: None,
            nonce_gen: 0,
            allocate_nonce_gen: 0,
            allocate_signed: false,
            allocation_leftover: false,
            refresh_txn: None,
            permitted_peers: HashSet::new(),
            permission_txns: VecDeque::new(),
            permission_retries: Vec::new(),
            last_permission_refresh: None,
            txn_id: random_txn(),
        }
    }

    /// Set in relay-proxy mode: where the stream must connect.
    pub(crate) fn stream_target(&self) -> Option<&StreamTarget> {
        self.stream_target.as_ref()
    }

    pub(crate) fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    pub(crate) fn relayed_addr(&self) -> Option<SocketAddr> {
        self.relayed_addr
    }

    /// The server knows us under a new address: a new TCP/TLS stream after a Tor
    /// circuit or Nym route dropped, or another network. The allocation belonged
    /// to the old one (RFC 5766 §5), so Allocate again from scratch.
    pub(crate) fn reset_allocation(&mut self) {
        self.relayed_addr = None;
        self.nonce = None;
        self.realm = None;
        self.trigger_regather();
    }

    /// Refresh the existing allocation now and forget permissions so the
    /// caller re-permits every remote candidate. If the server sees a new
    /// address, it answers `437` and [`Self::reset_allocation`] follows.
    pub(crate) fn trigger_regather(&mut self) {
        self.last_allocate_tx = None;
        self.last_refresh_tx = None;
        self.refresh_txn = None;
        self.permitted_peers.clear();
        self.permission_txns.clear();
        self.permission_retries.clear();
        self.last_permission_refresh = None;
    }

    /// A Refresh that ends the allocation, so the server frees the relay port
    /// as soon as the call is over.
    pub(crate) fn release(&mut self) -> Option<Vec<u8>> {
        self.relayed_addr.take()?;
        Some(self.build_refresh_packet(0))
    }

    /// Returns outbound TURN control packets to send: Allocate, Refresh, and
    /// CreatePermission refreshes or stale-nonce retries.
    pub(crate) fn poll_control(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.relayed_addr.is_none() {
            let due = match self.last_allocate_tx {
                None => true,
                Some(t) => now.saturating_duration_since(t) >= Duration::from_millis(750),
            };
            if due {
                self.last_allocate_tx = Some(now);
                out.push(if std::mem::take(&mut self.allocation_leftover) {
                    self.build_refresh_packet(0)
                } else {
                    self.build_allocate_packet()
                });
            }
            return out;
        }
        let due = match self.last_refresh_tx {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= Duration::from_secs(60),
        };
        if due {
            self.last_refresh_tx = Some(now);
            out.push(self.build_refresh_packet(ALLOCATION_LIFETIME_S));
        }
        let mut peers = std::mem::take(&mut self.permission_retries);
        peers.retain(|p| self.permitted_peers.contains(p));
        let refresh_permissions = self
            .last_permission_refresh
            .is_some_and(|t| now.saturating_duration_since(t) >= PERMISSION_REFRESH);
        if refresh_permissions {
            self.last_permission_refresh = Some(now);
            for peer in &self.permitted_peers {
                if !peers.contains(peer) {
                    peers.push(*peer);
                }
            }
        }
        for peer in peers {
            out.push(self.create_permission_packet(peer));
        }
        out
    }

    pub(crate) fn build_create_permission(&mut self, peer: SocketAddr) -> Option<Vec<u8>> {
        if self.relayed_addr.is_none() || self.permitted_peers.contains(&peer) {
            return None;
        }
        self.permitted_peers.insert(peer);
        self.last_permission_refresh
            .get_or_insert_with(Instant::now);
        Some(self.create_permission_packet(peer))
    }

    fn create_permission_packet(&mut self, peer: SocketAddr) -> Vec<u8> {
        let txn = random_txn();
        if self.permission_txns.len() >= MAX_PERMISSION_TXNS {
            self.permission_txns.pop_front();
        }
        self.permission_txns.push_back((txn, peer, self.nonce_gen));
        let mut attrs = Vec::new();
        push_attr(
            &mut attrs,
            ATTR_XOR_PEER_ADDRESS,
            &encode_xor_addr(peer, &txn),
        );
        self.finalize_stun(MSG_CREATE_PERM_REQ, txn, attrs, true)
    }

    pub(crate) fn wrap_send_indication(&self, peer: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
        let mut attrs = Vec::new();
        let txn = random_txn();
        if !push_attr(
            &mut attrs,
            ATTR_XOR_PEER_ADDRESS,
            &encode_xor_addr(peer, &txn),
        ) {
            return None;
        }
        if !push_attr(&mut attrs, ATTR_DATA, payload) {
            return None;
        }
        try_build_stun_packet(MSG_SEND_INDICATION, txn, &attrs, None, false)
    }

    /// Inspect an inbound packet from `server_addr`.
    /// Returns `Some(Ok((peer_addr, inner_payload)))` if it is a TURN Data Indication,
    /// `Some(Err(new_relay))` if it was a TURN control response (Allocate/Refresh/
    /// CreatePermission/Error), or `None` if it is not a STUN/TURN packet from our
    /// TURN server.
    pub(crate) fn handle_packet(
        &mut self,
        source: SocketAddr,
        packet: &[u8],
    ) -> Option<Result<(SocketAddr, Vec<u8>), bool>> {
        if source != self.server_addr || !is_stun_packet(packet) {
            return None;
        }
        let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
        let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if STUN_HEADER_LEN + msg_len > packet.len() {
            return Some(Err(false));
        }
        let packet = &packet[..STUN_HEADER_LEN + msg_len];
        let mut txn = [0u8; 12];
        txn.copy_from_slice(&packet[8..20]);
        let attrs = parse_attrs(&packet[STUN_HEADER_LEN..]);

        match msg_type {
            // Responses must answer our outstanding request. A spoofed UDP source
            // alone must not plant a relayed address, realm or nonce.
            MSG_ALLOCATE_RES | MSG_ALLOCATE_ERR if txn != self.txn_id => Some(Err(false)),
            MSG_ALLOCATE_RES => {
                // Only a response signed with our long-term key may set the relay:
                // XOR-RELAYED-ADDRESS is otherwise unauthenticated.
                if !self.verify_integrity(packet) {
                    return Some(Err(false));
                }
                if let Some(val) = attrs
                    .iter()
                    .find(|(t, _)| *t == ATTR_XOR_RELAYED_ADDRESS)
                    .map(|(_, v)| v)
                {
                    if let Some(addr) = decode_xor_addr(val, &txn) {
                        let was_new = self.relayed_addr.is_none();
                        self.relayed_addr = Some(addr);
                        return Some(Err(was_new));
                    }
                }
                Some(Err(false))
            }
            MSG_ALLOCATE_ERR => {
                self.take_realm_nonce(&attrs);
                self.allocation_leftover = error_code(&attrs) == Some(ERR_ALLOCATION_MISMATCH);
                let retry = match error_code(&attrs) {
                    // The challenge to our first, unsigned request. A 401 to a
                    // signed one means the credentials are wrong: a server that
                    // sends a fresh nonce each time must not make us spin.
                    Some(ERR_UNAUTHORIZED) => !self.allocate_signed,
                    Some(ERR_STALE_NONCE) => true,
                    _ => false,
                };
                if retry && self.nonce_gen > self.allocate_nonce_gen {
                    // Retry promptly on next poll only when the server supplied
                    // a newer nonce; repeating the same nonce must not spin.
                    self.last_allocate_tx = None;
                }
                Some(Err(false))
            }
            // A success must be signed like the request it answers (RFC 5389
            // §10.2.3). Until a signed one arrives, the request stays open. Errors
            // are read unsigned: servers send 438 without MESSAGE-INTEGRITY.
            MSG_REFRESH_RES | MSG_CREATE_PERM_RES if !self.verify_integrity(packet) => {
                Some(Err(false))
            }
            MSG_REFRESH_RES | MSG_REFRESH_ERR => {
                let Some((_, sent_gen)) = self.refresh_txn.filter(|(t, _)| *t == txn) else {
                    return Some(Err(false));
                };
                self.refresh_txn = None;
                if error_code(&attrs) == Some(ERR_ALLOCATION_MISMATCH) {
                    self.reset_allocation();
                } else if msg_type == MSG_REFRESH_ERR && self.stale_nonce_retry(&attrs, sent_gen) {
                    // Coturn nonces expire (~10 min): refresh again now with the
                    // new one, before the allocation lapses.
                    self.last_refresh_tx = None;
                }
                Some(Err(false))
            }
            MSG_CREATE_PERM_RES | MSG_CREATE_PERM_ERR => {
                let Some(pos) = self.permission_txns.iter().position(|(t, ..)| *t == txn) else {
                    return Some(Err(false));
                };
                if let Some((_, peer, sent_gen)) = self.permission_txns.remove(pos) {
                    if error_code(&attrs) == Some(ERR_ALLOCATION_MISMATCH) {
                        self.reset_allocation();
                    } else if msg_type == MSG_CREATE_PERM_ERR
                        && self.stale_nonce_retry(&attrs, sent_gen)
                        && !self.permission_retries.contains(&peer)
                    {
                        self.permission_retries.push(peer);
                    }
                }
                Some(Err(false))
            }
            MSG_DATA_INDICATION => {
                let peer = attrs
                    .iter()
                    .find(|(t, _)| *t == ATTR_XOR_PEER_ADDRESS)
                    .and_then(|(_, v)| decode_xor_addr(v, &txn))?;
                let data = attrs
                    .iter()
                    .find(|(t, _)| *t == ATTR_DATA)
                    .map(|(_, v)| v.to_vec())?;
                Some(Ok((peer, data)))
            }
            _ => Some(Err(false)),
        }
    }

    fn build_allocate_packet(&mut self) -> Vec<u8> {
        self.txn_id = random_txn();
        self.allocate_nonce_gen = self.nonce_gen;
        self.allocate_signed = self.nonce.is_some() && self.auth_key().is_some();
        let mut attrs = Vec::new();
        push_attr(&mut attrs, ATTR_REQUESTED_TRANSPORT, &TRANSPORT_UDP_BYTES);
        self.finalize_stun(MSG_ALLOCATE_REQ, self.txn_id, attrs, true)
    }

    fn build_refresh_packet(&mut self, lifetime_s: u32) -> Vec<u8> {
        let txn = random_txn();
        self.refresh_txn = Some((txn, self.nonce_gen));
        let mut attrs = Vec::new();
        push_attr(&mut attrs, ATTR_LIFETIME, &lifetime_s.to_be_bytes());
        self.finalize_stun(MSG_REFRESH_REQ, txn, attrs, true)
    }

    /// For an error answering a request signed with nonce generation
    /// `sent_gen`: on `438 Stale Nonce`, adopt the new nonce and report whether
    /// a retry would carry a newer one. A server repeating the nonce we sent
    /// gets no immediate retry loop.
    fn stale_nonce_retry(&mut self, attrs: &[(u16, &[u8])], sent_gen: u64) -> bool {
        if error_code(attrs) != Some(ERR_STALE_NONCE) {
            return false;
        }
        self.take_realm_nonce(attrs);
        self.nonce_gen > sent_gen
    }

    /// Adopt the REALM and NONCE of an error response.
    fn take_realm_nonce(&mut self, attrs: &[(u16, &[u8])]) {
        let text = |ty: u16| {
            attrs
                .iter()
                .find(|(t, _)| *t == ty)
                .filter(|(_, v)| v.len() <= MAX_REALM_NONCE_BYTES)
                .and_then(|(_, v)| String::from_utf8(v.to_vec()).ok())
        };
        if let Some(realm) = text(ATTR_REALM) {
            self.realm = Some(realm);
        }
        if let Some(nonce) = text(ATTR_NONCE) {
            if self.nonce.as_deref() != Some(nonce.as_str()) {
                self.nonce.zeroize();
                self.nonce = Some(nonce);
                self.nonce_gen += 1;
            }
        }
    }

    /// The long-term credential key for the current realm, if we can sign.
    fn auth_key(&self) -> Option<Zeroizing<[u8; 16]>> {
        let realm = self.realm.as_deref()?;
        if self.username.is_empty() || self.password.is_empty() {
            return None;
        }
        Some(long_term_key(&self.username, realm, &self.password))
    }

    /// True when `msg` carries a MESSAGE-INTEGRITY made with our long-term key.
    fn verify_integrity(&self, msg: &[u8]) -> bool {
        self.auth_key()
            .is_some_and(|key| verify_message_integrity(msg, &key[..]))
    }

    fn finalize_stun(
        &self,
        msg_type: u16,
        txn_id: [u8; 12],
        mut attrs: Vec<u8>,
        include_auth: bool,
    ) -> Vec<u8> {
        let auth_key = match (&self.realm, &self.nonce, self.auth_key()) {
            (Some(realm), Some(nonce), Some(key))
                if include_auth && self.username.len() <= MAX_REALM_NONCE_BYTES =>
            {
                let pushed = push_attr(&mut attrs, ATTR_USERNAME, self.username.as_bytes())
                    && push_attr(&mut attrs, ATTR_REALM, realm.as_bytes())
                    && push_attr(&mut attrs, ATTR_NONCE, nonce.as_bytes());
                pushed.then_some(key)
            }
            _ => None,
        };
        build_stun_packet(msg_type, txn_id, &attrs, auth_key.as_deref(), true)
    }
}

/// Asks a STUN or TURN server which public address the call's UDP socket has.
/// Behind a router, that is the only address a direct peer can reach. The
/// answer must carry the random transaction id of our last request, and media
/// is encrypted end to end, so a forged one can do no more than break the call.
#[derive(Debug)]
pub(crate) struct StunBinding {
    server_addr: SocketAddr,
    txn_id: [u8; 12],
    last_tx: Option<Instant>,
    unanswered: u32,
    mapped: Option<SocketAddr>,
}

impl StunBinding {
    /// The first server reachable by plain UDP; TURN servers answer Binding
    /// requests too (RFC 8656 §5).
    pub(crate) fn from_config(ice_servers: &[String]) -> Option<Self> {
        let server_addr = ice_servers
            .iter()
            .filter_map(|raw| ParsedTurnUri::parse(raw))
            .filter(ParsedTurnUri::is_plain_udp)
            .find_map(|p| p.resolve_socket_addr())?;
        Some(Self {
            server_addr,
            txn_id: [0; 12],
            last_tx: None,
            unanswered: 0,
            mapped: None,
        })
    }

    pub(crate) fn server_addr(&self) -> SocketAddr {
        self.server_addr
    }

    pub(crate) fn mapped_addr(&self) -> Option<SocketAddr> {
        self.mapped
    }

    /// The network changed: ask again.
    pub(crate) fn restart(&mut self) {
        self.last_tx = None;
        self.unanswered = 0;
        self.mapped = None;
    }

    /// The Binding request to send now, if one is due.
    pub(crate) fn poll(&mut self, now: Instant) -> Option<Vec<u8>> {
        let gap = if self.unanswered == 0 {
            BINDING_REFRESH
        } else {
            BINDING_RETRY
        };
        let waiting = self
            .last_tx
            .is_some_and(|t| now.saturating_duration_since(t) < gap);
        if waiting || self.unanswered >= MAX_BINDING_ATTEMPTS {
            return None;
        }
        self.last_tx = Some(now);
        self.unanswered += 1;
        self.txn_id = random_txn();
        Some(build_stun_packet(
            MSG_BINDING_REQ,
            self.txn_id,
            &[],
            None,
            true,
        ))
    }

    /// True when `packet` answers our request, whether or not it was usable.
    pub(crate) fn handle_packet(&mut self, source: SocketAddr, packet: &[u8]) -> bool {
        if source != self.server_addr
            || self.unanswered == 0
            || !is_stun_packet(packet)
            || packet[8..STUN_HEADER_LEN] != self.txn_id
        {
            return false;
        }
        if u16::from_be_bytes([packet[0], packet[1]]) == MSG_BINDING_RES {
            let mapped = parse_attrs(&packet[STUN_HEADER_LEN..])
                .into_iter()
                .find(|(t, _)| *t == ATTR_XOR_MAPPED_ADDRESS)
                .and_then(|(_, v)| decode_xor_addr(v, &self.txn_id));
            if let Some(addr) = mapped.filter(|a| a.port() != 0 && !a.ip().is_unspecified()) {
                self.mapped = Some(addr);
                self.unanswered = 0;
            }
        }
        true
    }
}

fn random_txn() -> [u8; 12] {
    rand::rng().random()
}

/// RFC 5389 §15.4 long-term credential key: `MD5(username ":" realm ":" password)`.
fn long_term_key(username: &str, realm: &str, password: &str) -> Zeroizing<[u8; 16]> {
    let mut input = Zeroizing::new(Vec::with_capacity(
        username.len() + realm.len() + password.len() + 2,
    ));
    input.extend_from_slice(username.as_bytes());
    input.push(b':');
    input.extend_from_slice(realm.as_bytes());
    input.push(b':');
    input.extend_from_slice(password.as_bytes());
    Zeroizing::new(md5(&input))
}

/// RFC 5389 §15.4: the HMAC-SHA1 covers the message up to MESSAGE-INTEGRITY,
/// with the header length counting through that attribute (so a trailing
/// FINGERPRINT is excluded). Compared in constant time.
fn verify_message_integrity(msg: &[u8], key: &[u8]) -> bool {
    let mut off = STUN_HEADER_LEN;
    while off + 4 <= msg.len() {
        let attr_type = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let len = usize::from(u16::from_be_bytes([msg[off + 2], msg[off + 3]]));
        if attr_type == ATTR_MESSAGE_INTEGRITY {
            let end = off + 4 + MESSAGE_INTEGRITY_LEN;
            if len != MESSAGE_INTEGRITY_LEN || end > msg.len() {
                return false;
            }
            let Ok(covered) = u16::try_from(end - STUN_HEADER_LEN) else {
                return false;
            };
            let mut signed = msg[..off].to_vec();
            signed[2..4].copy_from_slice(&covered.to_be_bytes());
            return ct_eq(&hmac_sha1(key, &signed), &msg[off + 4..end]);
        }
        off += 4 + ((len + 3) & !3);
    }
    false
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn error_code(attrs: &[(u16, &[u8])]) -> Option<u16> {
    attrs
        .iter()
        .find(|(t, _)| *t == ATTR_ERROR_CODE)
        .and_then(|(_, v)| decode_error_code(v))
}

/// libFuzzer driver ([`crate::fuzzing`]): `data` is a run of packets from the
/// TURN server, each `flags (1) || len (u16 BE) || bytes`, fed to one client.
/// The flags reach what the fuzzer cannot guess. Bit 0 stamps the id of an
/// outstanding transaction: Allocate, Refresh or CreatePermission by
/// `(flags >> 1) & 3`. Bit 3 rebuilds the packet signed with the client's
/// long-term key, taking its type from the first two bytes and its attributes
/// from the rest (bit 5 adds a FINGERPRINT). Bit 4 asks for a permission and
/// bit 6 regathers. Each record advances the clock by a minute.
#[cfg(feature = "fuzzing")]
pub fn fuzz_handle_packets(data: &[u8]) {
    let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3478);
    let Some(parsed) = ParsedTurnUri::parse("turn:127.0.0.1:3478") else {
        return;
    };
    let creds = TurnCredentials {
        username: "fuzz".into(),
        credential: "fuzz".into(),
    };
    let mut client = TurnClient::new(parsed, server, Some(&creds), None);
    let start = Instant::now();
    let mut rest = data;
    let mut minutes = 0u64;
    while let [flags, hi, lo, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*hi, *lo])).min(tail.len());
        let (body, next) = tail.split_at(len);
        rest = next;
        minutes += 1;
        let _ = client.poll_control(start + Duration::from_secs(60 * minutes));
        let txn = match (flags & 1, (flags >> 1) & 3) {
            (0, _) => None,
            (_, 0) => Some(client.txn_id),
            (_, 1) => client.refresh_txn.map(|(t, _)| t),
            _ => client.permission_txns.back().map(|(t, ..)| *t),
        };
        let packet = match body {
            [t0, t1, attrs @ ..] if flags & 0x08 != 0 => {
                let key = client.auth_key();
                build_stun_packet(
                    u16::from_be_bytes([*t0, *t1]),
                    txn.unwrap_or_default(),
                    attrs,
                    key.as_deref(),
                    flags & 0x20 != 0,
                )
            }
            _ => {
                let mut packet = body.to_vec();
                if let (Some(t), Some(id)) = (txn, packet.get_mut(8..STUN_HEADER_LEN)) {
                    id.copy_from_slice(&t);
                }
                packet
            }
        };
        let _ = client.handle_packet(server, &packet);
        if flags & 0x10 != 0 {
            let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, *hi)), u16::from(*lo));
            let _ = client.build_create_permission(peer);
        }
        if flags & 0x40 != 0 {
            client.trigger_regather();
        }
    }
}

pub(crate) fn is_stun_packet(packet: &[u8]) -> bool {
    packet.len() >= STUN_HEADER_LEN
        && (packet[0] & 0xC0) == 0
        && u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) == STUN_MAGIC_COOKIE
}

fn push_attr(buf: &mut Vec<u8>, attr_type: u16, value: &[u8]) -> bool {
    let Ok(len) = u16::try_from(value.len()) else {
        return false;
    };
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
    true
}

fn try_build_stun_packet(
    msg_type: u16,
    txn_id: [u8; 12],
    attrs: &[u8],
    integrity_key: Option<&[u8; 16]>,
    fingerprint: bool,
) -> Option<Vec<u8>> {
    let mi_extra = if integrity_key.is_some() { 24 } else { 0 };
    let fp_extra = if fingerprint { 8 } else { 0 };
    let total_body = attrs.len().checked_add(mi_extra)?.checked_add(fp_extra)?;
    u16::try_from(total_body).ok()?;
    let initial_len = u16::try_from(attrs.len()).ok()?;

    let mut pkt = Vec::with_capacity(STUN_HEADER_LEN + total_body);
    pkt.extend_from_slice(&msg_type.to_be_bytes());
    pkt.extend_from_slice(&initial_len.to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&txn_id);
    pkt.extend_from_slice(attrs);

    if let Some(key) = integrity_key {
        let len_with_mi = u16::try_from(pkt.len() - STUN_HEADER_LEN + 24).ok()?;
        pkt[2..4].copy_from_slice(&len_with_mi.to_be_bytes());
        let mac = hmac_sha1(key, &pkt);
        if !push_attr(&mut pkt, ATTR_MESSAGE_INTEGRITY, &mac) {
            return None;
        }
    }

    if fingerprint {
        let len_with_fp = u16::try_from(pkt.len() - STUN_HEADER_LEN + 8).ok()?;
        pkt[2..4].copy_from_slice(&len_with_fp.to_be_bytes());
        let crc = crc32(&pkt) ^ 0x5354_554E;
        if !push_attr(&mut pkt, ATTR_FINGERPRINT, &crc.to_be_bytes()) {
            return None;
        }
    }

    Some(pkt)
}

fn build_stun_packet(
    msg_type: u16,
    txn_id: [u8; 12],
    attrs: &[u8],
    integrity_key: Option<&[u8; 16]>,
    fingerprint: bool,
) -> Vec<u8> {
    try_build_stun_packet(msg_type, txn_id, attrs, integrity_key, fingerprint).unwrap_or_default()
}

fn parse_attrs(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while bytes.len() >= 4 {
        let attr_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        bytes = &bytes[4..];
        if len > bytes.len() {
            break;
        }
        out.push((attr_type, &bytes[..len]));
        let padded = (len + 3) & !3;
        if padded > bytes.len() {
            break;
        }
        bytes = &bytes[padded..];
    }
    out
}

fn encode_xor_addr(addr: SocketAddr, txn_id: &[u8; 12]) -> Vec<u8> {
    let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let mut out = Vec::new();
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0);
            out.push(1);
            out.extend_from_slice(&xport.to_be_bytes());
            let xip = u32::from_be_bytes(v4.octets()) ^ STUN_MAGIC_COOKIE;
            out.extend_from_slice(&xip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            out.push(0);
            out.push(2);
            out.extend_from_slice(&xport.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(txn_id);
            let oct = v6.octets();
            for i in 0..16 {
                out.push(oct[i] ^ mask[i]);
            }
        }
    }
    out
}

fn decode_xor_addr(val: &[u8], txn_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match family {
        1 if val.len() >= 8 => {
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = Ipv4Addr::from(xip ^ STUN_MAGIC_COOKIE);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        2 if val.len() >= 20 => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..].copy_from_slice(txn_id);
            let mut ip_bytes = [0u8; 16];
            for i in 0..16 {
                ip_bytes[i] = val[4 + i] ^ mask[i];
            }
            Some(SocketAddr::new(IpAddr::from(ip_bytes), port))
        }
        _ => None,
    }
}

fn decode_error_code(val: &[u8]) -> Option<u16> {
    if val.len() < 4 {
        return None;
    }
    let class = (val[2] & 0x07) as u16;
    let number = val[3] as u16;
    Some(class * 100 + number)
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Padded length of a Merkle–Damgård message (`0x80`, zeros, 64-bit length).
fn md_padded_len(len: usize) -> usize {
    (len + 8) / 64 * 64 + 64
}

/// HMAC-SHA1. Buffers derived from `key` are wiped before returning.
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_pad = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let d = sha1(key);
        k_pad[..20].copy_from_slice(&d);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Zeroizing::new(Vec::with_capacity(64 + msg.len()));
    inner.extend_from_slice(&ipad[..]);
    inner.extend_from_slice(msg);
    let inner_hash = Zeroizing::new(sha1(&inner));

    let mut outer = Zeroizing::new(Vec::with_capacity(64 + 20));
    outer.extend_from_slice(&opad[..]);
    outer.extend_from_slice(&inner_hash[..]);
    sha1(&outer)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    // Sized up front so the copy is never reallocated, then wiped: `data` may
    // be key-derived HMAC input.
    let mut msg = Zeroizing::new(Vec::with_capacity(md_padded_len(data.len())));
    msg.extend_from_slice(data);
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let (chunks, _) = msg.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    // Sized up front so the copy is never reallocated, then wiped: `data` is
    // the `user:realm:password` long-term key input.
    let mut msg = Zeroizing::new(Vec::with_capacity(md_padded_len(data.len())));
    msg.extend_from_slice(data);
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xEFCD_AB89;
    let mut c0: u32 = 0x98BA_DCFE;
    let mut d0: u32 = 0x1032_5476;

    let (chunks, _) = msg.as_chunks::<64>();
    for chunk in chunks {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let sum = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(sum.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// The server side of TURN exchanges, for tests here and in `session`.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) const TEST_REALM: &str = "nighthawk.test";
    pub(crate) const TEST_NONCE: &str = "nonce-1";

    pub(crate) fn txn_of(pkt: &[u8]) -> [u8; 12] {
        pkt[8..20].try_into().unwrap()
    }

    pub(crate) fn msg_type_of(pkt: &[u8]) -> u16 {
        u16::from_be_bytes([pkt[0], pkt[1]])
    }

    pub(crate) fn attr_of(pkt: &[u8], ty: u16) -> Option<Vec<u8>> {
        parse_attrs(&pkt[STUN_HEADER_LEN..])
            .into_iter()
            .find(|(t, _)| *t == ty)
            .map(|(_, v)| v.to_vec())
    }

    pub(crate) fn error_response(
        msg_type: u16,
        txn: [u8; 12],
        code: u16,
        realm: &str,
        nonce: &str,
    ) -> Vec<u8> {
        let mut attrs = Vec::new();
        let class = u8::try_from(code / 100).unwrap();
        let number = u8::try_from(code % 100).unwrap();
        push_attr(&mut attrs, ATTR_ERROR_CODE, &[0, 0, class, number]);
        push_attr(&mut attrs, ATTR_REALM, realm.as_bytes());
        push_attr(&mut attrs, ATTR_NONCE, nonce.as_bytes());
        build_stun_packet(msg_type, txn, &attrs, None, true)
    }

    /// An Allocate success, signed with `(username, realm, password)` if given.
    pub(crate) fn allocate_success(
        txn: [u8; 12],
        relayed: SocketAddr,
        signer: Option<(&str, &str, &str)>,
    ) -> Vec<u8> {
        let mut attrs = Vec::new();
        push_attr(
            &mut attrs,
            ATTR_XOR_RELAYED_ADDRESS,
            &encode_xor_addr(relayed, &txn),
        );
        push_attr(&mut attrs, ATTR_LIFETIME, &600u32.to_be_bytes());
        let key = signer.map(|(u, r, p)| long_term_key(u, r, p));
        build_stun_packet(MSG_ALLOCATE_RES, txn, &attrs, key.as_deref(), true)
    }

    /// The answer to a Binding request: the client's public address.
    pub(crate) fn answer_binding(req: &[u8], mapped: SocketAddr) -> Option<Vec<u8>> {
        if !is_stun_packet(req) || msg_type_of(req) != MSG_BINDING_REQ {
            return None;
        }
        let txn = txn_of(req);
        let mut attrs = Vec::new();
        push_attr(
            &mut attrs,
            ATTR_XOR_MAPPED_ADDRESS,
            &encode_xor_addr(mapped, &txn),
        );
        Some(build_stun_packet(MSG_BINDING_RES, txn, &attrs, None, true))
    }

    /// What a client asks to have relayed, and to whom.
    pub(crate) fn unwrap_send_indication(pkt: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
        if !is_stun_packet(pkt) || msg_type_of(pkt) != MSG_SEND_INDICATION {
            return None;
        }
        let peer = decode_xor_addr(&attr_of(pkt, ATTR_XOR_PEER_ADDRESS)?, &txn_of(pkt))?;
        Some((peer, attr_of(pkt, ATTR_DATA)?))
    }

    /// Data from `peer`, as the server hands it to the client.
    pub(crate) fn data_indication(peer: SocketAddr, data: &[u8]) -> Vec<u8> {
        let txn = random_txn();
        let mut attrs = Vec::new();
        push_attr(
            &mut attrs,
            ATTR_XOR_PEER_ADDRESS,
            &encode_xor_addr(peer, &txn),
        );
        push_attr(&mut attrs, ATTR_DATA, data);
        build_stun_packet(MSG_DATA_INDICATION, txn, &attrs, None, false)
    }

    /// One step of a fake TURN server: an unauthenticated Allocate gets a 401
    /// challenge, an authenticated one a success signed with `user`/`pass`.
    /// `None` for anything that is not an Allocate.
    pub(crate) fn answer_allocate(
        req: &[u8],
        relayed: SocketAddr,
        user: &str,
        pass: &str,
    ) -> Option<Vec<u8>> {
        if !is_stun_packet(req) || msg_type_of(req) != MSG_ALLOCATE_REQ {
            return None;
        }
        let txn = txn_of(req);
        if attr_of(req, ATTR_NONCE).is_none() {
            return Some(error_response(
                MSG_ALLOCATE_ERR,
                txn,
                ERR_UNAUTHORIZED,
                TEST_REALM,
                TEST_NONCE,
            ));
        }
        Some(allocate_success(
            txn,
            relayed,
            Some((user, TEST_REALM, pass)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    const SERVER: &str = "203.0.113.10:3478";

    fn server() -> SocketAddr {
        SERVER.parse().unwrap()
    }

    /// A client for `u`/`p` at [`SERVER`], before any 401 challenge.
    fn test_client(relayed: Option<SocketAddr>) -> TurnClient {
        let parsed = ParsedTurnUri::parse("turn:u:p@203.0.113.10:3478").unwrap();
        let mut client = TurnClient::new(parsed, server(), None, None);
        client.relayed_addr = relayed;
        client.txn_id = [1u8; 12];
        client
    }

    /// A client that has been challenged and holds realm and nonce.
    fn authed_client(relayed: Option<SocketAddr>) -> TurnClient {
        let mut client = test_client(relayed);
        client.realm = Some(TEST_REALM.into());
        client.nonce = Some(TEST_NONCE.into());
        client
    }

    fn key() -> Zeroizing<[u8; 16]> {
        long_term_key("u", TEST_REALM, "p")
    }

    #[test]
    fn parses_turn_uri_with_and_without_credentials() {
        let parsed =
            ParsedTurnUri::parse("turns:alice:secret@turn.nighthawkapps.com:443?transport=tcp")
                .expect("valid turns uri");
        assert!(parsed.is_tls);
        assert!(parsed.wants_tcp);
        assert!(!parsed.is_plain_udp());
        assert_eq!(parsed.host, "turn.nighthawkapps.com");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.username.as_deref(), Some("alice"));
        assert_eq!(parsed.password.as_deref(), Some("secret"));
        let shown = format!("{parsed:?}");
        assert!(!shown.contains("alice") && !shown.contains("secret"));

        let v6 = ParsedTurnUri::parse("turn:[2001:db8::1]:3478").expect("valid v6 turn uri");
        assert!(!v6.is_tls);
        assert!(v6.is_plain_udp());
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.port, 3478);

        let tcp = ParsedTurnUri::parse("turn:relay.example:3478?Transport=TCP").expect("tcp turn");
        assert!(!tcp.is_tls);
        assert!(!tcp.is_plain_udp());
        let udp = ParsedTurnUri::parse("turn:relay.example?transport=udp").expect("udp turn");
        assert!(udp.is_plain_udp());
    }

    /// A generated TURN password may contain any character.
    #[test]
    fn credentials_with_uri_delimiters_parse() {
        for password in ["a?b", "a@b", "a/b#c", "p?transport=tcp", "x:y"] {
            let uri = format!("turn:alice:{password}@192.0.2.1:3479?transport=udp");
            let parsed = ParsedTurnUri::parse(&uri).expect(password);
            assert_eq!(parsed.password.as_deref(), Some(password));
            assert_eq!((parsed.host.as_str(), parsed.port), ("192.0.2.1", 3479));
            assert!(parsed.is_plain_udp(), "{password}");
        }
    }

    #[test]
    fn stun_entries_are_not_relays() {
        let stun = ParsedTurnUri::parse("stun:192.0.2.1").unwrap();
        assert!(!stun.is_relay && !stun.is_tls);
        assert_eq!(stun.port, 3478);
        let servers = ["stun:192.0.2.1".to_string(), "stuns:192.0.2.1".to_string()];
        assert!(TurnClient::from_config(&servers, None).is_none());
        assert!(TurnClient::from_config_for_stream(&servers, None).is_none());
        assert!(ParsedTurnUri::parse("https:192.0.2.1").is_none());
        assert!(ParsedTurnUri::parse("192.0.2.1").is_none());
    }

    #[test]
    fn binding_learns_the_public_address_from_a_matching_answer_only() {
        let servers = [
            "turns:192.0.2.9:443".to_string(),
            "stun:203.0.113.10:3478".to_string(),
        ];
        let mut stun = StunBinding::from_config(&servers).unwrap();
        assert_eq!(stun.server_addr(), server());
        let t0 = Instant::now();
        let first = stun.poll(t0).expect("asks at once");
        assert!(stun.poll(t0 + Duration::from_millis(499)).is_none());
        let second = stun.poll(t0 + Duration::from_millis(500)).expect("retry");

        let mapped: SocketAddr = "198.51.100.7:61000".parse().unwrap();
        // The answer to a request we have given up on, or from elsewhere.
        assert!(!stun.handle_packet(server(), &answer_binding(&first, mapped).unwrap()));
        let answer = answer_binding(&second, mapped).unwrap();
        assert!(!stun.handle_packet("127.0.0.1:9".parse().unwrap(), &answer));
        assert_eq!(stun.mapped_addr(), None);
        assert!(stun.handle_packet(server(), &answer));
        assert_eq!(stun.mapped_addr(), Some(mapped));
        assert!(!stun.handle_packet(server(), &answer), "answered twice");

        // The mapping is kept alive, and asked for again on a new network.
        assert!(stun.poll(t0 + Duration::from_secs(20)).is_none());
        assert!(stun.poll(t0 + Duration::from_secs(21)).is_some());
        stun.restart();
        assert_eq!(stun.mapped_addr(), None);
        let mut asked = 0;
        for i in 0..100 {
            asked += u32::from(stun.poll(t0 + Duration::from_secs(30 + i)).is_some());
        }
        assert_eq!(asked, MAX_BINDING_ATTEMPTS, "gives up on a silent server");
    }

    #[test]
    fn release_ends_the_allocation_once() {
        let mut client = authed_client(Some("198.51.100.9:40000".parse().unwrap()));
        let packet = client.release().expect("a Refresh");
        assert_eq!(msg_type_of(&packet), MSG_REFRESH_REQ);
        assert_eq!(attr_of(&packet, ATTR_LIFETIME), Some(vec![0; 4]));
        assert_eq!(client.relayed_addr(), None);
        assert!(client.release().is_none());
    }

    #[test]
    fn turn_client_never_sends_tls_or_tcp_entries_over_udp() {
        // `turns:` sorts first in `preferred_ice_servers`; it must be skipped,
        // not dialled as cleartext UDP on the TLS port.
        let servers = vec![
            "turns:u:p@192.0.2.1:5349".to_string(),
            "turn:u:p@192.0.2.2:3478?transport=tcp".to_string(),
            "turn:u:p@192.0.2.3:3478?transport=udp".to_string(),
        ];
        let client = TurnClient::from_config(&servers, None).expect("udp turn entry");
        assert_eq!(client.server_addr(), "192.0.2.3:3478".parse().unwrap());

        let tls_only = vec!["turns:u:p@192.0.2.1:5349".to_string()];
        assert!(TurnClient::from_config(&tls_only, None).is_none());
    }

    #[test]
    fn stream_mode_requires_turns_and_never_resolves_the_host() {
        let servers = vec![
            "turn:relay.invalid:3478?transport=udp".to_string(),
            "turn:relay.invalid:3478?transport=tcp".to_string(),
            "turns:relay.invalid:443?transport=tcp".to_string(),
        ];
        // `.invalid` cannot resolve, so success proves no local DNS lookup.
        let client = TurnClient::from_config_for_stream(&servers, None).unwrap();
        let target = client.stream_target().unwrap();
        assert_eq!(
            (target.host.as_str(), target.port, target.tls),
            ("relay.invalid", 443, true)
        );
        assert!(client.server_addr().ip().is_unspecified());

        // Cleartext TURN over TCP would show a Tor/Nym exit the credentials.
        let tcp_only = vec!["turn:relay.invalid:3478?transport=tcp".to_string()];
        assert!(TurnClient::from_config_for_stream(&tcp_only, None).is_none());

        let udp_only = vec!["turn:relay.invalid:3478".to_string()];
        assert!(TurnClient::from_config_for_stream(&udp_only, None).is_none());
    }

    #[test]
    fn turn_send_and_data_indication_roundtrip() {
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let client = test_client(Some("203.0.113.10:60000".parse().unwrap()));
        let mut ind = client
            .wrap_send_indication(peer, b"hello-dtls")
            .expect("valid send indication");
        // Rewrite Send Indication msg type (0x0016) to Data Indication (0x0017) as relay does.
        ind[0..2].copy_from_slice(&MSG_DATA_INDICATION.to_be_bytes());
        let mut rx_client = client;
        let res = rx_client.handle_packet(server(), &ind);
        assert_eq!(res, Some(Ok((peer, b"hello-dtls".to_vec()))));
    }

    #[test]
    fn allocate_response_with_foreign_txn_is_ignored() {
        let mut client = authed_client(None);
        let relayed: SocketAddr = "198.51.100.9:40000".parse().unwrap();
        let signer = Some(("u", TEST_REALM, "p"));
        assert_eq!(
            client.handle_packet(server(), &allocate_success([9u8; 12], relayed, signer)),
            Some(Err(false))
        );
        assert_eq!(client.relayed_addr(), None);
        assert_eq!(
            client.handle_packet(server(), &allocate_success([1u8; 12], relayed, signer)),
            Some(Err(true))
        );
        assert_eq!(client.relayed_addr(), Some(relayed));
    }

    /// XOR-RELAYED-ADDRESS is only trusted under a MESSAGE-INTEGRITY made with
    /// the long-term key: unsigned, wrongly keyed and tampered responses fail.
    #[test]
    fn allocate_success_requires_valid_message_integrity() {
        let relayed: SocketAddr = "198.51.100.9:40000".parse().unwrap();
        let txn = [1u8; 12];
        let valid = allocate_success(txn, relayed, Some(("u", TEST_REALM, "p")));
        assert!(verify_message_integrity(&valid, &key()[..]));

        let mut client = authed_client(None);
        let unsigned = allocate_success(txn, relayed, None);
        assert_eq!(client.handle_packet(server(), &unsigned), Some(Err(false)));
        let wrong_key = allocate_success(txn, relayed, Some(("u", TEST_REALM, "guess")));
        assert_eq!(client.handle_packet(server(), &wrong_key), Some(Err(false)));
        let wrong_realm = allocate_success(txn, relayed, Some(("u", "other", "p")));
        assert_eq!(
            client.handle_packet(server(), &wrong_realm),
            Some(Err(false))
        );
        // Flip one bit of the relayed IP (header 20 + attr header 4 + family/port 4).
        let mut tampered = valid.clone();
        tampered[28] ^= 0x01;
        assert!(!verify_message_integrity(&tampered, &key()[..]));
        assert_eq!(client.handle_packet(server(), &tampered), Some(Err(false)));
        // A truncated MESSAGE-INTEGRITY value never verifies.
        assert!(!verify_message_integrity(
            &valid[..valid.len() - 12],
            &key()[..]
        ));
        assert_eq!(client.relayed_addr(), None);

        // Without a 401 challenge there is no realm, hence no key: refuse.
        let mut unchallenged = test_client(None);
        assert_eq!(
            unchallenged.handle_packet(server(), &valid),
            Some(Err(false))
        );
        assert_eq!(unchallenged.relayed_addr(), None);

        assert_eq!(client.handle_packet(server(), &valid), Some(Err(true)));
        assert_eq!(client.relayed_addr(), Some(relayed));
    }

    /// RFC 5769 §2.4: request with long-term authentication (SASLprep'd
    /// password "TheMatrIX").
    #[test]
    fn message_integrity_matches_rfc5769_long_term_vector() {
        let msg: [u8; 116] = [
            0x00, 0x01, 0x00, 0x60, 0x21, 0x12, 0xa4, 0x42, 0x78, 0xad, 0x34, 0x33, 0xc6, 0xad,
            0x72, 0xc0, 0x29, 0xda, 0x41, 0x2e, 0x00, 0x06, 0x00, 0x12, 0xe3, 0x83, 0x9e, 0xe3,
            0x83, 0x88, 0xe3, 0x83, 0xaa, 0xe3, 0x83, 0x83, 0xe3, 0x82, 0xaf, 0xe3, 0x82, 0xb9,
            0x00, 0x00, 0x00, 0x15, 0x00, 0x1c, 0x66, 0x2f, 0x2f, 0x34, 0x39, 0x39, 0x6b, 0x39,
            0x35, 0x34, 0x64, 0x36, 0x4f, 0x4c, 0x33, 0x34, 0x6f, 0x4c, 0x39, 0x46, 0x53, 0x54,
            0x76, 0x79, 0x36, 0x34, 0x73, 0x41, 0x00, 0x14, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d,
            0x70, 0x6c, 0x65, 0x2e, 0x6f, 0x72, 0x67, 0x00, 0x00, 0x08, 0x00, 0x14, 0xf6, 0x70,
            0x24, 0x65, 0x6d, 0xd6, 0x4a, 0x3e, 0x02, 0xb8, 0xe0, 0x71, 0x2e, 0x85, 0xc9, 0xa2,
            0x8c, 0xa8, 0x96, 0x66,
        ];
        let key = long_term_key(
            "\u{30DE}\u{30C8}\u{30EA}\u{30C3}\u{30AF}\u{30B9}",
            "example.org",
            "TheMatrIX",
        );
        assert!(verify_message_integrity(&msg, &key[..]));
        let wrong = long_term_key(
            "\u{30DE}\u{30C8}\u{30EA}\u{30C3}\u{30AF}\u{30B9}",
            "example.org",
            "TheMatrix",
        );
        assert!(!verify_message_integrity(&msg, &wrong[..]));
    }

    #[test]
    fn md5_and_hmac_sha1_known_answers() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        // RFC 2202 test cases 1 and 2.
        assert_eq!(
            hex(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    /// The fake server's 401-then-signed-success exchange allocates.
    #[test]
    fn challenged_allocate_is_signed_and_accepted() {
        let relayed: SocketAddr = "198.51.100.9:40000".parse().unwrap();
        let mut client = test_client(None);
        let now = Instant::now();
        let first = client.poll_control(now).remove(0);
        assert!(attr_of(&first, ATTR_MESSAGE_INTEGRITY).is_none());
        let challenge = answer_allocate(&first, relayed, "u", "p").unwrap();
        assert_eq!(client.handle_packet(server(), &challenge), Some(Err(false)));
        let second = client.poll_control(now).remove(0);
        assert!(verify_message_integrity(&second, &key()[..]));
        let success = answer_allocate(&second, relayed, "u", "p").unwrap();
        assert_eq!(client.handle_packet(server(), &success), Some(Err(true)));
        assert_eq!(client.relayed_addr(), Some(relayed));
    }

    #[test]
    fn refresh_stale_nonce_is_retried_with_the_new_nonce() {
        let mut client = authed_client(Some("203.0.113.10:60000".parse().unwrap()));
        let now = Instant::now();
        let refresh = client.poll_control(now);
        assert_eq!(refresh.len(), 1);
        assert_eq!(msg_type_of(&refresh[0]), MSG_REFRESH_REQ);
        assert_eq!(
            attr_of(&refresh[0], ATTR_NONCE).unwrap(),
            TEST_NONCE.as_bytes()
        );
        let txn = txn_of(&refresh[0]);
        assert!(client.poll_control(now).is_empty(), "not due again yet");

        // A 438 for some other transaction is ignored.
        let foreign = error_response(MSG_REFRESH_ERR, [7u8; 12], 438, TEST_REALM, "nonce-x");
        assert_eq!(client.handle_packet(server(), &foreign), Some(Err(false)));
        assert_eq!(client.nonce.as_deref(), Some(TEST_NONCE));
        assert!(client.poll_control(now).is_empty());

        let stale = error_response(MSG_REFRESH_ERR, txn, 438, TEST_REALM, "nonce-2");
        assert_eq!(client.handle_packet(server(), &stale), Some(Err(false)));
        let retry = client.poll_control(now);
        assert_eq!(retry.len(), 1, "stale nonce triggers an immediate retry");
        assert_eq!(msg_type_of(&retry[0]), MSG_REFRESH_REQ);
        assert_eq!(attr_of(&retry[0], ATTR_NONCE).unwrap(), b"nonce-2");
        assert!(verify_message_integrity(&retry[0], &key()[..]));

        // The server repeating the nonce we just used gets no retry loop.
        let again = error_response(
            MSG_REFRESH_ERR,
            txn_of(&retry[0]),
            438,
            TEST_REALM,
            "nonce-2",
        );
        assert_eq!(client.handle_packet(server(), &again), Some(Err(false)));
        assert!(client.poll_control(now).is_empty());
    }

    #[test]
    fn create_permission_stale_nonce_is_retried() {
        let mut client = authed_client(Some("203.0.113.10:60000".parse().unwrap()));
        let peer_a: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let peer_b: SocketAddr = "198.51.100.78:52000".parse().unwrap();
        let now = Instant::now();
        let _ = client.poll_control(now);
        let perm_a = client.build_create_permission(peer_a).unwrap();
        let perm_b = client.build_create_permission(peer_b).unwrap();
        assert_eq!(msg_type_of(&perm_a), MSG_CREATE_PERM_REQ);

        // Both in flight when the nonce expires: both are retried.
        for perm in [&perm_a, &perm_b] {
            let stale = error_response(MSG_CREATE_PERM_ERR, txn_of(perm), 438, TEST_REALM, "n2");
            assert_eq!(client.handle_packet(server(), &stale), Some(Err(false)));
        }
        let retries: Vec<Vec<u8>> = client
            .poll_control(now)
            .into_iter()
            .filter(|p| msg_type_of(p) == MSG_CREATE_PERM_REQ)
            .collect();
        assert_eq!(retries.len(), 2);
        let mut peers = Vec::new();
        for pkt in &retries {
            assert_eq!(attr_of(pkt, ATTR_NONCE).unwrap(), b"n2");
            assert!(verify_message_integrity(pkt, &key()[..]));
            let xor_peer = attr_of(pkt, ATTR_XOR_PEER_ADDRESS).unwrap();
            peers.push(decode_xor_addr(&xor_peer, &txn_of(pkt)).unwrap());
        }
        peers.sort();
        assert_eq!(peers, vec![peer_a, peer_b]);

        // Success responses retire the transactions; nothing more to resend.
        for pkt in &retries {
            let mut ok =
                build_stun_packet(MSG_CREATE_PERM_RES, txn_of(pkt), &[], Some(&key()), true);
            assert_eq!(client.handle_packet(server(), &ok), Some(Err(false)));
            ok[8] ^= 0xff;
            assert_eq!(client.handle_packet(server(), &ok), Some(Err(false)));
        }
        assert!(client.permission_txns.is_empty());
        assert!(client.poll_control(now).is_empty());
    }

    /// The phone moved to another network, so the server sees a new address and
    /// knows of no allocation there. Only a new Allocate helps.
    #[test]
    fn an_allocation_the_server_lost_is_made_again() {
        let relayed: SocketAddr = "203.0.113.10:60000".parse().unwrap();
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        for lost_on in [MSG_REFRESH_REQ, MSG_CREATE_PERM_REQ] {
            let mut client = authed_client(Some(relayed));
            let now = Instant::now();
            let mut sent = client.poll_control(now);
            sent.extend(client.build_create_permission(peer));
            let request = sent.iter().find(|p| msg_type_of(p) == lost_on).unwrap();
            let lost = error_response(lost_on | 0x0110, txn_of(request), 437, TEST_REALM, "n2");
            assert_eq!(client.handle_packet(server(), &lost), Some(Err(false)));
            assert_eq!(client.relayed_addr(), None);

            let mut moved: SocketAddr = relayed;
            moved.set_port(60_002);
            for step in 1..=2 {
                let sent = client.poll_control(now + Duration::from_secs(step));
                let answer = answer_allocate(&sent[0], moved, "u", "p").unwrap();
                client.handle_packet(server(), &answer);
            }
            assert_eq!(client.relayed_addr(), Some(moved));
            assert!(client.build_create_permission(peer).is_some());
        }
    }

    /// Back on the first network, the server still holds the allocation made
    /// there and refuses another one until that is given up.
    #[test]
    fn a_leftover_allocation_is_given_up_first() {
        let mut client = authed_client(None);
        let now = Instant::now();
        let allocate = client.poll_control(now).remove(0);
        let taken = error_response(MSG_ALLOCATE_ERR, txn_of(&allocate), 437, TEST_REALM, "n2");
        assert_eq!(client.handle_packet(server(), &taken), Some(Err(false)));

        let next = client.poll_control(now + Duration::from_secs(1));
        assert_eq!(msg_type_of(&next[0]), MSG_REFRESH_REQ);
        assert_eq!(attr_of(&next[0], ATTR_LIFETIME).unwrap(), [0; 4]);
        assert!(verify_message_integrity(&next[0], &key()[..]));
        let next = client.poll_control(now + Duration::from_secs(2));
        assert_eq!(msg_type_of(&next[0]), MSG_ALLOCATE_REQ);
    }

    /// An unsigned or wrongly keyed success proves nothing: the request stays
    /// open, so the server's own answer (or its 438) still counts.
    #[test]
    fn unsigned_refresh_and_permission_successes_are_ignored() {
        let mut client = authed_client(Some("203.0.113.10:60000".parse().unwrap()));
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let perm = txn_of(&client.build_create_permission(peer).unwrap());
        let refresh = txn_of(&client.build_refresh_packet(600));
        let wrong = long_term_key("u", TEST_REALM, "guess");
        for (res, txn) in [(MSG_CREATE_PERM_RES, perm), (MSG_REFRESH_RES, refresh)] {
            for signer in [None, Some(&*wrong)] {
                let forged = build_stun_packet(res, txn, &[], signer, true);
                assert_eq!(client.handle_packet(server(), &forged), Some(Err(false)));
            }
        }
        assert_eq!(client.permission_txns.len(), 1);
        assert!(client.refresh_txn.is_some());

        for (res, txn) in [(MSG_CREATE_PERM_RES, perm), (MSG_REFRESH_RES, refresh)] {
            let signed = build_stun_packet(res, txn, &[], Some(&key()), true);
            assert_eq!(client.handle_packet(server(), &signed), Some(Err(false)));
        }
        assert!(client.permission_txns.is_empty());
        assert!(client.refresh_txn.is_none());
    }

    #[test]
    fn permissions_are_refreshed_before_they_expire() {
        let mut client = authed_client(Some("203.0.113.10:60000".parse().unwrap()));
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let now = Instant::now();
        assert!(client.build_create_permission(peer).is_some());
        let _ = client.poll_control(now);
        let later = now + PERMISSION_REFRESH + Duration::from_secs(1);
        let perms: Vec<Vec<u8>> = client
            .poll_control(later)
            .into_iter()
            .filter(|p| msg_type_of(p) == MSG_CREATE_PERM_REQ)
            .collect();
        assert_eq!(perms.len(), 1);
        let xor_peer = attr_of(&perms[0], ATTR_XOR_PEER_ADDRESS).unwrap();
        assert_eq!(decode_xor_addr(&xor_peer, &txn_of(&perms[0])), Some(peer));
    }

    #[test]
    fn turn_trigger_regather_keeps_allocation_and_resets_permissions() {
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let relayed: SocketAddr = "203.0.113.10:60000".parse().unwrap();
        let now = Instant::now();
        let mut client = authed_client(Some(relayed));
        client.last_allocate_tx = Some(now);
        client.last_refresh_tx = Some(now);
        assert!(client.build_create_permission(peer).is_some());
        assert!(client.build_create_permission(peer).is_none());
        assert!(client.poll_control(now).is_empty());

        // Same 5-tuple: keep the allocation, Refresh now, re-permit peers.
        client.trigger_regather();
        assert_eq!(client.relayed_addr(), Some(relayed));
        assert!(client.nonce.is_some());
        let pkts = client.poll_control(now);
        assert_eq!(pkts.len(), 1);
        assert_eq!(msg_type_of(&pkts[0]), MSG_REFRESH_REQ);
        assert!(client.build_create_permission(peer).is_some());
    }

    #[test]
    fn turn_reset_allocation_allocates_again_on_a_new_stream() {
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let old: SocketAddr = "203.0.113.10:60000".parse().unwrap();
        let fresh: SocketAddr = "203.0.113.10:60002".parse().unwrap();
        let now = Instant::now();
        let mut client = authed_client(Some(old));
        assert!(client.build_create_permission(peer).is_some());

        client.reset_allocation();
        assert_eq!(client.relayed_addr(), None);
        assert!(client.nonce.is_none());
        assert!(client.realm.is_none());
        // No permission until the new allocation exists.
        assert!(client.build_create_permission(peer).is_none());
        let pkts = client.poll_control(now);
        assert_eq!(pkts.len(), 1);
        assert_eq!(msg_type_of(&pkts[0]), MSG_ALLOCATE_REQ);

        // 401 challenge, then a signed Allocate on the new stream.
        let challenge = answer_allocate(&pkts[0], fresh, "u", "p").unwrap();
        assert_eq!(client.handle_packet(server(), &challenge), Some(Err(false)));
        let auth_alloc = client.poll_control(now + Duration::from_secs(1));
        assert_eq!(auth_alloc.len(), 1);
        assert_eq!(msg_type_of(&auth_alloc[0]), MSG_ALLOCATE_REQ);
        let ok = answer_allocate(&auth_alloc[0], fresh, "u", "p").unwrap();
        assert_eq!(client.handle_packet(server(), &ok), Some(Err(true)));
        assert_eq!(client.relayed_addr(), Some(fresh));
        assert!(client.build_create_permission(peer).is_some());
    }

    #[test]
    fn turn_client_debug_hides_credentials() {
        let creds = TurnCredentials {
            username: "1700003600:nhuser".into(),
            credential: "c29tZS1obWFjLXNlY3JldA==".into(),
        };
        let servers = vec!["turn:192.0.2.3:3478".to_string()];
        let mut client = TurnClient::from_config(&servers, Some(&creds)).unwrap();
        client.nonce = Some("secret-nonce".into());
        let shown = format!("{client:?}");
        assert!(shown.contains("192.0.2.3:3478"));
        assert!(!shown.contains("nhuser"));
        assert!(!shown.contains("c29tZS1obWFjLXNlY3JldA"));
        assert!(!shown.contains("secret-nonce"));
    }

    #[test]
    fn allocate_401_with_fresh_nonces_does_not_loop_on_bad_credentials() {
        let mut client = test_client(None);
        let now = Instant::now();
        let first = client.poll_control(now).remove(0);
        let challenge = error_response(
            MSG_ALLOCATE_ERR,
            txn_of(&first),
            ERR_UNAUTHORIZED,
            TEST_REALM,
            "nonce-1",
        );
        client.handle_packet(server(), &challenge);
        let signed = client.poll_control(now).remove(0);
        assert!(attr_of(&signed, ATTR_MESSAGE_INTEGRITY).is_some());

        // Wrong credentials: the server answers 401 with a new nonce each time.
        let refused = error_response(
            MSG_ALLOCATE_ERR,
            txn_of(&signed),
            ERR_UNAUTHORIZED,
            TEST_REALM,
            "nonce-2",
        );
        assert_eq!(client.handle_packet(server(), &refused), Some(Err(false)));
        assert!(
            client.poll_control(now).is_empty(),
            "a 401 to a signed Allocate must wait for the normal retry interval"
        );

        // The normal interval still retries, with the newest nonce.
        let later = client.poll_control(now + Duration::from_secs(60));
        assert_eq!(attr_of(&later[0], ATTR_NONCE).unwrap(), b"nonce-2");

        // A new stream starts over, so its first challenge is answered at once.
        client.reset_allocation();
        let fresh = client.poll_control(now + Duration::from_secs(61)).remove(0);
        assert!(attr_of(&fresh, ATTR_MESSAGE_INTEGRITY).is_none());
        let challenge = error_response(
            MSG_ALLOCATE_ERR,
            txn_of(&fresh),
            ERR_UNAUTHORIZED,
            TEST_REALM,
            "nonce-3",
        );
        client.handle_packet(server(), &challenge);
        assert_eq!(client.poll_control(now + Duration::from_secs(61)).len(), 1);
    }

    #[test]
    fn allocate_error_with_same_nonce_does_not_loop() {
        let mut client = test_client(None);
        let now = Instant::now();
        // Initial unauthenticated Allocate.
        let first = client.poll_control(now);
        assert_eq!(first.len(), 1);
        assert!(client.poll_control(now).is_empty(), "throttled until error");

        // First 401 delivers a fresh nonce -> immediate authenticated retry.
        let c1 = error_response(
            MSG_ALLOCATE_ERR,
            txn_of(&first[0]),
            ERR_UNAUTHORIZED,
            TEST_REALM,
            "nonce-1",
        );
        assert_eq!(client.handle_packet(server(), &c1), Some(Err(false)));
        let second = client.poll_control(now);
        assert_eq!(second.len(), 1);
        assert_eq!(attr_of(&second[0], ATTR_NONCE).unwrap(), b"nonce-1");

        // Consecutive 401 or 438 repeating the SAME nonce must NOT clear
        // `last_allocate_tx` or spin an immediate retry loop.
        for code in [ERR_UNAUTHORIZED, ERR_STALE_NONCE] {
            let same = error_response(
                MSG_ALLOCATE_ERR,
                txn_of(&second[0]),
                code,
                TEST_REALM,
                "nonce-1",
            );
            assert_eq!(client.handle_packet(server(), &same), Some(Err(false)));
            assert!(
                client.poll_control(now).is_empty(),
                "error {code} with repeated nonce must not immediately retry"
            );
        }

        // A genuinely newer nonce DOES trigger one immediate retry, and
        // repeating that newer nonce stops again.
        let fresh = error_response(
            MSG_ALLOCATE_ERR,
            txn_of(&second[0]),
            ERR_STALE_NONCE,
            TEST_REALM,
            "nonce-2",
        );
        assert_eq!(client.handle_packet(server(), &fresh), Some(Err(false)));
        let third = client.poll_control(now);
        assert_eq!(third.len(), 1);
        assert_eq!(attr_of(&third[0], ATTR_NONCE).unwrap(), b"nonce-2");

        let repeated_fresh = error_response(
            MSG_ALLOCATE_ERR,
            txn_of(&third[0]),
            ERR_STALE_NONCE,
            TEST_REALM,
            "nonce-2",
        );
        assert_eq!(
            client.handle_packet(server(), &repeated_fresh),
            Some(Err(false))
        );
        assert!(client.poll_control(now).is_empty());
    }

    #[test]
    fn push_attr_and_send_indication_reject_oversized_values() {
        let mut buf = Vec::new();
        let too_large = vec![0xAAu8; usize::from(u16::MAX) + 1];
        assert!(!push_attr(&mut buf, ATTR_DATA, &too_large));
        assert!(buf.is_empty(), "oversized attribute must not mutate buffer");

        let exact_max = vec![0xBBu8; usize::from(u16::MAX)];
        assert!(push_attr(&mut buf, ATTR_DATA, &exact_max));
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), u16::MAX);

        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let client = test_client(Some("203.0.113.10:60000".parse().unwrap()));
        assert!(client.wrap_send_indication(peer, &too_large).is_none());
        // Even below u16::MAX, payload + XOR-PEER-ADDRESS overflows the 16-bit STUN body length.
        let overflows_stun_body = vec![0xCCu8; usize::from(u16::MAX) - 4];
        assert!(client
            .wrap_send_indication(peer, &overflows_stun_body)
            .is_none());
    }

    #[test]
    fn parsed_turn_uri_rejects_invalid_port() {
        assert!(ParsedTurnUri::parse("turn:relay.example:abc").is_none());
        assert!(ParsedTurnUri::parse("turns:[::1]:99999").is_none());
        assert!(ParsedTurnUri::parse("turn:u:p@relay.example:").is_none());
        let ok = ParsedTurnUri::parse("turns:relay.example:5349").unwrap();
        assert_eq!(
            (ok.host.as_str(), ok.port, ok.is_tls),
            ("relay.example", 5349, true)
        );
    }
}
