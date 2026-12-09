//! Pure-Rust RFC 5389 / RFC 5766 TURN client helper for Nighthawk calls, over
//! the call's UDP socket or, in relay-proxy mode, a Tor/Nym stream
//! ([`crate::turn_stream`]).
//!
//! Handles `turn:` / `turns:` URI parsing, STUN Allocate with RFC 5389
//! long-term credentials (`REALM` + `NONCE` + `MESSAGE-INTEGRITY`),
//! `CreatePermission`, `Send Indication` wrapping, and `Data Indication`
//! unwrapping over the call's shared non-blocking UDP socket.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use rand::RngCore;

use crate::media::TurnCredentials;
use crate::signaling::{IceCandidateFrame, IceCandidateType, IceTransport};
use crate::turn_stream::StreamTarget;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_HEADER_LEN: usize = 20;

const MSG_ALLOCATE_REQ: u16 = 0x0003;
const MSG_ALLOCATE_RES: u16 = 0x0103;
const MSG_ALLOCATE_ERR: u16 = 0x0113;
const MSG_REFRESH_REQ: u16 = 0x0004;
const MSG_SEND_INDICATION: u16 = 0x0016;
const MSG_DATA_INDICATION: u16 = 0x0017;
const MSG_CREATE_PERM_REQ: u16 = 0x0008;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_FINGERPRINT: u16 = 0x8028;

const TRANSPORT_UDP_BYTES: [u8; 4] = [17, 0, 0, 0];

/// Parsed TURN server endpoint + optional embedded credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedTurnUri {
    pub(crate) host: String,
    pub(crate) port: u16,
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
        let (is_tls, rest) = if lower.starts_with("turns:") {
            (true, &trimmed[6..])
        } else if lower.starts_with("turn:") {
            (false, &trimmed[5..])
        } else {
            return None;
        };
        let rest = rest.strip_prefix("//").unwrap_or(rest);
        let (authority, query) = rest.split_once('?').unwrap_or((rest, ""));
        let wants_tcp = query.split('&').any(|kv| {
            kv.split_once('=').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("transport") && v.eq_ignore_ascii_case("tcp")
            })
        });
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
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
            let p = tail
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(default_port);
            (h.to_string(), p)
        } else if let Some((h, p_str)) = hostport.rsplit_once(':') {
            let p = p_str.parse::<u16>().ok().unwrap_or(default_port);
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
            is_tls,
            wants_tcp,
            username,
            password,
        })
    }

    /// This client only speaks plain UDP TURN on the call's shared socket.
    /// `turns:` (TLS over TCP) and `?transport=tcp` need a stream transport we
    /// do not have, so they must never be sent as cleartext UDP.
    pub(crate) fn is_plain_udp(&self) -> bool {
        !self.is_tls && !self.wants_tcp
    }

    pub(crate) fn resolve_socket_addr(&self) -> Option<SocketAddr> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Some(SocketAddr::new(ip, self.port));
        }
        (self.host.as_str(), self.port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.find(|a| a.is_ipv4()).or_else(|| it.next()))
    }
}

/// Pure-Rust TURN client state operating over the session's shared UDP socket.
#[derive(Debug)]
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
    permitted_peers: HashSet<SocketAddr>,
    txn_id: [u8; 12],
}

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
            if !parsed.is_plain_udp() {
                continue;
            }
            let Some(server_addr) = parsed.resolve_socket_addr() else {
                continue;
            };
            return Some(Self::new(parsed, server_addr, explicit_creds, None));
        }
        None
    }

    /// The TURN client for relay-proxy mode: the first `turns:` entry, else the
    /// first `?transport=tcp` one, reached as a stream through Tor or Nym. The
    /// host is not resolved here; the proxy does that. TURN packets from the
    /// stream are attributed to [`Self::server_addr`], a placeholder.
    pub(crate) fn from_config_for_stream(
        ice_servers: &[String],
        explicit_creds: Option<&TurnCredentials>,
    ) -> Option<Self> {
        let parsed: Vec<ParsedTurnUri> = ice_servers
            .iter()
            .filter_map(|raw| ParsedTurnUri::parse(raw))
            .filter(|p| !p.is_plain_udp())
            .collect();
        let pick = parsed
            .iter()
            .find(|p| p.is_tls)
            .or_else(|| parsed.first())?
            .clone();
        let target = StreamTarget {
            host: pick.host.clone(),
            port: pick.port,
            tls: pick.is_tls,
        };
        let placeholder = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), pick.port);
        Some(Self::new(pick, placeholder, explicit_creds, Some(target)))
    }

    fn new(
        parsed: ParsedTurnUri,
        server_addr: SocketAddr,
        explicit_creds: Option<&TurnCredentials>,
        stream_target: Option<StreamTarget>,
    ) -> Self {
        let username = explicit_creds
            .map(|c| c.username.clone())
            .or(parsed.username)
            .unwrap_or_default();
        let password = explicit_creds
            .map(|c| c.credential.clone())
            .or(parsed.password)
            .unwrap_or_default();
        let mut txn_id = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut txn_id);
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
            permitted_peers: HashSet::new(),
            txn_id,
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

    pub(crate) fn trigger_regather(&mut self) {
        self.last_allocate_tx = None;
        self.last_refresh_tx = None;
        self.permitted_peers.clear();
    }

    pub(crate) fn build_relay_candidate(
        &self,
        call_id: &str,
        unix_s: u64,
        ufrag: &str,
        pwd: &str,
    ) -> Option<IceCandidateFrame> {
        let addr = self.relayed_addr?;
        Some(IceCandidateFrame {
            call_id: call_id.to_string(),
            unix_s,
            candidate_type: IceCandidateType::Relay,
            transport: IceTransport::Udp,
            address: addr.ip(),
            port: addr.port(),
            ice_ufrag: ufrag.to_string(),
            ice_pwd: pwd.to_string(),
        })
    }

    /// Returns outbound TURN control packets to send (Allocate / Refresh).
    pub(crate) fn poll_control(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.relayed_addr.is_none() {
            let due = match self.last_allocate_tx {
                None => true,
                Some(t) => now.saturating_duration_since(t) >= Duration::from_millis(750),
            };
            if due {
                self.last_allocate_tx = Some(now);
                out.push(self.build_allocate_packet());
            }
        } else {
            let due = match self.last_refresh_tx {
                None => true,
                Some(t) => now.saturating_duration_since(t) >= Duration::from_secs(60),
            };
            if due {
                self.last_refresh_tx = Some(now);
                out.push(self.build_refresh_packet(600));
            }
        }
        out
    }

    pub(crate) fn build_create_permission(&mut self, peer: SocketAddr) -> Option<Vec<u8>> {
        if self.relayed_addr.is_none() || self.permitted_peers.contains(&peer) {
            return None;
        }
        self.permitted_peers.insert(peer);
        let mut attrs = Vec::new();
        let mut txn = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut txn);
        push_attr(
            &mut attrs,
            ATTR_XOR_PEER_ADDRESS,
            &encode_xor_addr(peer, &txn),
        );
        Some(self.finalize_stun(MSG_CREATE_PERM_REQ, txn, attrs, true))
    }

    pub(crate) fn wrap_send_indication(&self, peer: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let mut attrs = Vec::new();
        let mut txn = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut txn);
        push_attr(
            &mut attrs,
            ATTR_XOR_PEER_ADDRESS,
            &encode_xor_addr(peer, &txn),
        );
        push_attr(&mut attrs, ATTR_DATA, payload);
        build_stun_packet(MSG_SEND_INDICATION, txn, &attrs, None, false)
    }

    /// Inspect an inbound packet from `server_addr`.
    /// Returns `Some(Ok((peer_addr, inner_payload)))` if it is a TURN Data Indication,
    /// `Some(Err(()))` if it was a TURN control response (Allocate/Refresh/Error),
    /// or `None` if it is not a STUN/TURN packet from our TURN server.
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
        let mut txn = [0u8; 12];
        txn.copy_from_slice(&packet[8..20]);
        let attrs = parse_attrs(&packet[STUN_HEADER_LEN..STUN_HEADER_LEN + msg_len]);

        // Allocate responses must answer our outstanding request. A spoofed UDP
        // source alone must not plant a relayed address, realm or nonce.
        if matches!(msg_type, MSG_ALLOCATE_RES | MSG_ALLOCATE_ERR) && txn != self.txn_id {
            return Some(Err(false));
        }
        match msg_type {
            MSG_ALLOCATE_RES => {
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
                let error_code = attrs
                    .iter()
                    .find(|(t, _)| *t == ATTR_ERROR_CODE)
                    .and_then(|(_, v)| decode_error_code(v));
                if let Some((_, realm)) = attrs.iter().find(|(t, _)| *t == ATTR_REALM) {
                    self.realm = String::from_utf8(realm.to_vec()).ok();
                }
                if let Some((_, nonce)) = attrs.iter().find(|(t, _)| *t == ATTR_NONCE) {
                    self.nonce = String::from_utf8(nonce.to_vec()).ok();
                }
                if error_code == Some(401) || error_code == Some(438) {
                    // Retry promptly on next poll with realm+nonce.
                    self.last_allocate_tx = None;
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
        rand::thread_rng().fill_bytes(&mut self.txn_id);
        let mut attrs = Vec::new();
        push_attr(&mut attrs, ATTR_REQUESTED_TRANSPORT, &TRANSPORT_UDP_BYTES);
        self.finalize_stun(MSG_ALLOCATE_REQ, self.txn_id, attrs, true)
    }

    fn build_refresh_packet(&self, lifetime_s: u32) -> Vec<u8> {
        let mut txn = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut txn);
        let mut attrs = Vec::new();
        push_attr(&mut attrs, ATTR_LIFETIME, &lifetime_s.to_be_bytes());
        self.finalize_stun(MSG_REFRESH_REQ, txn, attrs, true)
    }

    fn finalize_stun(
        &self,
        msg_type: u16,
        txn_id: [u8; 12],
        mut attrs: Vec<u8>,
        include_auth: bool,
    ) -> Vec<u8> {
        let auth_key = if include_auth {
            if let (Some(realm), Some(nonce)) = (&self.realm, &self.nonce) {
                if !self.username.is_empty() && !self.password.is_empty() {
                    push_attr(&mut attrs, ATTR_USERNAME, self.username.as_bytes());
                    push_attr(&mut attrs, ATTR_REALM, realm.as_bytes());
                    push_attr(&mut attrs, ATTR_NONCE, nonce.as_bytes());
                    let ha1_input = format!("{}:{}:{}", self.username, realm, self.password);
                    Some(md5(ha1_input.as_bytes()))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        build_stun_packet(msg_type, txn_id, &attrs, auth_key.as_ref(), true)
    }
}

pub(crate) fn is_stun_packet(packet: &[u8]) -> bool {
    packet.len() >= STUN_HEADER_LEN
        && (packet[0] & 0xC0) == 0
        && u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]) == STUN_MAGIC_COOKIE
}

fn push_attr(buf: &mut Vec<u8>, attr_type: u16, value: &[u8]) {
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&(value.len() as u16).to_be_bytes());
    buf.extend_from_slice(value);
    let pad = (4 - (value.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

fn build_stun_packet(
    msg_type: u16,
    txn_id: [u8; 12],
    attrs: &[u8],
    integrity_key: Option<&[u8; 16]>,
    fingerprint: bool,
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(STUN_HEADER_LEN + attrs.len() + 32);
    pkt.extend_from_slice(&msg_type.to_be_bytes());
    pkt.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&txn_id);
    pkt.extend_from_slice(attrs);

    if let Some(key) = integrity_key {
        let len_with_mi = (pkt.len() - STUN_HEADER_LEN + 24) as u16;
        pkt[2..4].copy_from_slice(&len_with_mi.to_be_bytes());
        let mac = hmac_sha1(key, &pkt);
        push_attr(&mut pkt, ATTR_MESSAGE_INTEGRITY, &mac);
    }

    if fingerprint {
        let len_with_fp = (pkt.len() - STUN_HEADER_LEN + 8) as u16;
        pkt[2..4].copy_from_slice(&len_with_fp.to_be_bytes());
        let crc = crc32(&pkt) ^ 0x5354_554E;
        push_attr(&mut pkt, ATTR_FINGERPRINT, &crc.to_be_bytes());
    }

    pkt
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

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let d = sha1(key);
        k_pad[..20].copy_from_slice(&d);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut msg = data.to_vec();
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
    let mut msg = data.to_vec();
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn stream_mode_prefers_turns_and_never_resolves_the_host() {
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

        let tcp_only = vec!["turn:relay.invalid:3478?transport=tcp".to_string()];
        let client = TurnClient::from_config_for_stream(&tcp_only, None).unwrap();
        assert!(!client.stream_target().unwrap().tls);

        let udp_only = vec!["turn:relay.invalid:3478".to_string()];
        assert!(TurnClient::from_config_for_stream(&udp_only, None).is_none());
    }

    #[test]
    fn turn_send_and_data_indication_roundtrip() {
        let server: SocketAddr = "203.0.113.10:3478".parse().unwrap();
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let client = TurnClient {
            server_addr: server,
            stream_target: None,
            username: "u".into(),
            password: "p".into(),
            realm: None,
            nonce: None,
            relayed_addr: Some("203.0.113.10:60000".parse().unwrap()),
            last_allocate_tx: None,
            last_refresh_tx: None,
            permitted_peers: HashSet::new(),
            txn_id: [1u8; 12],
        };
        let mut ind = client.wrap_send_indication(peer, b"hello-dtls");
        // Rewrite Send Indication msg type (0x0016) to Data Indication (0x0017) as relay does.
        ind[0..2].copy_from_slice(&MSG_DATA_INDICATION.to_be_bytes());
        let mut rx_client = client;
        let res = rx_client.handle_packet(server, &ind);
        assert_eq!(res, Some(Ok((peer, b"hello-dtls".to_vec()))));
    }

    #[test]
    fn allocate_response_with_foreign_txn_is_ignored() {
        let server: SocketAddr = "203.0.113.10:3478".parse().unwrap();
        let mut client = TurnClient {
            server_addr: server,
            stream_target: None,
            username: "u".into(),
            password: "p".into(),
            realm: None,
            nonce: None,
            relayed_addr: None,
            last_allocate_tx: None,
            last_refresh_tx: None,
            permitted_peers: HashSet::new(),
            txn_id: [1u8; 12],
        };
        let relayed: SocketAddr = "198.51.100.9:40000".parse().unwrap();
        let mk = |txn: [u8; 12]| {
            let mut attrs = Vec::new();
            push_attr(
                &mut attrs,
                ATTR_XOR_RELAYED_ADDRESS,
                &encode_xor_addr(relayed, &txn),
            );
            build_stun_packet(MSG_ALLOCATE_RES, txn, &attrs, None, false)
        };
        assert_eq!(
            client.handle_packet(server, &mk([9u8; 12])),
            Some(Err(false))
        );
        assert_eq!(client.relayed_addr(), None);
        assert_eq!(
            client.handle_packet(server, &mk([1u8; 12])),
            Some(Err(true))
        );
        assert_eq!(client.relayed_addr(), Some(relayed));
    }

    #[test]
    fn turn_trigger_regather_resets_timers_and_permissions() {
        let server: SocketAddr = "203.0.113.10:3478".parse().unwrap();
        let peer: SocketAddr = "198.51.100.77:51000".parse().unwrap();
        let now = Instant::now();
        let mut client = TurnClient {
            server_addr: server,
            stream_target: None,
            username: "u".into(),
            password: "p".into(),
            realm: Some("nighthawk".into()),
            nonce: Some("nonce".into()),
            relayed_addr: Some("203.0.113.10:60000".parse().unwrap()),
            last_allocate_tx: Some(now),
            last_refresh_tx: Some(now),
            permitted_peers: HashSet::new(),
            txn_id: [1u8; 12],
        };
        assert!(client.build_create_permission(peer).is_some());
        assert!(client.build_create_permission(peer).is_none());
        assert!(client.poll_control(now).is_empty());

        client.trigger_regather();
        assert!(client.build_create_permission(peer).is_some());
        assert!(!client.poll_control(now).is_empty());
    }
}
