//! TURN over TLS through a local SOCKS5 proxy (Tor or Nym).
//!
//! Plain UDP TURN shows the relay operator the caller's real IP, even when
//! DarkIRC runs over Tor or Nym, because neither carries UDP. In relay-proxy
//! mode the session talks to the TURN server over one stream dialled through
//! the proxy instead: the server sees the proxy's exit, never the device. The
//! relay itself stays UDP on the server side, so the peer is unaffected.
//!
//! The hostname goes to the proxy unresolved (SOCKS5 domain address), so no DNS
//! query leaves the device. Blackhawk's in-process Tor and Nym proxies require
//! RFC 1929 username/password auth, so their credentials are sent when the
//! [`RelayProxy`] carries them. Without explicit credentials, random ones ask
//! Arti for a fresh circuit per call, and a proxy that declines authentication
//! is used without. Media inside is already DTLS-SRTP; `turns:` adds TLS
//! (post-quantum X25519MLKEM768 where the server supports it) so an exit node
//! sees neither the TURN credentials nor that this is TURN.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Shown by `Debug` in place of a credential.
pub(crate) const REDACTED: &str = "<redacted>";

/// Where the local SOCKS5 proxy listens (Arti's or Nym's), and the RFC 1929
/// credentials it requires.
///
/// Blackhawk's in-process Tor and Nym proxies only accept username/password
/// auth (`0x02`) with the credentials from `current_socks_auth()`, so pass
/// those here. With no credentials the stream offers no-auth or random
/// isolation credentials, which only a proxy that does not check them accepts.
///
/// The credentials are wiped from memory on drop and never printed by `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RelayProxy {
    #[zeroize(skip)]
    pub socks_addr: SocketAddr,
    pub socks_username: Option<String>,
    pub socks_password: Option<String>,
}

impl RelayProxy {
    /// A proxy that needs no credentials.
    pub fn new(socks_addr: SocketAddr) -> Self {
        Self {
            socks_addr,
            socks_username: None,
            socks_password: None,
        }
    }

    /// A proxy that requires RFC 1929 username/password authentication.
    pub fn with_auth(
        socks_addr: SocketAddr,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            socks_addr,
            socks_username: Some(username.into()),
            socks_password: Some(password.into()),
        }
    }

    /// True when the credentials are absent, or both present and each
    /// 1..=255 bytes as RFC 1929 requires.
    pub fn has_valid_auth(&self) -> bool {
        self.socks_auth().is_ok()
    }

    /// The explicit credentials: `Ok(None)` when neither is set, an error
    /// when only one is set or either length is outside 1..=255.
    fn socks_auth(&self) -> io::Result<Option<(&str, &str)>> {
        match (&self.socks_username, &self.socks_password) {
            (None, None) => Ok(None),
            (Some(user), Some(pass)) if rfc1929_len_ok(user) && rfc1929_len_ok(pass) => {
                Ok(Some((user.as_str(), pass.as_str())))
            }
            _ => Err(io::Error::new(
                ErrorKind::InvalidInput,
                "SOCKS5 credentials need a username and a password of 1..=255 bytes",
            )),
        }
    }
}

impl fmt::Debug for RelayProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayProxy")
            .field("socks_addr", &self.socks_addr)
            .field(
                "socks_username",
                &self.socks_username.as_ref().map(|_| REDACTED),
            )
            .field(
                "socks_password",
                &self.socks_password.as_ref().map(|_| REDACTED),
            )
            .finish()
    }
}

fn rfc1929_len_ok(field: &str) -> bool {
    (1..=255).contains(&field.len())
}

/// The TURN server to reach through the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StreamTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) tls: bool,
}

/// Covers the SOCKS5 exchange and the whole TLS handshake, which over Tor or
/// Nym can take seconds.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// Read timeout once the stream is up: how often queued packets are written.
const POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Longest a single socket write may block once the stream is up.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// A packet that cannot be written for this long means the circuit is dead;
/// the stream closes and the session redials.
const WRITE_STALL: Duration = Duration::from_secs(30);
/// Packets queued in each direction. Beyond this they are dropped like lost
/// UDP, so a slow network or a stalled session cannot exhaust memory.
pub(crate) const CHANNEL_CAPACITY: usize = 256;
const STUN_HEADER_LEN: usize = 20;
/// Larger frames are not TURN traffic for a call; the connection is dropped.
const MAX_FRAME: usize = 64 * 1024;

/// One TURN connection, driven by a background thread. Packets sent before the
/// proxy finishes connecting are queued; `is_closed` reports a dead stream.
pub(crate) struct TurnStream {
    outgoing: SyncSender<Vec<u8>>,
    incoming: Receiver<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

impl TurnStream {
    pub(crate) fn connect(proxy: &RelayProxy, target: StreamTarget) -> Self {
        Self::connect_with_roots(proxy, target, None)
    }

    /// `roots` replaces the Mozilla roots (tests use a self-signed server).
    fn connect_with_roots(
        proxy: &RelayProxy,
        target: StreamTarget,
        roots: Option<rustls::RootCertStore>,
    ) -> Self {
        let (outgoing, out_rx) = mpsc::sync_channel::<Vec<u8>>(CHANNEL_CAPACITY);
        let (in_tx, incoming) = mpsc::sync_channel::<Vec<u8>>(CHANNEL_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let closed_thread = Arc::clone(&closed);
        let proxy = proxy.clone();
        let spawned = std::thread::Builder::new()
            .name("nh-turn-stream".into())
            .spawn(move || {
                let _ = run(&proxy, &target, roots, &out_rx, &in_tx);
                closed_thread.store(true, Ordering::Release);
            });
        if spawned.is_err() {
            closed.store(true, Ordering::Release);
        }
        Self {
            outgoing,
            incoming,
            closed,
        }
    }

    /// Queue a packet without blocking. When the queue is full the packet is
    /// dropped, as UDP would.
    pub(crate) fn send(&self, packet: &[u8]) {
        let _ = self.outgoing.try_send(packet.to_vec());
    }

    /// Every complete TURN message received since the last call.
    pub(crate) fn drain(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.incoming.try_recv() {
                Ok(pkt) => out.push(pkt),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => return out,
            }
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

trait Duplex: Read + Write {}
impl<T: Read + Write> Duplex for T {}

/// RFC 1929 credentials offered to the proxy.
enum SocksAuth<'a> {
    /// The proxy's own credentials; only username/password auth is offered.
    Explicit {
        username: &'a str,
        password: &'a str,
    },
    /// None configured: no-auth, or random credentials for Arti isolation.
    Isolation,
}

fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
    )
}

fn run(
    proxy: &RelayProxy,
    target: &StreamTarget,
    roots: Option<rustls::RootCertStore>,
    out_rx: &Receiver<Vec<u8>>,
    in_tx: &SyncSender<Vec<u8>>,
) -> io::Result<()> {
    let auth = match proxy.socks_auth()? {
        Some((username, password)) => SocksAuth::Explicit { username, password },
        None => SocksAuth::Isolation,
    };
    let mut tcp = TcpStream::connect_timeout(&proxy.socks_addr, CONNECT_TIMEOUT)?;
    tcp.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    tcp.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    tcp.set_nodelay(true)?;
    socks5_connect(&mut tcp, &target.host, target.port, auth)?;
    // The TLS handshake must finish under the long timeout: a 5 ms read
    // timeout would fail the wait for ServerHello over Tor, Nym or any WAN.
    let tls = if target.tls {
        Some(tls_handshake(&mut tcp, &target.host, roots)?)
    } else {
        None
    };
    tcp.set_read_timeout(Some(POLL_INTERVAL))?;
    tcp.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let mut stream: Box<dyn Duplex> = match tls {
        Some(conn) => Box::new(rustls::StreamOwned::new(conn, tcp)),
        None => Box::new(tcp),
    };

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        loop {
            match out_rx.try_recv() {
                Ok(pkt) => write_packet(stream.as_mut(), &pkt)?,
                Err(TryRecvError::Empty) => break,
                // The session dropped the stream: the call ended.
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
        match stream.flush() {
            Ok(()) => {}
            Err(e) if is_transient(&e) => {}
            Err(e) => return Err(e),
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                for frame in split_frames(&mut buf)? {
                    match in_tx.try_send(frame) {
                        // A session too slow to drain loses packets, as with UDP.
                        Ok(()) | Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => return Ok(()),
                    }
                }
            }
            Err(e) if is_transient(&e) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Write one whole packet, retrying writes that time out until
/// [`WRITE_STALL`] passes.
fn write_packet(stream: &mut dyn Duplex, mut pkt: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + WRITE_STALL;
    while !pkt.is_empty() {
        match stream.write(pkt) {
            // rustls' send buffer is full: push it to the socket, then retry.
            Ok(0) => match stream.flush() {
                Ok(()) => std::thread::sleep(POLL_INTERVAL),
                Err(e) if is_transient(&e) => {}
                Err(e) => return Err(e),
            },
            Ok(n) => pkt = &pkt[n..],
            Err(e) if is_transient(&e) => {}
            Err(e) => return Err(e),
        }
        if !pkt.is_empty() && Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "TURN stream write stalled",
            ));
        }
    }
    Ok(())
}

/// Take every complete frame off the front of `buf`. STUN messages are
/// returned; ChannelData (unused by this client) is skipped. Over a stream,
/// ChannelData is padded to a multiple of 4 (RFC 8656 §12.5).
fn split_frames(buf: &mut Vec<u8>) -> io::Result<Vec<Vec<u8>>> {
    let mut frames = Vec::new();
    loop {
        if buf.len() < 4 {
            return Ok(frames);
        }
        let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        let (total, is_stun) = match buf[0] >> 6 {
            0b00 => (STUN_HEADER_LEN + len, true),
            0b01 => (4 + len.div_ceil(4) * 4, false),
            _ => return Err(io::Error::new(ErrorKind::InvalidData, "not a TURN frame")),
        };
        if total > MAX_FRAME {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "TURN frame too large",
            ));
        }
        if buf.len() < total {
            return Ok(frames);
        }
        let frame: Vec<u8> = buf.drain(..total).collect();
        if is_stun {
            frames.push(frame);
        }
    }
}

/// RFC 1928 CONNECT to a domain name. With explicit credentials only RFC 1929
/// username/password auth is offered, and a proxy that picks anything else is
/// refused. Without, no-auth is offered alongside random credentials so Arti
/// isolates the circuit.
fn socks5_connect<S: Read + Write>(
    s: &mut S,
    host: &str,
    port: u16,
    auth: SocksAuth<'_>,
) -> io::Result<()> {
    let host_len = u8::try_from(host.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "TURN host name too long"))?;
    match auth {
        SocksAuth::Explicit { .. } => s.write_all(&[5, 1, 0x02])?,
        SocksAuth::Isolation => s.write_all(&[5, 2, 0x00, 0x02])?,
    }
    let mut choice = [0u8; 2];
    s.read_exact(&mut choice)?;
    if choice[0] != 5 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "proxy is not SOCKS5",
        ));
    }
    match (choice[1], auth) {
        (0x02, SocksAuth::Explicit { username, password }) => {
            rfc1929_auth(s, username.as_bytes(), password.as_bytes())?;
        }
        (0x02, SocksAuth::Isolation) => {
            let mut bytes = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut bytes);
            let user: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            rfc1929_auth(s, user.as_bytes(), b"x")?;
        }
        (0x00, SocksAuth::Isolation) => {}
        _ => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "no usable SOCKS5 method",
            ));
        }
    }
    let mut req = vec![5, 1, 0, 3, host_len];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[0] != 5 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("SOCKS5 connect reply has bad version {}", head[0]),
        ));
    }
    if head[1] != 0 {
        return Err(io::Error::new(
            ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect failed (reply {})", head[1]),
        ));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            usize::from(l[0]) + 2
        }
        _ => return Err(io::Error::new(ErrorKind::InvalidData, "bad SOCKS5 reply")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest)
}

/// RFC 1929 username/password sub-negotiation.
fn rfc1929_auth<S: Read + Write>(s: &mut S, user: &[u8], pass: &[u8]) -> io::Result<()> {
    let (Ok(ulen @ 1..), Ok(plen @ 1..)) = (u8::try_from(user.len()), u8::try_from(pass.len()))
    else {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "SOCKS5 username and password must be 1..=255 bytes",
        ));
    };
    let mut req = Zeroizing::new(Vec::with_capacity(3 + user.len() + pass.len()));
    req.push(1);
    req.push(ulen);
    req.extend_from_slice(user);
    req.push(plen);
    req.extend_from_slice(pass);
    s.write_all(&req)?;
    let mut status = [0u8; 2];
    s.read_exact(&mut status)?;
    if status[0] != 1 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("SOCKS5 auth reply has bad version {}", status[0]),
        ));
    }
    if status[1] != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "SOCKS5 auth refused",
        ));
    }
    Ok(())
}

/// Run the whole client handshake on `tcp`, which still has the long connect
/// timeout, before the stream switches to short polling reads.
fn tls_handshake(
    tcp: &mut TcpStream,
    host: &str,
    roots: Option<rustls::RootCertStore>,
) -> io::Result<rustls::ClientConnection> {
    let roots = roots.unwrap_or_else(|| {
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
    });
    // Post-quantum X25519MLKEM768 first, falling back to X25519.
    let config = rustls::ClientConfig::builder_with_provider(blackhawk_pq::tls::arc_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    while conn.is_handshaking() {
        match conn.complete_io(tcp) {
            Ok((0, 0)) if conn.is_handshaking() => {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "TLS handshake stalled",
                ));
            }
            Ok(_) => {}
            Err(e) if is_transient(&e) => {}
            Err(e) => return Err(e),
        }
        if conn.is_handshaking() && Instant::now() >= deadline {
            return Err(io::Error::new(
                ErrorKind::TimedOut,
                "TLS handshake timed out",
            ));
        }
    }
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread::JoinHandle;

    fn stun_frame(fill: u8) -> Vec<u8> {
        let mut frame = vec![0x00, 0x01, 0x00, 0x00];
        frame.extend_from_slice(&[fill; 16]);
        frame
    }

    fn drain_until(stream: &TurnStream, want: usize, within: Duration) -> Vec<Vec<u8>> {
        let deadline = Instant::now() + within;
        let mut got = Vec::new();
        while got.len() < want && Instant::now() < deadline {
            got.extend(stream.drain());
            std::thread::sleep(Duration::from_millis(5));
        }
        got
    }

    fn wait_closed(stream: &TurnStream, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while !stream.is_closed() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        stream.is_closed()
    }

    /// Answer the CONNECT that follows the method/auth exchange.
    fn accept_connect(s: &mut TcpStream) -> (String, u16) {
        let mut head = [0u8; 5];
        s.read_exact(&mut head).unwrap();
        assert_eq!(&head[..4], &[5, 1, 0, 3]);
        let mut host = vec![0u8; usize::from(head[4])];
        s.read_exact(&mut host).unwrap();
        let mut port = [0u8; 2];
        s.read_exact(&mut port).unwrap();
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        (String::from_utf8(host).unwrap(), u16::from_be_bytes(port))
    }

    /// A proxy that, like blackhawk's Tor and Nym proxies, accepts only RFC
    /// 1929 auth with one username and password. Returns the offered methods
    /// and whether the client authenticated; on success it echoes one frame.
    fn strict_proxy(
        listener: TcpListener,
        user: &'static str,
        pass: &'static str,
    ) -> JoinHandle<(Vec<u8>, bool)> {
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut head = [0u8; 2];
            s.read_exact(&mut head).unwrap();
            assert_eq!(head[0], 5);
            let mut methods = vec![0u8; usize::from(head[1])];
            s.read_exact(&mut methods).unwrap();
            if !methods.contains(&0x02) {
                s.write_all(&[5, 0xff]).unwrap();
                return (methods, false);
            }
            s.write_all(&[5, 0x02]).unwrap();
            let mut ver_ulen = [0u8; 2];
            s.read_exact(&mut ver_ulen).unwrap();
            assert_eq!(ver_ulen[0], 1);
            let mut got_user = vec![0u8; usize::from(ver_ulen[1])];
            s.read_exact(&mut got_user).unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).unwrap();
            let mut got_pass = vec![0u8; usize::from(plen[0])];
            s.read_exact(&mut got_pass).unwrap();
            let ok = got_user == user.as_bytes() && got_pass == pass.as_bytes();
            s.write_all(&[1, if ok { 0 } else { 1 }]).unwrap();
            if ok {
                accept_connect(&mut s);
                let mut frame = [0u8; 20];
                s.read_exact(&mut frame).unwrap();
                s.write_all(&frame).unwrap();
            }
            (methods, ok)
        })
    }

    fn plain_target() -> StreamTarget {
        StreamTarget {
            host: "turn.example.org".into(),
            port: 443,
            tls: false,
        }
    }

    #[test]
    fn frames_split_across_reads_and_channel_data_is_skipped() {
        let mut stun = vec![0x00, 0x17, 0x00, 0x04];
        stun.extend_from_slice(&[0u8; 16]);
        stun.extend_from_slice(&[1, 2, 3, 4]);
        let channel_data = [0x40, 0x00, 0x00, 0x03, 9, 9, 9, 0];
        let mut wire = stun.clone();
        wire.extend_from_slice(&channel_data);
        wire.extend_from_slice(&stun);

        let mut buf = wire[..10].to_vec();
        assert!(split_frames(&mut buf).unwrap().is_empty());
        buf.extend_from_slice(&wire[10..]);
        let frames = split_frames(&mut buf).unwrap();
        assert_eq!(frames, vec![stun.clone(), stun]);
        assert!(buf.is_empty());

        let mut junk = vec![0xC0, 0, 0, 0];
        assert!(split_frames(&mut junk).is_err());
    }

    /// A fake SOCKS5 proxy that also echoes one STUN frame back: the stream must
    /// send the domain name, not a resolved address, and deliver the reply.
    #[test]
    fn socks5_connect_sends_the_hostname_and_relays_frames() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 4];
            s.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [5, 2, 0, 2]);
            s.write_all(&[5, 0]).unwrap();
            let target = accept_connect(&mut s);
            let mut frame = [0u8; 20];
            s.read_exact(&mut frame).unwrap();
            s.write_all(&frame).unwrap();
            target
        });

        let stream = TurnStream::connect(&RelayProxy::new(addr), plain_target());
        let frame = stun_frame(7);
        stream.send(&frame);
        let (host, port) = server.join().unwrap();
        assert_eq!((host.as_str(), port), ("turn.example.org", 443));
        assert_eq!(drain_until(&stream, 1, Duration::from_secs(5)), vec![frame]);
    }

    /// Blackhawk's proxies enforce RFC 1929: the configured credentials are
    /// sent (only `0x02` offered) and accepted, while wrong ones are refused
    /// and close the stream.
    #[test]
    fn rfc1929_explicit_credentials_accepted_and_wrong_ones_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = strict_proxy(listener, "0123456789abcdef", "s3cret-proxy-pass");
        let proxy = RelayProxy::with_auth(addr, "0123456789abcdef", "s3cret-proxy-pass");
        let stream = TurnStream::connect(&proxy, plain_target());
        let frame = stun_frame(3);
        stream.send(&frame);
        assert_eq!(drain_until(&stream, 1, Duration::from_secs(5)), vec![frame]);
        let (methods, ok) = server.join().unwrap();
        assert_eq!(methods, vec![0x02], "explicit auth offers only RFC 1929");
        assert!(ok);

        // Wrong password: the proxy refuses and the stream closes.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = strict_proxy(listener, "0123456789abcdef", "s3cret-proxy-pass");
        let wrong = RelayProxy::with_auth(addr, "0123456789abcdef", "wrong-pass");
        let stream = TurnStream::connect(&wrong, plain_target());
        stream.send(&stun_frame(4));
        let (_, ok) = server.join().unwrap();
        assert!(!ok);
        assert!(wait_closed(&stream, Duration::from_secs(5)));
        assert!(stream.drain().is_empty());

        // The handshake itself reports the refusal.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = strict_proxy(listener, "0123456789abcdef", "s3cret-proxy-pass");
        let mut tcp = TcpStream::connect(addr).unwrap();
        let err = socks5_connect(
            &mut tcp,
            "turn.example.org",
            443,
            SocksAuth::Explicit {
                username: "0123456789abcdef",
                password: "nope",
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert!(!server.join().unwrap().1);
    }

    /// With credentials configured, a proxy that skips authentication is not
    /// the proxy we were given: refuse rather than connect unauthenticated.
    #[test]
    fn rfc1929_explicit_credentials_refuse_a_no_auth_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[5, 0x00]).unwrap();
            greet
        });
        let mut tcp = TcpStream::connect(addr).unwrap();
        let err = socks5_connect(
            &mut tcp,
            "turn.example.org",
            443,
            SocksAuth::Explicit {
                username: "u",
                password: "p",
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(server.join().unwrap(), [5, 1, 0x02]);
    }

    #[test]
    fn rfc1929_credential_lengths_are_checked() {
        let addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        assert!(RelayProxy::new(addr).has_valid_auth());
        assert!(RelayProxy::with_auth(addr, "u", "p").has_valid_auth());
        assert!(RelayProxy::with_auth(addr, "u".repeat(255), "p".repeat(255)).has_valid_auth());
        assert!(!RelayProxy::with_auth(addr, "", "p").has_valid_auth());
        assert!(!RelayProxy::with_auth(addr, "u", "").has_valid_auth());
        assert!(!RelayProxy::with_auth(addr, "u".repeat(256), "p").has_valid_auth());
        assert!(!RelayProxy::with_auth(addr, "u", "p".repeat(256)).has_valid_auth());
        let username_only = RelayProxy {
            socks_addr: addr,
            socks_username: Some("u".into()),
            socks_password: None,
        };
        assert!(!username_only.has_valid_auth());

        let mut sink = io::Cursor::new(Vec::new());
        let err = rfc1929_auth(&mut sink, b"", b"p").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(sink.get_ref().is_empty(), "nothing is sent for bad lengths");
    }

    #[test]
    fn relay_proxy_debug_never_prints_credentials() {
        let proxy = RelayProxy::with_auth(
            "127.0.0.1:9050".parse().unwrap(),
            "socks-user-1234",
            "hunter2-socks-pass",
        );
        let shown = format!("{proxy:?}");
        assert!(shown.contains("127.0.0.1:9050"));
        assert!(shown.contains(REDACTED));
        assert!(!shown.contains("socks-user-1234"));
        assert!(!shown.contains("hunter2-socks-pass"));
    }

    /// `turns:` through the proxy with a server that takes well over the
    /// 5 ms polling read timeout to answer the ClientHello: the handshake must
    /// complete and frames must flow over TLS.
    #[test]
    fn turns_tls_handshake_survives_a_slow_server() {
        let cert = rcgen::generate_simple_self_signed(vec!["turn.test".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let server_cfg =
            rustls::ServerConfig::builder_with_provider(blackhawk_pq::tls::arc_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 4];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[5, 0]).unwrap();
            let target = accept_connect(&mut s);
            // Simulated Tor/Nym latency: the ClientHello waits 80 ms (16x the
            // polling read timeout) for its ServerHello.
            std::thread::sleep(Duration::from_millis(80));
            let mut conn = rustls::ServerConnection::new(Arc::new(server_cfg)).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut s).unwrap();
            }
            let mut tls = rustls::StreamOwned::new(conn, s);
            let mut frame = [0u8; 20];
            tls.read_exact(&mut frame).unwrap();
            tls.write_all(&frame).unwrap();
            tls.flush().unwrap();
            (target, frame.to_vec())
        });

        let stream = TurnStream::connect_with_roots(
            &RelayProxy::new(addr),
            StreamTarget {
                host: "turn.test".into(),
                port: 5349,
                tls: true,
            },
            Some(roots),
        );
        let frame = stun_frame(9);
        stream.send(&frame);
        // The echo can only arrive over a completed TLS session.
        let got = drain_until(&stream, 1, Duration::from_secs(10));
        assert_eq!(got, vec![frame.clone()]);
        let ((host, port), echoed) = server.join().unwrap();
        assert_eq!((host.as_str(), port), ("turn.test", 5349));
        assert_eq!(echoed, frame);
    }

    /// The session thread never blocks on a stalled network, and frames the
    /// session does not drain are capped instead of piling up.
    #[test]
    fn queues_are_bounded_in_both_directions() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 4];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[5, 0]).unwrap();
            accept_connect(&mut s);
            let mut burst = Vec::new();
            for i in 0..(CHANNEL_CAPACITY * 4) {
                burst.extend_from_slice(&stun_frame(i as u8));
            }
            s.write_all(&burst).unwrap();
        });
        let stream = TurnStream::connect(&RelayProxy::new(addr), plain_target());
        server.join().unwrap();
        // The server closed after its burst; every frame was read by then.
        assert!(wait_closed(&stream, Duration::from_secs(5)));
        assert_eq!(stream.drain().len(), CHANNEL_CAPACITY);

        // Sending into a dead stream neither blocks nor grows without bound.
        let started = Instant::now();
        for _ in 0..(CHANNEL_CAPACITY * 40) {
            stream.send(&[0u8; 1200]);
        }
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn socks5_connect_and_rfc1929_reject_bad_reply_versions() {
        // CONNECT reply with wrong SOCKS version [4, 0, ...] must fail closed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 4];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[5, 0x00]).unwrap();
            let mut req_head = [0u8; 5];
            s.read_exact(&mut req_head).unwrap();
            let mut tail = vec![0u8; usize::from(req_head[4]) + 2];
            s.read_exact(&mut tail).unwrap();
            s.write_all(&[4, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let mut tcp = TcpStream::connect(addr).unwrap();
        let err =
            socks5_connect(&mut tcp, "turn.example.org", 443, SocksAuth::Isolation).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        server.join().unwrap();

        // RFC 1929 auth reply with wrong version [0, 0] must fail closed.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            s.write_all(&[5, 0x02]).unwrap();
            let mut auth_head = [0u8; 2];
            s.read_exact(&mut auth_head).unwrap();
            let mut user = vec![0u8; usize::from(auth_head[1])];
            s.read_exact(&mut user).unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            s.read_exact(&mut pass).unwrap();
            s.write_all(&[0, 0]).unwrap();
        });
        let mut tcp = TcpStream::connect(addr).unwrap();
        let err = socks5_connect(
            &mut tcp,
            "turn.example.org",
            443,
            SocksAuth::Explicit {
                username: "u",
                password: "p",
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        server.join().unwrap();
    }
}
