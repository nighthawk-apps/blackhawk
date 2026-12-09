//! TURN over TCP or TLS through a local SOCKS5 proxy (Tor or Nym).
//!
//! Plain UDP TURN shows the relay operator the caller's real IP, even when
//! DarkIRC runs over Tor or Nym, because neither carries UDP. In relay-proxy
//! mode the session talks to the TURN server over one stream dialled through
//! the proxy instead: the server sees the proxy's exit, never the device. The
//! relay itself stays UDP on the server side, so the peer is unaffected.
//!
//! The hostname goes to the proxy unresolved (SOCKS5 domain address), so no DNS
//! query leaves the device. Random SOCKS credentials ask Arti for a fresh
//! circuit per call; a proxy that declines authentication is used without.
//! Media inside is already DTLS-SRTP; `turns:` adds TLS so an exit node sees
//! neither the TURN credentials nor that this is TURN.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

use rand::RngCore;

/// Where the local SOCKS5 proxy listens (Arti's or Nym's).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayProxy {
    pub socks_addr: SocketAddr,
}

/// The TURN server to reach through the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StreamTarget {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) tls: bool,
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const STUN_HEADER_LEN: usize = 20;
/// Larger frames are not TURN traffic for a call; the connection is dropped.
const MAX_FRAME: usize = 64 * 1024;

/// One TURN connection, driven by a background thread. Packets sent before the
/// proxy finishes connecting are queued; `is_closed` reports a dead stream.
pub(crate) struct TurnStream {
    outgoing: Sender<Vec<u8>>,
    incoming: Receiver<Vec<u8>>,
    closed: Arc<AtomicBool>,
}

impl TurnStream {
    pub(crate) fn connect(proxy: &RelayProxy, target: StreamTarget) -> Self {
        let (outgoing, out_rx) = mpsc::channel::<Vec<u8>>();
        let (in_tx, incoming) = mpsc::channel::<Vec<u8>>();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_thread = Arc::clone(&closed);
        let socks = proxy.socks_addr;
        let _ = std::thread::Builder::new()
            .name("nh-turn-stream".into())
            .spawn(move || {
                let _ = run(socks, &target, &out_rx, &in_tx);
                closed_thread.store(true, Ordering::Release);
            });
        Self {
            outgoing,
            incoming,
            closed,
        }
    }

    pub(crate) fn send(&self, packet: &[u8]) {
        let _ = self.outgoing.send(packet.to_vec());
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

fn run(
    socks: SocketAddr,
    target: &StreamTarget,
    out_rx: &Receiver<Vec<u8>>,
    in_tx: &Sender<Vec<u8>>,
) -> io::Result<()> {
    let tcp = TcpStream::connect_timeout(&socks, CONNECT_TIMEOUT)?;
    tcp.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    tcp.set_nodelay(true)?;
    let mut tcp = tcp;
    socks5_connect(&mut tcp, &target.host, target.port)?;
    tcp.set_read_timeout(Some(POLL_INTERVAL))?;
    let mut stream: Box<dyn Duplex> = if target.tls {
        Box::new(tls_wrap(tcp, &target.host)?)
    } else {
        Box::new(tcp)
    };

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        loop {
            match out_rx.try_recv() {
                Ok(pkt) => stream.write_all(&pkt)?,
                Err(TryRecvError::Empty) => break,
                // The session dropped the stream: the call ended.
                Err(TryRecvError::Disconnected) => return Ok(()),
            }
        }
        stream.flush()?;
        match stream.read(&mut chunk) {
            Ok(0) => return Err(ErrorKind::UnexpectedEof.into()),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                for frame in split_frames(&mut buf)? {
                    if in_tx.send(frame).is_err() {
                        return Ok(());
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e),
        }
    }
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

/// RFC 1928 CONNECT to a domain name, offering RFC 1929 credentials so Arti
/// isolates the circuit.
fn socks5_connect<S: Read + Write>(s: &mut S, host: &str, port: u16) -> io::Result<()> {
    let host_len = u8::try_from(host.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "TURN host name too long"))?;
    s.write_all(&[5, 2, 0x00, 0x02])?;
    let mut choice = [0u8; 2];
    s.read_exact(&mut choice)?;
    if choice[0] != 5 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "proxy is not SOCKS5",
        ));
    }
    match choice[1] {
        0x00 => {}
        0x02 => {
            let mut bytes = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut bytes);
            let user: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let mut auth = vec![1, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.extend_from_slice(&[1, b'x']);
            s.write_all(&auth)?;
            let mut status = [0u8; 2];
            s.read_exact(&mut status)?;
            if status[1] != 0 {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    "SOCKS5 auth refused",
                ));
            }
        }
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

/// `*ring*` has no post-quantum ML-KEM, so rustls deprecated its default
/// provider; blackhawk pins `*ring*` anyway because CMake-based `aws-lc-rs`
/// breaks mobile and F-Droid reproducible builds (as in the lightwalletd client).
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

fn tls_wrap(
    tcp: TcpStream,
    host: &str,
) -> io::Result<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(ring_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| io::Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name)
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(rustls::StreamOwned::new(conn, tcp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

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
            let mut head = [0u8; 5];
            s.read_exact(&mut head).unwrap();
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut host = vec![0u8; usize::from(head[4])];
            s.read_exact(&mut host).unwrap();
            let mut port = [0u8; 2];
            s.read_exact(&mut port).unwrap();
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut frame = [0u8; 20];
            s.read_exact(&mut frame).unwrap();
            s.write_all(&frame).unwrap();
            (String::from_utf8(host).unwrap(), u16::from_be_bytes(port))
        });

        let stream = TurnStream::connect(
            &RelayProxy { socks_addr: addr },
            StreamTarget {
                host: "turn.example.org".into(),
                port: 443,
                tls: false,
            },
        );
        let mut frame = vec![0x00, 0x01, 0x00, 0x00];
        frame.extend_from_slice(&[7u8; 16]);
        stream.send(&frame);
        let (host, port) = server.join().unwrap();
        assert_eq!((host.as_str(), port), ("turn.example.org", 443));

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        while got.is_empty() && std::time::Instant::now() < deadline {
            got = stream.drain();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(got, vec![frame]);
    }
}
