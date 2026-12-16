//! `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem) for rustls on `*ring*`.
//!
//! Client key share: ML-KEM-768 encapsulation key (1184 B) ‖ X25519 public key
//! (32 B). Server share: ML-KEM ciphertext (1088 B) ‖ X25519 public key. Shared
//! secret: ML-KEM secret ‖ X25519 secret. TLS 1.3 only. The same X25519 key is
//! also offered as a plain `X25519` share, so a server without post-quantum
//! support answers that instead, with no extra round trip.

use std::sync::Arc;

use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Generate, Key,
    KeyExport, MlKem768,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, ProtocolVersion};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::dm::{CIPHERTEXT_LEN, PUBLIC_KEY_LEN};

const X25519_LEN: usize = 32;

/// The hybrid group, for a rustls `CryptoProvider::kx_groups` list.
pub static X25519_MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decapsulation = DecapsulationKey::<MlKem768>::generate();
        let mut x_bytes = Zeroizing::new([0u8; X25519_LEN]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *x_bytes);
        let x_secret = StaticSecret::from(*x_bytes);
        let x_public = PublicKey::from(&x_secret);
        let mut share = Vec::with_capacity(PUBLIC_KEY_LEN + X25519_LEN);
        share.extend_from_slice(decapsulation.encapsulation_key().to_bytes().as_slice());
        share.extend_from_slice(x_public.as_bytes());
        Ok(Box::new(Active {
            decapsulation,
            x_secret,
            share,
        }))
    }

    /// Server side: encapsulate to the client's ML-KEM key and answer with the
    /// ciphertext and our X25519 key.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if peer_pub_key.len() != PUBLIC_KEY_LEN + X25519_LEN {
            return Err(Error::General(
                "X25519MLKEM768 client share has the wrong size".into(),
            ));
        }
        let (ek, x_peer) = peer_pub_key.split_at(PUBLIC_KEY_LEN);
        let ek = Key::<EncapsulationKey<MlKem768>>::try_from(ek)
            .ok()
            .and_then(|k| EncapsulationKey::<MlKem768>::new(&k).ok())
            .ok_or_else(|| Error::General("bad ML-KEM encapsulation key".into()))?;
        let (ct, kem_secret) = ek.encapsulate();
        let mut x_bytes = Zeroizing::new([0u8; X25519_LEN]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *x_bytes);
        let x_secret = StaticSecret::from(*x_bytes);
        let x_shared = x25519_shared(&x_secret, x_peer)?;
        let mut pub_key = Vec::with_capacity(CIPHERTEXT_LEN + X25519_LEN);
        pub_key.extend_from_slice(ct.as_slice());
        pub_key.extend_from_slice(PublicKey::from(&x_secret).as_bytes());
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(kem_secret.as_slice());
        secret.extend_from_slice(&*x_shared);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct Active {
    decapsulation: DecapsulationKey<MlKem768>,
    x_secret: StaticSecret,
    /// ML-KEM encapsulation key ‖ X25519 public key.
    share: Vec<u8>,
}

fn x25519_shared(secret: &StaticSecret, peer: &[u8]) -> Result<Zeroizing<[u8; X25519_LEN]>, Error> {
    let peer: [u8; X25519_LEN] = peer
        .try_into()
        .map_err(|_| Error::General("X25519 share must be 32 bytes".into()))?;
    let shared = secret.diffie_hellman(&PublicKey::from(peer));
    if !shared.was_contributory() {
        return Err(Error::General("X25519 share is a low-order point".into()));
    }
    Ok(Zeroizing::new(*shared.as_bytes()))
}

impl ActiveKeyExchange for Active {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != CIPHERTEXT_LEN + X25519_LEN {
            return Err(Error::General(
                "X25519MLKEM768 server share has the wrong size".into(),
            ));
        }
        let (ct, x_peer) = peer_pub_key.split_at(CIPHERTEXT_LEN);
        let ct = Ciphertext::<MlKem768>::try_from(ct)
            .map_err(|_| Error::General("bad ML-KEM ciphertext".into()))?;
        let kem_secret = self.decapsulation.decapsulate(&ct);
        let x_secret = x25519_shared(&self.x_secret, x_peer)?;
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(kem_secret.as_slice());
        secret.extend_from_slice(&*x_secret);
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.share[PUBLIC_KEY_LEN..]))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let x_secret = x25519_shared(&self.x_secret, peer_pub_key)?;
        Ok(SharedSecret::from(&x_secret[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// The `*ring*` provider with `X25519MLKEM768` offered first, then X25519,
/// P-256 and P-384 (`*ring*` alone lists P-384 first, which costs a retry with
/// most servers).
///
/// `*ring*` has no ML-KEM, so rustls deprecated its default provider; blackhawk
/// pins `*ring*` because CMake-based `aws-lc-rs` breaks reproducible F-Droid
/// builds, and adds the post-quantum group here in pure Rust instead.
#[allow(deprecated)]
pub fn ring_provider_with_pq() -> CryptoProvider {
    use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![X25519_MLKEM768, X25519, SECP256R1, SECP384R1];
    provider
}

/// Convenience for `ClientConfig::builder_with_provider`.
pub fn arc_provider() -> Arc<CryptoProvider> {
    Arc::new(ring_provider_with_pq())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

    /// Handshake in memory; returns the group and how many flights it took.
    fn handshake(server_provider: CryptoProvider) -> (NamedGroup, u32) {
        let cert = rcgen::generate_simple_self_signed(vec!["lwd.test".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let client_cfg = ClientConfig::builder_with_provider(arc_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_cfg = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client_cfg),
            ServerName::try_from("lwd.test").unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();

        let mut round_trips = 0;
        while client.is_handshaking() || server.is_handshaking() {
            round_trips += 1;
            assert!(round_trips < 10, "handshake did not finish");
            let mut buf = Vec::new();
            client.write_tls(&mut buf).unwrap();
            server.read_tls(&mut buf.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut buf = Vec::new();
            server.write_tls(&mut buf).unwrap();
            client.read_tls(&mut buf.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        let group = client.negotiated_key_exchange_group().unwrap().name();
        assert_eq!(
            group,
            server.negotiated_key_exchange_group().unwrap().name()
        );
        (group, round_trips)
    }

    #[allow(deprecated)]
    fn classical(groups: Vec<&'static dyn SupportedKxGroup>) -> CryptoProvider {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = groups;
        provider
    }

    #[test]
    fn post_quantum_server_negotiates_the_hybrid() {
        assert_eq!(
            handshake(ring_provider_with_pq()),
            (NamedGroup::X25519MLKEM768, 2)
        );
    }

    /// A classical server whose best shared group is X25519 (nginx/OpenSSL list
    /// it first). The free X25519 share means no HelloRetryRequest.
    ///
    /// The stand-in server is rustls, which since 0.23.49 ranks P-384 above
    /// X25519 whatever order it is configured with, so it is given only groups
    /// of equal rank to keep X25519 as its choice.
    #[test]
    fn classical_server_falls_back_to_x25519_without_a_retry() {
        use rustls::crypto::ring::kx_group::{SECP256R1, X25519};
        let server = classical(vec![X25519, SECP256R1]);
        assert_eq!(handshake(server), (NamedGroup::X25519, 2));
    }

    /// Points of small order on Curve25519 (the libsodium blocklist): 0, 1,
    /// two points of order 8, and p-1, p, p+1. Any of them forces the X25519
    /// shared secret to zero, so a peer could fix the key.
    const LOW_ORDER_POINTS: [&str; 7] = [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];

    /// Each low-order point, and the same point with the ignored top bit set.
    fn low_order_points() -> Vec<[u8; X25519_LEN]> {
        let mut out = Vec::new();
        for hex in LOW_ORDER_POINTS {
            let mut p = [0u8; X25519_LEN];
            for (i, byte) in p.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
            }
            out.push(p);
            p[31] |= 0x80;
            out.push(p);
        }
        out
    }

    #[test]
    fn x25519_rejects_low_order_points() {
        let secret = StaticSecret::from([0x42u8; X25519_LEN]);
        for point in low_order_points() {
            assert!(
                x25519_shared(&secret, &point).is_err(),
                "low-order point {point:02x?} must be rejected"
            );
        }
        let peer = PublicKey::from(&StaticSecret::from([0x24u8; X25519_LEN]));
        assert!(x25519_shared(&secret, peer.as_bytes()).is_ok());
    }

    #[test]
    fn x25519_share_must_be_exactly_32_bytes() {
        let secret = StaticSecret::from([0x42u8; X25519_LEN]);
        for len in [0, 1, 31, 33, 64] {
            assert!(x25519_shared(&secret, &vec![9u8; len]).is_err(), "{len}");
        }
    }

    /// The client side refuses server shares that are truncated, padded, or
    /// carry a low-order X25519 half, both hybrid and classical fallback.
    #[test]
    fn client_rejects_malformed_or_low_order_server_shares() {
        let full = CIPHERTEXT_LEN + X25519_LEN;
        for len in [0, X25519_LEN, CIPHERTEXT_LEN, full - 1, full + 1, 2 * full] {
            let active = X25519_MLKEM768.start().unwrap();
            assert!(active.complete(&vec![0x42; len]).is_err(), "{len}");
        }
        for point in low_order_points() {
            let mut share = vec![0x42u8; CIPHERTEXT_LEN];
            share.extend_from_slice(&point);
            let active = X25519_MLKEM768.start().unwrap();
            assert!(active.complete(&share).is_err());

            let active = X25519_MLKEM768.start().unwrap();
            assert!(active.complete_hybrid_component(&point).is_err());
        }
        for len in [0, 31, 33] {
            let active = X25519_MLKEM768.start().unwrap();
            assert!(active.complete_hybrid_component(&vec![9u8; len]).is_err());
        }
    }

    /// The server side refuses client shares that are truncated, padded,
    /// carry an invalid ML-KEM key, or a low-order X25519 half.
    #[test]
    fn server_rejects_malformed_or_low_order_client_shares() {
        let client = X25519_MLKEM768.start().unwrap();
        let share = client.pub_key().to_vec();
        assert_eq!(share.len(), PUBLIC_KEY_LEN + X25519_LEN);
        assert!(X25519_MLKEM768.start_and_complete(&share).is_ok());

        for len in [0, X25519_LEN, PUBLIC_KEY_LEN, share.len() - 1] {
            assert!(
                X25519_MLKEM768.start_and_complete(&share[..len]).is_err(),
                "{len}"
            );
        }
        let mut padded = share.clone();
        padded.push(0);
        assert!(X25519_MLKEM768.start_and_complete(&padded).is_err());

        for point in low_order_points() {
            let mut bad = share[..PUBLIC_KEY_LEN].to_vec();
            bad.extend_from_slice(&point);
            assert!(X25519_MLKEM768.start_and_complete(&bad).is_err());
        }

        // Coefficients of 0xFFF exceed q = 3329: FIPS 203 §7.2 key check fails.
        let mut bad_kem = vec![0xFFu8; PUBLIC_KEY_LEN];
        bad_kem.extend_from_slice(&share[PUBLIC_KEY_LEN..]);
        assert!(X25519_MLKEM768.start_and_complete(&bad_kem).is_err());
    }

    /// A server that insists on P-384 still connects, after one retry.
    #[test]
    fn p384_first_server_still_connects() {
        use rustls::crypto::ring::kx_group::SECP384R1;
        assert_eq!(
            handshake(classical(vec![SECP384R1])),
            (NamedGroup::secp384r1, 3)
        );
    }
}
