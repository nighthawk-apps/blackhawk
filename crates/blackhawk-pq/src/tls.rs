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

    /// nginx/OpenSSL-style preference: X25519 first. The free X25519 share means
    /// no HelloRetryRequest.
    #[test]
    fn classical_server_falls_back_to_x25519_without_a_retry() {
        use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
        let server = classical(vec![X25519, SECP256R1, SECP384R1]);
        assert_eq!(handshake(server), (NamedGroup::X25519, 2));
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
