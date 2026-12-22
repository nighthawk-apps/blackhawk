/// Return the `*ring*`-backed rustls [`CryptoProvider`].
///
/// `rustls` 0.23.48 deprecated `ring::default_provider` because `*ring*` does not
/// implement post-quantum ML-KEM; `blackhawk` deliberately pins `*ring*` for
/// mobile / F-Droid reproducible builds where CMake-based `aws-lc-rs` is avoided.
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

#[derive(Debug)]
pub(super) struct PinnedVerifier {
    /// Current pin first, then previous pins accepted during cert rotation.
    pub(super) pinned_sha256: Vec<[u8; 32]>,
}

/// RFC 6125 §6.4.3 single-label wildcard: `*.lightwalletd.com` matches
/// `testnet.lightwalletd.com`, but not nested labels or the bare registrable domain.
pub(super) fn dns_name_matches(pattern: &str, host: &str) -> bool {
    if pattern.eq_ignore_ascii_case(host) {
        return true;
    }
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    if suffix.is_empty() || suffix.contains('*') {
        return false;
    }
    let Some((label, rest)) = host.split_once('.') else {
        return false;
    };
    !label.is_empty() && !label.contains('.') && rest.eq_ignore_ascii_case(suffix)
}

pub(super) fn cert_hostname_matches(
    cert: &x509_parser::certificate::X509Certificate<'_>,
    host: &str,
) -> bool {
    use x509_parser::extensions::GeneralName;
    match cert.subject_alternative_name() {
        Ok(Some(san)) => {
            // Whenever any SAN extension is present (even IP-only or without
            // DNSName entries), match strictly against its DNSName entries and
            // never fall back to Subject CN.
            return san.value.general_names.iter().any(
                |name| matches!(name, GeneralName::DNSName(dns) if dns_name_matches(dns, host)),
            );
        }
        Ok(None) => {}
        Err(_) => return false,
    }
    cert.subject().iter_common_name().any(|cn| {
        cn.as_str()
            .map(|s| dns_name_matches(s, host))
            .unwrap_or(false)
    })
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(end_entity.as_ref());
        let hash = hasher.finalize();
        if !self.pinned_sha256.iter().any(|pin| hash.as_slice() == pin) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
        }

        // Pin matched — also enforce validity window + hostname (SAN/CN).
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let now_secs = now.as_secs() as i64;
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if now_secs < not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > not_after {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        match server_name {
            rustls::pki_types::ServerName::DnsName(d) => {
                if !cert_hostname_matches(&cert, d.as_ref()) {
                    return Err(rustls::Error::InvalidCertificate(
                        rustls::CertificateError::NotValidForName,
                    ));
                }
            }
            rustls::pki_types::ServerName::IpAddress(_) => {
                // Leaf certificate SHA-256 pin and validity window already verified above.
            }
            _ => {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName,
                ));
            }
        }

        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring_crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring_crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        ring_crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
