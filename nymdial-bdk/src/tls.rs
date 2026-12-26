//! Which certificate to accept. In every mode the handshake signature is checked, so a server has to hold the
//! private key of the certificate it shows: a copied certificate alone gets nobody past a pin.

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use bdk_wallet::bitcoin::hashes::{sha256, Hash};
use der::{Reader, SliceReader, Tag};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::{
    verify_tls12_signature, verify_tls13_signature, verify_tls13_signature_with_raw_key, CryptoProvider,
};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, PeerMisbehaved, RootCertStore, SignatureScheme};

use crate::{Error, PinStore};

/// SHA-256 of a certificate in DER form: what `openssl x509 -noout -fingerprint -sha256` prints.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn of(cert_der: &[u8]) -> Self {
        Self(sha256::Hash::hash(cert_der).to_byte_array())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            write!(f, "{}{b:02X}", if i == 0 { "" } else { ":" })?;
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Fingerprint {
    type Err = Error;

    /// 64 hex digits, with or without colons, upper or lower case, optionally after `sha256:`.
    fn from_str(s: &str) -> Result<Self, Error> {
        let bad = || Error::Input("a certificate fingerprint is 64 hex digits (SHA-256), colons allowed".into());
        let s = s.trim();
        let s = match s.get(..7) {
            Some(p) if p.eq_ignore_ascii_case("sha256:") => &s[7..],
            _ => s,
        };
        let hex: Vec<u8> = s.bytes().filter(|b| *b != b':').collect();
        if hex.len() != 64 {
            return Err(bad());
        }
        let mut out = [0u8; 32];
        for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
            let digit = |b: u8| (b as char).to_digit(16).ok_or_else(bad);
            *o = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
        }
        Ok(Self(out))
    }
}

/// How to decide that a server is the right one.
#[derive(Debug, Clone)]
pub enum Trust {
    /// The certificate must be valid for the host name under the Mozilla root CAs (webpki-roots).
    PublicCa,
    /// The certificate must be exactly this one. Its name, dates and issuer don't matter then.
    Pin(Fingerprint),
    /// Accept whatever certificate comes first, store its fingerprint, and accept only that one from then on.
    /// The first connection is not protected against an exit, or anyone behind it, posing as the server.
    FirstUse(PinStore),
}

/// Accept `trust` for one server. Lives as long as the client, so a first-use pin holds for reconnects too.
pub(crate) struct TlsPolicy {
    server: String,
    trust: Trust,
    public_ca: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
    /// The pin in force, and the certificate of the last good handshake.
    pinned: Mutex<Option<Fingerprint>>,
    seen: Mutex<Option<Fingerprint>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl TlsPolicy {
    pub(crate) fn new(server: String, trust: Trust) -> Result<Self, Error> {
        #[allow(deprecated)] // ring, like nymdial: rustls 0.23.48+ deprecates it for lacking post-quantum key exchange
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let public_ca = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| Error::Tls { server: server.clone(), reason: e.to_string() })?;
        let pinned = match &trust {
            Trust::PublicCa => None,
            Trust::Pin(p) => Some(*p),
            Trust::FirstUse(store) => store.get(&server)?,
        };
        Ok(Self { server, trust, public_ca, provider, pinned: Mutex::new(pinned), seen: Mutex::new(None) })
    }

    /// A rustls config for one connection. Sessions aren't resumed: resumption skips the certificate check, and a
    /// ticket would let the server link connections that come from different exits.
    pub(crate) fn config(self: &Arc<Self>) -> Result<(ClientConfig, Arc<Verdict>), Error> {
        let verdict = Arc::new(Verdict { policy: self.clone(), approved: Mutex::new(None), refused: Mutex::new(None) });
        let mut cfg = ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls { server: self.server.clone(), reason: e.to_string() })?
            .dangerous()
            .with_custom_certificate_verifier(verdict.clone())
            .with_no_client_auth();
        cfg.resumption = Resumption::disabled();
        Ok((cfg, verdict))
    }

    /// The handshake is done and the server proved it holds the key: remember the certificate.
    pub(crate) fn accept(&self, cert_der: &[u8]) -> Result<(), Error> {
        let fp = Fingerprint::of(cert_der);
        let mut pinned = lock(&self.pinned);
        match (*pinned, &self.trust) {
            // Another first handshake can have finished while this one was under way.
            (Some(p), _) if p != fp => return Err(self.changed(p, fp)),
            (None, Trust::FirstUse(store)) => {
                store.add(&self.server, fp)?;
                tracing::warn!("first connection to {}: certificate {fp} trusted and stored", self.server);
                *pinned = Some(fp);
            }
            _ => {}
        }
        *lock(&self.seen) = Some(fp);
        Ok(())
    }

    fn changed(&self, pinned: Fingerprint, received: Fingerprint) -> Error {
        let store = match &self.trust {
            Trust::FirstUse(s) => Some(s.path().to_path_buf()),
            _ => None,
        };
        Error::CertificateChanged { server: self.server.clone(), pinned, received, store }
    }

    pub(crate) fn seen(&self) -> Option<Fingerprint> {
        *lock(&self.seen)
    }
}

/// The certificate check of one connection. rustls flattens errors to text on the way out, so the reason for a
/// refusal is kept here.
pub(crate) struct Verdict {
    policy: Arc<TlsPolicy>,
    /// The certificate that passed `verify_server_cert`.
    approved: Mutex<Option<Fingerprint>>,
    refused: Mutex<Option<Error>>,
}

impl Verdict {
    pub(crate) fn refusal(&self) -> Option<Error> {
        lock(&self.refused).take()
    }

    /// The public key to check the handshake signature with, when rustls's own check can't be used: it refuses every
    /// X.509 v1 certificate, and many Electrum servers have one. `None` means use rustls's check.
    ///
    /// Only for the certificate that just matched the pin, or that first use is about to pin. The pin covers all of
    /// it, the key included, so nothing is lost by not looking at the rest. Never with the public CAs.
    fn pinned_v1_key(
        &self,
        cert: &CertificateDer<'_>,
    ) -> Result<Option<SubjectPublicKeyInfoDer<'static>>, rustls::Error> {
        if let Trust::PublicCa = self.policy.trust {
            return Ok(None);
        }
        if *lock(&self.approved) != Some(Fingerprint::of(cert)) {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(v1_key(cert).map(|k| SubjectPublicKeyInfoDer::from(k.to_vec())))
    }
}

impl fmt::Debug for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Verdict({}, {:?})", self.policy.server, self.policy.trust)
    }
}

impl ServerCertVerifier for Verdict {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let p = &self.policy;
        let received = Fingerprint::of(end_entity);
        if let Trust::PublicCa = p.trust {
            let checked = p.public_ca.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);
            return checked.inspect_err(|e| {
                let reason = e.to_string();
                *lock(&self.refused) = Some(Error::NotTrusted { server: p.server.clone(), reason, received });
            });
        }
        match *lock(&p.pinned) {
            Some(pinned) if pinned != received => {
                *lock(&self.refused) = Some(p.changed(pinned, received));
                Err(CertificateError::ApplicationVerificationFailure.into())
            }
            // The pinned one, or first use (no pin yet).
            _ => {
                *lock(&self.approved) = Some(received);
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.policy.provider.signature_verification_algorithms;
        let Some(key) = self.pinned_v1_key(cert)? else {
            return verify_tls12_signature(message, cert, dss, algs);
        };
        // What rustls does for a certificate, which it doesn't offer for a bare key in TLS 1.2: only the schemes we
        // offered, and only the algorithms that belong to the scheme and fit the key's type.
        let (_, fitting) = algs
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == dss.scheme)
            .ok_or(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)?;
        let key = webpki::RawPublicKeyEntity::try_from(&key).map_err(|_| CertificateError::BadEncoding)?;
        if fitting.iter().any(|alg| key.verify_signature(*alg, message, dss.signature()).is_ok()) {
            Ok(HandshakeSignatureValid::assertion())
        } else {
            Err(CertificateError::BadSignature.into())
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.policy.provider.signature_verification_algorithms;
        match self.pinned_v1_key(cert)? {
            Some(key) => verify_tls13_signature_with_raw_key(message, &key, dss, algs),
            None => verify_tls13_signature(message, cert, dss, algs),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.policy.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// The SubjectPublicKeyInfo of an X.509 v1 certificate. `None` for any other version, and for anything that isn't
/// exactly the DER of one.
pub(crate) fn v1_key(cert: &[u8]) -> Option<&[u8]> {
    let mut whole = SliceReader::new(cert).ok()?;
    // `sequence` fails if anything is left over inside, `finish` if anything follows.
    let key = whole.sequence(|c| {
        let key = c.sequence(|tbs| {
            // Serial number, signature algorithm, issuer, validity, subject. Later versions start with a [0] instead.
            for tag in [Tag::Integer, Tag::Sequence, Tag::Sequence, Tag::Sequence, Tag::Sequence] {
                tbs.peek_tag()?.assert_eq(tag)?;
                tbs.tlv_bytes()?;
            }
            tbs.peek_tag()?.assert_eq(Tag::Sequence)?;
            tbs.tlv_bytes()
        })?;
        for tag in [Tag::Sequence, Tag::BitString] {
            c.peek_tag()?.assert_eq(tag)?;
            c.tlv_bytes()?;
        }
        Ok(key)
    });
    whole.finish(key.ok()?).ok()
}
