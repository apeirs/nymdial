use std::path::PathBuf;
use std::time::Duration;

use bdk_electrum::electrum_client;

use crate::Fingerprint;

/// What can go wrong between a wallet and its Electrum server. Inside an [`electrum_client::Error`] (which is what
/// BDK returns) it sits in the `IOError` variant; [`Error::find`] gets it back out.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The mixnet, the exit or the way to the server failed.
    #[error("no connection to {server} through the mixnet: {reason}")]
    Connect { server: String, reason: String },

    /// The server isn't reachable by this crate at all, whatever the exit (bad name, IPv6 only, no exit matches).
    #[error("can't reach {server}: {reason}")]
    Unreachable { server: String, reason: String },

    /// The TLS handshake broke off for a reason other than trust.
    #[error("TLS handshake with {server} failed: {reason}")]
    Tls { server: String, reason: String },

    /// The certificate isn't the pinned one.
    #[error(
        "CERTIFICATE CHANGED for {server}: the server showed a certificate that isn't the pinned one, so nothing was \
         sent to it.\n  pinned:   {pinned}{}\n  received: {received}\nEither the operator replaced the certificate, or \
         the exit or someone behind it is answering in the server's place. Ask the operator for the current \
         fingerprint before you change the pin.",
        .store.as_ref().map(|p| format!(" (stored in {})", p.display())).unwrap_or_default()
    )]
    CertificateChanged { server: String, pinned: Fingerprint, received: Fingerprint, store: Option<PathBuf> },

    /// Public CA checking refused the certificate.
    #[error(
        "the certificate of {server} isn't valid under the public CAs ({reason}).\n  received: {received}\nMany \
         Electrum servers are self-signed. If this is one, get the fingerprint from its operator and pass it as a pin; \
         the one above is only what was seen through this exit."
    )]
    NotTrusted { server: String, reason: String, received: Fingerprint },

    /// The pin store can't be read or written.
    #[error("pin store {}: {reason}", .path.display())]
    PinStore { path: PathBuf, reason: String },

    /// A call or a connection attempt ran out of time.
    #[error("{what} took longer than {after:?}")]
    Timeout { what: &'static str, after: Duration },

    /// The budget for the whole sync ran out.
    #[error("the time budget for the whole sync ran out")]
    OutOfTime,

    /// The server's answer breaks the protocol or a size limit.
    #[error("bad answer from the server: {0}")]
    BadAnswer(String),

    /// Bad input from the caller. Never quotes a descriptor.
    #[error("{0}")]
    Input(String),
}

impl Error {
    /// The nymdial-bdk error inside an error that BDK or electrum-client returned, if there is one.
    pub fn find(e: &electrum_client::Error) -> Option<&Error> {
        let io = match e {
            electrum_client::Error::IOError(io) => io,
            electrum_client::Error::SharedIOError(io) => io,
            _ => return None,
        };
        io.get_ref()?.downcast_ref()
    }

    /// Would the same call have a chance on a new connection?
    pub(crate) fn worth_retrying(&self) -> bool {
        matches!(self, Error::Connect { .. } | Error::Tls { .. } | Error::Timeout { .. })
    }

    pub(crate) fn io(self) -> std::io::Error {
        let kind = match self {
            Error::Timeout { .. } | Error::OutOfTime => std::io::ErrorKind::TimedOut,
            Error::BadAnswer(_) => std::io::ErrorKind::InvalidData,
            _ => std::io::ErrorKind::Other,
        };
        std::io::Error::new(kind, self)
    }
}

impl From<Error> for electrum_client::Error {
    fn from(e: Error) -> Self {
        electrum_client::Error::IOError(e.io())
    }
}
