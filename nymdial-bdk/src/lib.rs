//! # nymdial-bdk
//!
//! An Electrum backend for [BDK](https://bitcoindevkit.org) wallets that reaches the server through the
//! [Nym mixnet](https://nym.com), on top of [`nymdial`]. [`NymElectrum`] implements
//! [`electrum_client::ElectrumApi`], so [`bdk_electrum::BdkElectrumClient`] works on it unchanged.
//!
//! - TLS on every connection: checked against the public CAs, against a pinned SHA-256 certificate fingerprint, or
//!   trust on first use with a stored pin ([`Trust`]).
//! - A timeout on every call, and a new connection (on a new exit if need be) when one dies ([`Limits`]).
//! - No clearnet path to the server: the only way this crate opens a connection is [`nymdial::Dialer`].
//!
//! ```no_run
//! use std::sync::Arc;
//! use bdk_electrum::BdkElectrumClient;
//! use nymdial_bdk::{Limits, NymElectrum, Server, Trust};
//!
//! # fn demo(wallet: &mut bdk_wallet::Wallet) -> Result<(), Box<dyn std::error::Error>> {
//! // The mixnet client runs on this runtime; BDK's calls stay blocking. It needs a worker thread of its own.
//! let rt = tokio::runtime::Runtime::new()?;
//! let dialer = Arc::new(rt.block_on(nymdial::Dialer::start(nymdial::Config::default()))?);
//!
//! let server = Server::parse("electrum.blockstream.info:50002")?;
//! let electrum = NymElectrum::connect(dialer.clone(), rt.handle().clone(), server, Trust::PublicCa, Limits::default())?;
//! let client = BdkElectrumClient::new(electrum);
//!
//! let update = client.full_scan(wallet.start_full_scan().build(), 20, 20, false)?;
//! wallet.apply_update(update)?;
//! println!("{} via {}", wallet.balance(), dialer.exit().unwrap().exit.label());
//! rt.block_on(dialer.shutdown());
//! # Ok(()) }
//! ```

mod client;
mod error;
mod pins;
mod stream;
mod tls;
mod wallet;

#[cfg(test)]
mod tests;

pub use bdk_electrum::{self, electrum_client};
pub use bdk_wallet;
pub use client::{Limits, NymElectrum, Server};
pub use error::Error;
pub use pins::PinStore;
pub use tls::{Fingerprint, Trust};
pub use wallet::{has_private_key, sync, watch_only, Synced};
