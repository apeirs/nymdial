//! Watch-only wallets from a descriptor, and one full sync of them.

use bdk_electrum::{electrum_client, BdkElectrumClient};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Amount, BlockHash, Network, PrivateKey};
use bdk_wallet::descriptor::Descriptor;
use bdk_wallet::miniscript::DescriptorPublicKey;
use bdk_wallet::{Balance, Wallet};

use crate::{Error, NymElectrum};

/// Does this text hold something that looks like a private key: an extended private key or a WIF key?
pub fn has_private_key(s: &str) -> bool {
    s.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| {
        let prefix = word.get(..4).unwrap_or("").to_ascii_lowercase();
        // xprv, tprv, and SLIP-132's yprv, zprv, uprv, vprv; also when cut short or mistyped further on.
        (prefix.ends_with("prv") && word.len() > 20) || PrivateKey::from_wif(word).is_ok()
    })
}

const PRIVATE: &str = "this descriptor holds a private key. nymdial-bdk only takes watch-only descriptors (xpub, tpub or \
     public keys). The key wasn't used or sent anywhere, but if you typed it into a shell, it is now in the shell's history";

fn check(descriptor: &str) -> Result<String, Error> {
    let d = descriptor.trim();
    if has_private_key(d) {
        return Err(Error::Input(PRIVATE.into()));
    }
    // The parser's own errors quote the input, so they aren't passed on: it could be a mistyped private key.
    match Descriptor::<DescriptorPublicKey>::parse_descriptor(&Secp256k1::new(), d) {
        Ok((_, keys)) if keys.is_empty() => Ok(d.into()),
        Ok(_) => Err(Error::Input(PRIVATE.into())),
        Err(_) => Err(Error::Input(
            "this descriptor doesn't parse. It should look like wpkh([fingerprint/84h/0h/0h]xpub.../<0;1>/*), with the \
             right checksum if it has one after '#'. (Not quoted here, in case there is a private key in it.)"
                .into(),
        )),
    }
}

/// A wallet that lives in memory, from a public descriptor. `change` is the change descriptor; leave it out if
/// `descriptor` has both paths (`<0;1>`) or there is no change path. Private keys are refused, and no error quotes
/// the descriptor.
pub fn watch_only(descriptor: &str, change: Option<&str>, network: Network) -> Result<Wallet, Error> {
    let main = check(descriptor)?;
    let two_paths = main.contains('<');
    let params = match change.map(check).transpose()? {
        Some(_) if two_paths => {
            return Err(Error::Input(
                "this descriptor has a change path already (<0;1>); leave out the change descriptor".into(),
            ))
        }
        Some(change) => Wallet::create(main, change),
        None if two_paths => Wallet::create_from_two_path_descriptor(main),
        None => Wallet::create_single(main),
    };
    params.network(network).create_wallet_no_persist().map_err(|_| {
        Error::Input(format!(
            "BDK can't make a {network} wallet from this descriptor. Check that its keys are for that network (xpub for \
             bitcoin, tpub for testnet4 and signet) and that it has at most two paths"
        ))
    })
}

/// Result of [`sync`].
#[derive(Debug, Clone)]
pub struct Synced {
    pub balance: Balance,
    pub height: u32,
    pub block: BlockHash,
    /// Transactions of the wallet, and the outputs it still has.
    pub transactions: usize,
    pub unspent: usize,
    /// Transactions the server listed that don't count: no valid proof for the block it named, or replaced.
    pub ignored: usize,
}

/// Scan all addresses of `wallet` from the start, each keychain until `gap` unused ones in a row, and update it.
///
/// The server isn't believed on who a transaction pays (its id is checked) or whether it is in a given block (the
/// Merkle proof is checked), but it is on which chain is the longest, and it can leave transactions out.
pub fn sync(
    client: &BdkElectrumClient<NymElectrum>,
    wallet: &mut Wallet,
    gap: usize,
) -> Result<Synced, electrum_client::Error> {
    let gap = gap.max(1);
    let update = client.full_scan(wallet.start_full_scan().build(), gap, gap.min(100), false).map_err(|e| match e {
        electrum_client::Error::Message(m) if m.contains("agreement block") => Error::BadAnswer(format!(
            "its chain doesn't have the first block of {}; is it a server for another network?",
            wallet.network()
        ))
        .into(),
        e => e,
    })?;
    let mut listed: Vec<_> = update.tx_update.txs.iter().map(|t| t.compute_txid()).collect();
    listed.sort_unstable();
    listed.dedup();
    wallet.apply_update(update).map_err(|e| Error::BadAnswer(format!("blocks that don't connect ({e})")))?;

    // Each transaction is checked for its amounts, but thousands of made-up ones together could still overflow the
    // sum in Wallet::balance, which panics.
    let unspent: Vec<_> = wallet.list_unspent().collect();
    let total = unspent.iter().try_fold(Amount::ZERO, |sum, o| sum.checked_add(o.txout.value));
    if !total.is_some_and(|t| t <= Amount::MAX_MONEY) {
        return Err(Error::BadAnswer("transactions worth more than 21 million BTC".into()).into());
    }
    let transactions = wallet.transactions().count();
    let tip = wallet.latest_checkpoint();
    let claimed = client.inner.claimed_tip();
    if (tip.height() as usize) < claimed {
        return Err(Error::BadAnswer(format!(
            "it says the chain has {claimed} blocks, but doesn't have the last ones"
        ))
        .into());
    }
    Ok(Synced {
        balance: wallet.balance(),
        height: tip.height(),
        block: tip.hash(),
        transactions,
        unspent: unspent.len(),
        ignored: listed.len().saturating_sub(transactions),
    })
}
