//! Needs the network and the live mixnet, so it only runs when asked:
//! `cargo test --release -p nymdial-bdk --test live -- --ignored --nocapture`

use std::sync::Arc;
use std::time::Instant;

use bdk_wallet::bitcoin::Network;
use nymdial_bdk::bdk_electrum::BdkElectrumClient;
use nymdial_bdk::{bdk_wallet, sync, watch_only, Limits, NymElectrum, Server, Trust};

/// The tunnel dies under an open connection; the sync has to get a new tunnel and finish.
#[test]
#[ignore = "uses the live mixnet"]
fn a_dead_tunnel_is_replaced() {
    // The key that was paid for block 9 and sent the first bitcoin payment, in block 170. Six transactions, 18 BTC left.
    let d = "pk(0411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3)";
    let mut wallet = watch_only(d, None, Network::Bitcoin).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dialer = Arc::new(rt.block_on(nymdial::Dialer::start(nymdial::Config::default())).unwrap());
    let server = Server::parse("electrum.blockstream.info:50002").unwrap();
    let electrum =
        NymElectrum::connect(dialer.clone(), rt.handle().clone(), server, Trust::PublicCa, Limits::default()).unwrap();
    let before = dialer.exit().unwrap();
    rt.block_on(dialer.drop_tunnel_for_test());

    let start = Instant::now();
    let client = BdkElectrumClient::new(electrum);
    let s = sync(&client, &mut wallet, 20).unwrap();
    let after = dialer.exit().unwrap();
    println!(
        "{} -> {}, {} connections, {:.1} s, {} sat, height {}",
        before.exit.label(),
        after.exit.label(),
        client.inner.connections(),
        start.elapsed().as_secs_f64(),
        s.balance.total().to_sat(),
        s.height
    );
    assert!(client.inner.connections() >= 2 && after.generation > before.generation);
    assert!(s.balance.total().to_sat() >= 1_800_000_000);
    rt.block_on(dialer.shutdown());
}
