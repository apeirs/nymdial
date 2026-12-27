//! `nymdial-bdk sync`: a watch-only descriptor's balance, asked from an Electrum server through the Nym mixnet.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bdk_electrum::BdkElectrumClient;
use bdk_wallet::bitcoin::Network;
use clap::{Args, Parser, Subcommand, ValueEnum};
use nymdial::{Config, Dialer, ExitInfo};
use nymdial_bdk::{
    has_private_key, sync, watch_only, Error, Fingerprint, Limits, NymElectrum, PinStore, Server, Synced, Trust,
};

#[derive(Parser)]
#[command(name = "nymdial-bdk", version, about = "BDK wallets over Electrum through the Nym mixnet")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sync a watch-only descriptor and print its balance, the block height and the mixnet exit used.
    Sync(Box<Sync>),
}

#[derive(Clone, Copy, ValueEnum)]
enum Net {
    Bitcoin,
    Testnet4,
    Signet,
}

impl From<Net> for Network {
    fn from(n: Net) -> Self {
        match n {
            Net::Bitcoin => Network::Bitcoin,
            Net::Testnet4 => Network::Testnet4,
            Net::Signet => Network::Signet,
        }
    }
}

#[derive(Args)]
struct Sync {
    /// Public descriptor, for example 'wpkh(xpub.../<0;1>/*)'. Descriptors with private keys are refused.
    #[arg(long, required_unless_present = "descriptor_file", conflicts_with = "descriptor_file")]
    descriptor: Option<String>,
    /// Read the descriptor from this file instead ('-' is standard input), so it stays out of the shell's history.
    #[arg(long, value_name = "FILE")]
    descriptor_file: Option<PathBuf>,
    /// Descriptor of the change addresses, if --descriptor doesn't cover them with <0;1>.
    #[arg(long, value_name = "DESCRIPTOR")]
    change_descriptor: Option<String>,
    /// Electrum server as HOST:PORT. TLS only.
    #[arg(long)]
    server: Server,
    #[arg(long, value_enum, default_value_t = Net::Bitcoin)]
    network: Net,
    /// Accept exactly the certificate with this SHA-256 fingerprint, for self-signed servers.
    #[arg(long, value_name = "SHA256")]
    pin: Option<Fingerprint>,
    /// Trust on first use: accept the certificate seen now, store it in --pin-store, refuse any other from then on.
    #[arg(long, conflicts_with = "pin")]
    tofu: bool,
    /// Where --tofu stores the certificates [default: nymdial-bdk/pins.json in the user's config directory].
    #[arg(long, value_name = "FILE", requires = "tofu")]
    pin_store: Option<PathBuf>,
    /// Stop after this many unused addresses in a row.
    #[arg(long, default_value_t = 20)]
    gap: usize,
    /// Seconds for one answer from the server.
    #[arg(long, default_value_t = Limits::default().call.as_secs(), value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,
    /// Seconds for everything together, starting the mixnet client included.
    #[arg(long, default_value_t = 1800, value_parser = clap::value_parser!(u64).range(1..=86400))]
    max_time: u64,
    /// Try this exit first (node id or IPR address); repeat for more.
    #[arg(long = "exit")]
    exits: Vec<String>,
    /// Use only the --exit exits.
    #[arg(long)]
    pinned_only: bool,
    /// Only exits in this country (ISO alpha-2); repeat for more.
    #[arg(long = "country")]
    countries: Vec<String>,
    /// Print one JSON object instead of text.
    #[arg(long)]
    json: bool,
    /// Show what nymdial does (-v) and more (-vv). RUST_LOG overrides it.
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn default_store() -> Option<PathBuf> {
    let var = |k| std::env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute());
    Some(var("XDG_CONFIG_HOME").or_else(|| Some(var("HOME")?.join(".config")))?.join("nymdial-bdk/pins.json"))
}

fn trust(a: &Sync) -> Result<Trust, String> {
    Ok(match a.pin {
        Some(p) => Trust::Pin(p),
        None if a.tofu => {
            let path = a.pin_store.clone().or_else(default_store);
            Trust::FirstUse(PinStore::new(path.ok_or("no home directory to keep the pins in; give a --pin-store")?))
        }
        None => Trust::PublicCa,
    })
}

struct Done {
    synced: Synced,
    certificate: Option<Fingerprint>,
    connections: usize,
}

/// Everything that blocks: connect to the server, scan, count.
fn blocking(a: &Sync, dialer: Arc<Dialer>, mut wallet: bdk_wallet::Wallet, deadline: Instant) -> Result<Done, String> {
    let limits = Limits { call: Duration::from_secs(a.timeout), ..Limits::default() };
    let rt = tokio::runtime::Handle::current();
    let electrum =
        NymElectrum::connect(dialer, rt, a.server.clone(), trust(a)?, limits).map_err(|e| printable(&e.to_string()))?;
    electrum.set_deadline(Some(deadline));
    let client = BdkElectrumClient::new(electrum);
    let synced = sync(&client, &mut wallet, a.gap).map_err(|e| match Error::find(&e) {
        Some(e) => printable(&e.to_string()),
        None => printable(&format!("{}: {e}", a.server)),
    })?;
    Ok(Done { synced, certificate: client.inner.certificate(), connections: client.inner.connections() })
}

/// Server text goes to a terminal: no control characters, and not megabytes of it.
fn printable(s: &str) -> String {
    let mut out: String = s.chars().take(1500).map(|c| if c.is_control() && c != '\n' { ' ' } else { c }).collect();
    if s.chars().nth(1500).is_some() {
        out.push_str(" [cut]");
    }
    out
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn exit_text(e: &ExitInfo) -> String {
    let mut out = e.exit.label();
    if e.exit.country.is_none() && e.exit.node_id != 0 {
        out.push_str(" (country not declared)");
    }
    for ip in &e.exit.ips {
        out.push_str(&format!(", {ip}"));
    }
    out
}

async fn run(a: Sync) -> Result<(), String> {
    let start = Instant::now();
    let max = Duration::from_secs(a.max_time);
    let descriptor = match (&a.descriptor, &a.descriptor_file) {
        (Some(d), _) => d.clone(),
        (None, Some(f)) if f.as_os_str() == "-" => {
            std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?
        }
        (None, Some(f)) => std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?,
        (None, None) => return Err("give a --descriptor".into()),
    };
    // All input is checked before anything goes on the network.
    let wallet =
        watch_only(&descriptor, a.change_descriptor.as_deref(), a.network.into()).map_err(|e| e.to_string())?;
    if let Trust::FirstUse(store) = trust(&a)? {
        store.get(&a.server.to_string()).map_err(|e| e.to_string())?;
    }

    let mut cfg = Config { exits: a.exits.clone(), pinned_only: a.pinned_only, ..Config::default() };
    cfg.selection.countries = a.countries.clone();
    let out_of_time = || format!("not done after {} s (--max-time)", a.max_time);
    eprintln!("starting the mixnet client ...");
    let dialer = tokio::select! {
        r = tokio::time::timeout(max, Dialer::start(cfg)) => Arc::new(r.map_err(|_| out_of_time())?.map_err(|e| e.to_string())?),
        _ = stop_signal() => return Err("stopped".into()),
    };
    let first = dialer.exit();
    let tunnel = start.elapsed();
    if let Some(e) = &first {
        eprintln!("exit {}, up after {:.1} s; syncing with {} ...", exit_text(e), tunnel.as_secs_f64(), a.server);
    }

    let a = Arc::new(a);
    let work = {
        let (a, dialer) = (a.clone(), dialer.clone());
        tokio::task::spawn_blocking(move || blocking(&a, dialer, wallet, start + max))
    };
    let result = tokio::select! {
        r = tokio::time::timeout((start + max).saturating_duration_since(Instant::now()), work) => match r {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("the sync crashed on what the server sent; nothing was changed".into()),
            Err(_) => Err(format!("not done after {} s (--max-time)", a.max_time)),
        },
        _ = stop_signal() => Err("stopped".into()),
    };
    let last = dialer.exit();
    let _ = tokio::time::timeout(Duration::from_secs(10), dialer.shutdown()).await;
    let done = result?;
    print_result(&a, &done, first.as_ref(), last.as_ref(), tunnel, start.elapsed());
    Ok(())
}

fn print_result(
    a: &Sync,
    d: &Done,
    first: Option<&ExitInfo>,
    last: Option<&ExitInfo>,
    tunnel: Duration,
    all: Duration,
) {
    let (s, b) = (&d.synced, &d.synced.balance);
    let moved = match (first, last) {
        (Some(f), Some(l)) if f.generation != l.generation => Some(f),
        _ => None,
    };
    let how = if a.pin.is_some() {
        "pinned"
    } else if a.tofu {
        "stored on first use"
    } else {
        "valid under the public CAs"
    };
    let cert = d.certificate.map(|c| c.to_string()).unwrap_or_default();
    if a.json {
        let exit = |e: &ExitInfo| serde_json::json!({ "node_id": e.exit.node_id, "country": e.exit.country, "ips": e.exit.ips });
        let out = serde_json::json!({
            "balance_sat": b.total().to_sat(),
            "confirmed_sat": b.confirmed.to_sat(),
            "immature_sat": b.immature.to_sat(),
            "unconfirmed_sat": (b.trusted_pending + b.untrusted_pending).to_sat(),
            "transactions": s.transactions, "unspent": s.unspent, "ignored_transactions": s.ignored,
            "height": s.height, "block": s.block.to_string(),
            "network": Network::from(a.network).to_string(),
            "server": a.server.to_string(), "certificate_sha256": cert, "certificate_trust": how,
            "exit": last.map(exit), "first_exit": moved.map(exit), "connections": d.connections,
            "tunnel_seconds": tunnel.as_secs_f64(), "seconds": all.as_secs_f64(),
        });
        println!("{out}");
        return;
    }
    println!("balance       {} sat ({:.8} BTC)", b.total().to_sat(), b.total().to_btc());
    println!(
        "              confirmed {}, unconfirmed {}, immature {}",
        b.confirmed.to_sat(),
        (b.trusted_pending + b.untrusted_pending).to_sat(),
        b.immature.to_sat()
    );
    println!("transactions  {} (unspent outputs: {})", s.transactions, s.unspent);
    if s.ignored > 0 {
        println!(
            "              {} more listed by the server were left out: replaced, or without a valid proof",
            s.ignored
        );
    }
    println!("height        {} on {}", s.height, Network::from(a.network));
    println!("server        {}, certificate {how}", a.server);
    println!("              sha256 {cert}");
    println!("exit          {}", last.map(exit_text).unwrap_or_else(|| "none".into()));
    if let Some(f) = moved {
        println!("              started on {}; that tunnel stopped working or was left", exit_text(f));
    }
    println!(
        "time          {:.1} s ({:.1} s of it to start the mixnet client), {} connection{} to the server",
        all.as_secs_f64(),
        tunnel.as_secs_f64(),
        d.connections,
        if d.connections == 1 { "" } else { "s" }
    );
}

fn main() -> ExitCode {
    // Before clap sees the arguments, because its error messages quote them.
    if std::env::args_os().any(|a| has_private_key(&a.to_string_lossy())) {
        eprintln!(
            "nymdial-bdk: there is a private key in the arguments. This tool only takes watch-only descriptors (xpub, \
             tpub or public keys). The key wasn't used or sent anywhere, but it may now be in your shell's history"
        );
        return ExitCode::from(2);
    }
    let Cmd::Sync(a) = Cli::parse().cmd;
    let level = match a.verbose {
        0 => "error,nymdial_bdk=warn",
        1 => "error,nymdial_bdk=info,nymdial=info",
        _ => "warn,nymdial_bdk=debug,nymdial=debug",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| level.into());
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("nymdial-bdk: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = rt.block_on(run(*a));
    // A blocked call can't be cancelled, only left behind.
    rt.shutdown_timeout(Duration::from_secs(2));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nymdial-bdk: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_budget_leaves_room_for_every_retry() {
        let Cmd::Sync(a) =
            Cli::parse_from(["nymdial-bdk", "sync", "--descriptor", "x", "--server", "a.test:50002"]).cmd;
        let l = Limits::default();
        assert_eq!(Duration::from_secs(a.timeout), l.call);
        assert!(Duration::from_secs(a.max_time) > (l.connect + l.call) * (l.retries as u32 + 1));
    }
}
