//! exit_health: try every IP Packet Router exit once and write down which ones work.
//!
//! For each exit: a new mixnet client and the IPR handshake, a DNS lookup through the exit, then TLS to one host on
//! port 443 and to one on port 50002. An exit where something failed gets one more try with a new client, which also
//! means another random entry gateway. Exits that failed, but not in the previous list, are tried again at the end. A few exits at a time: these are other people's nodes on a live network.
//!
//! Output: `exits.json` (format in `nymdial::health`) and a page made from it.

mod page;
mod probe;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use nymdial::exits::{self, Exit};
use nymdial::health::{self, Entry, ExitList, Run, State};
use rand::seq::SliceRandom;
use time::OffsetDateTime;

/// Results of exits that weren't in the directory during this pass stay in the file this long.
const KEEP: time::Duration = time::Duration::days(7);

/// Exit status for a pass that ran, but whose result must not be published.
const INVALID: u8 = 3;

#[derive(Parser)]
#[command(name = "exit_health", version, about = "Try every Nym IPR exit once and write exits.json and a page")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Probe the exits. Status 0: valid. Status 3: the pass isn't valid; exits.json is written, the page isn't.
    Probe {
        /// Directory to write to (created if missing).
        #[arg(long)]
        out: PathBuf,
        /// The exits.json published last, to carry over last-good dates and results of exits not in this pass. Exits that
        /// failed now but not there are tried a second time.
        #[arg(long)]
        previous: Option<PathBuf>,
        /// Exits probed at the same time.
        #[arg(long, default_value_t = 6, value_parser = clap::value_parser!(u8).range(1..=8))]
        concurrency: u8,
        /// Probe only this many, picked at random (for a test).
        #[arg(long)]
        limit: Option<usize>,
        /// Probe only this node id; repeat for more (for a test).
        #[arg(long = "exit")]
        exits: Vec<u32>,
        #[arg(long, default_value = exits::DEFAULT_NYM_API)]
        nym_api: String,
    },
    /// Check an exits.json.
    Validate { file: PathBuf },
    /// Make the page from an exits.json.
    Page {
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

fn read(path: &Path) -> Result<ExitList, String> {
    let at = |e: String| format!("{}: {e}", path.display());
    let bytes = std::fs::read(path).map_err(|e| at(e.to_string()))?;
    health::HealthList::parse(&bytes).map_err(at)?; // what a dialer would say to it
    serde_json::from_slice(&bytes).map_err(|e| at(e.to_string()))
}

fn write(dir: &Path, name: &str, text: &str) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let path = dir.join(name);
    std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn write_page(dir: &Path, list: &ExitList) -> Result<(), String> {
    write(dir, "index.html", &page::render(list))?;
    write(dir, "style.css", page::STYLE)?;
    write(dir, "app.js", page::SCRIPT)
}

/// Bring in what the previous file knows: the last-good date of exits that didn't fully work now, and whole results of
/// exits that weren't in this pass, for [`KEEP`].
fn carry_over(now: &mut Vec<Entry>, previous: Vec<Entry>, at: OffsetDateTime) {
    for old in previous {
        match now.iter_mut().find(|e| e.address == old.address) {
            Some(e) => e.last_good = e.last_good.max(old.last_good.filter(|t| *t <= e.checked_at)),
            None if at - old.checked_at <= KEEP && old.checked_at <= at => now.push(old),
            None => {}
        }
    }
}

/// The exits that can go into the file. An operator writes its node's address itself, and one that isn't an address must
/// not stop the whole pass.
fn usable(mut exits: Vec<Exit>) -> Vec<Exit> {
    exits.retain(|e| {
        let ok = health::address_ok(&e.ipr_address, &e.identity);
        if !ok {
            eprintln!("node {} left out: its IPR address isn't a Nym address on that node", e.node_id);
        }
        ok
    });
    exits
}

/// Whether this pass says failed and the previous list doesn't.
fn newly_failed(address: &str, now: &[Entry], previous: &[Entry]) -> bool {
    let failed = |l: &[Entry]| l.iter().any(|e| e.address == address && e.state == State::Failed);
    failed(now) && !failed(previous)
}

struct Pass {
    out: PathBuf,
    previous: Option<PathBuf>,
    concurrency: usize,
    limit: Option<usize>,
    only: Vec<u32>,
    nym_api: String,
}

async fn run(p: Pass) -> Result<bool, String> {
    let previous = match &p.previous {
        Some(path) => match read(path) {
            Ok(l) => l.exits,
            Err(e) => {
                eprintln!("previous list not used, last-good dates start again: {e}");
                vec![]
            }
        },
        None => vec![],
    };
    let exits = exits::fetch_all_iprs(&p.nym_api, Duration::from_secs(60)).await.map_err(|e| e.to_string())?;
    let mut exits = usable(exits);
    let in_directory = exits.len();
    if !p.only.is_empty() {
        exits.retain(|e| p.only.contains(&e.node_id));
    }
    exits.shuffle(&mut rand::thread_rng());
    exits.truncate(p.limit.unwrap_or(usize::MAX));
    eprintln!("{in_directory} IPR exits in the directory, probing {}, {} at a time", exits.len(), p.concurrency);

    let started_at = now();
    let t = Instant::now();
    let mut entries = probe::all(exits.clone(), p.concurrency).await;
    // An outage on our side looks the same as a dead exit. So exits that weren't failed before are tried again now, at
    // another time than the first, before the page calls them failed.
    if probe::problems(&entries).is_empty() {
        let again: Vec<_> = exits.into_iter().filter(|x| newly_failed(&x.ipr_address, &entries, &previous)).collect();
        if !again.is_empty() {
            eprintln!("trying {} newly failed exits again", again.len());
            for e in probe::all(again, p.concurrency).await {
                if let Some(old) = entries.iter_mut().find(|o| o.address == e.address) {
                    *old = e;
                }
            }
        }
    }
    let probed = entries.len();
    let problems = probe::problems(&entries);
    let generated_at = now();
    let count = |s: State| entries.iter().filter(|e| e.state == s).count();
    eprintln!(
        "{probed} exits in {:.0} s: {} ok, {} partial, {} failed, {} unknown",
        t.elapsed().as_secs_f64(),
        count(State::Ok),
        count(State::Partial),
        count(State::Failed),
        count(State::Unknown),
    );
    carry_over(&mut entries, previous, generated_at);
    entries.sort_by_key(|e| e.node_id);
    let list = ExitList {
        schema: health::SCHEMA,
        generated_at,
        probe_version: env!("CARGO_PKG_VERSION").into(),
        run: Run {
            valid: problems.is_empty(),
            problems,
            started_at,
            seconds: t.elapsed().as_secs_f64().round(),
            in_directory,
            probed,
            concurrency: p.concurrency,
        },
        exits: entries,
    };
    write(&p.out, "exits.json", &(serde_json::to_string_pretty(&list).map_err(|e| e.to_string())? + "\n"))?;
    let faults = list.faults();
    if !faults.is_empty() {
        return Err(format!("the list breaks its own rules: {}", faults.join("; ")));
    }
    for why in &list.run.problems {
        eprintln!("not valid: {why}");
    }
    if list.run.valid {
        write_page(&p.out, &list)?;
    }
    Ok(list.run.valid)
}

/// Now, in whole seconds.
fn now() -> OffsetDateTime {
    let t = OffsetDateTime::now_utc();
    t.replace_nanosecond(0).unwrap_or(t)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "error".into());
    tracing_subscriber::fmt().with_env_filter(filter).with_ansi(false).with_writer(std::io::stderr).init();
    let done = match cli.cmd {
        Cmd::Probe { out, previous, concurrency, limit, exits, nym_api } => {
            run(Pass { out, previous, concurrency: concurrency.into(), limit, only: exits, nym_api }).await
        }
        Cmd::Validate { file } => read(&file).and_then(|l| match l.faults() {
            f if f.is_empty() => {
                println!("{}: {} exits, measured {}, no faults", file.display(), l.exits.len(), l.generated_at);
                Ok(true)
            }
            f => Err(format!("{}: {}", file.display(), f.join("; "))),
        }),
        Cmd::Page { file, out } => read(&file).and_then(|l| write_page(&out, &l)).map(|_| true),
    };
    // Late mixnet clients may still be shutting down in the background; nothing here waits for them.
    match done {
        Ok(true) => std::process::exit(0),
        Ok(false) => std::process::exit(INVALID.into()),
        Err(e) => {
            eprintln!("exit_health: {e}");
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nymdial::health::{Step, Steps};
    use time::macros::datetime;

    fn entry(address: &str, state: State, checked_at: OffsetDateTime, last_good: Option<OffsetDateTime>) -> Entry {
        Entry {
            node_id: 1,
            identity: "id".into(),
            address: address.into(),
            country: None,
            version: "1.46.0".into(),
            ips: vec![],
            state,
            checked_at,
            last_good,
            attempts: 1,
            steps: Steps {
                handshake: Step::not_run(),
                dns: Step::not_run(),
                tls_443: Step::not_run(),
                tls_50002: Step::not_run(),
            },
        }
    }

    #[test]
    fn newly_failed_is_failed_now_and_not_before() {
        let t = datetime!(2026-12-26 04:00 UTC);
        let now = vec![
            entry("a", State::Failed, t, None),
            entry("b", State::Failed, t, None),
            entry("c", State::Failed, t, None),
            entry("ok", State::Ok, t, Some(t)),
            entry("partial", State::Partial, t, None),
            entry("unknown", State::Unknown, t, None),
        ];
        let before = vec![entry("a", State::Failed, t, None), entry("b", State::Ok, t, Some(t))];
        let again = |previous: &[Entry]| -> Vec<String> {
            now.iter().map(|e| e.address.clone()).filter(|a| newly_failed(a, &now, previous)).collect()
        };
        assert_eq!(again(&before), ["b", "c"]);
        assert_eq!(again(&[]), ["a", "b", "c"]); // the first pass ever
    }

    /// What an operator writes about its own node can't make a list that breaks the rules or is too large to read.
    #[test]
    fn no_operator_can_stop_the_publishing() {
        let skimmed = include_str!("../../../tests/fixtures/skimmed-exits.json");
        let mut described: serde_json::Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/described.json")).unwrap();
        for n in described["data"].as_array_mut().unwrap() {
            let id = n["node_id"].as_u64();
            let d = &mut n["description"];
            if id == Some(2871) {
                let gateway = d["ip_packet_router"]["address"].as_str().unwrap().split('@').nth(1).unwrap().to_string();
                d["ip_packet_router"]["address"] = format!("not.an-address@{gateway}").into();
            } else if id == Some(3287) {
                d["host_information"]["ip_address"] = vec!["2001:db8:1111:2222:3333:4444:5555:6666"; 200_000].into();
                d["auxiliary_details"]["location"] = "x".repeat(1_000_000).into();
                d["build_information"]["build_version"] = format!("1.99.0-{}", "\u{1b}".repeat(1_000_000)).into();
            }
        }
        let exits = exits::parse_all_iprs(skimmed, &described.to_string()).unwrap();
        assert_eq!(exits.iter().map(|e| e.node_id).collect::<Vec<_>>(), [2871, 3287, 2716]);
        let exits = usable(exits);
        assert_eq!(exits.iter().map(|e| e.node_id).collect::<Vec<_>>(), [3287, 2716]);

        let started_at = now();
        let entries: Vec<_> = exits.into_iter().map(|e| probe::entry(e, Err("a test".into()), 2)).collect();
        assert_eq!(entries[0].ips.len(), 8);
        let list = ExitList {
            schema: health::SCHEMA,
            generated_at: now(),
            probe_version: "0".into(),
            run: Run {
                valid: true,
                problems: vec![],
                started_at,
                seconds: 1.0,
                in_directory: 2,
                probed: 2,
                concurrency: 1,
            },
            exits: entries,
        };
        assert_eq!(list.faults(), Vec::<String>::new());
        let json = serde_json::to_string_pretty(&list).unwrap();
        assert!(json.len() < 5_000, "{} bytes", json.len());
        health::HealthList::parse(json.as_bytes()).unwrap();
    }

    #[test]
    fn carries_over_last_good_dates_and_absent_exits() {
        let today = datetime!(2026-12-26 04:00 UTC);
        let yesterday = datetime!(2026-12-25 04:00 UTC);
        let long_ago = datetime!(2026-12-18 04:00 UTC);
        let mut now = vec![
            entry("failed-now", State::Failed, today, None),
            entry("ok-now", State::Ok, today, Some(today)),
            entry("new", State::Failed, today, None),
        ];
        let previous = vec![
            entry("failed-now", State::Ok, yesterday, Some(yesterday)),
            entry("ok-now", State::Ok, yesterday, Some(yesterday)),
            entry("absent", State::Failed, yesterday, Some(long_ago)),
            entry("absent-for-long", State::Ok, long_ago, Some(long_ago)),
            entry("from-the-future", State::Ok, today + time::Duration::days(1), None),
        ];
        carry_over(&mut now, previous, today);
        let got: Vec<_> = now.iter().map(|e| (e.address.as_str(), e.state, e.checked_at, e.last_good)).collect();
        assert_eq!(
            got,
            vec![
                ("failed-now", State::Failed, today, Some(yesterday)),
                ("ok-now", State::Ok, today, Some(today)),
                ("new", State::Failed, today, None),
                ("absent", State::Failed, yesterday, Some(long_ago)),
            ]
        );
    }
}
