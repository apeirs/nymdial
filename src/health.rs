//! The exit health list: a small JSON file that says which exits worked when somebody last tried them all.
//!
//! `exit_health` (a binary in this repository) measures the exits once a day and writes the file; a GitHub Actions
//! job publishes it. A dialer can read it (`Config::health_url`, off by default) and leave out the exits listed as
//! failed, instead of finding each of them out by waiting for a timeout.
//!
//! The list is advice from one place on the internet, so [`HealthList`] only ever takes exits *away*: it can't add
//! one, reorder them, or touch the exits the user pinned. And if it calls more than half of the exits failed that a
//! dialer could choose from, the dialer ignores it. So a wrong or hostile list can't leave a dialer without exits. It can
//! about double the chance of any one exit being picked, or raise it further if the exits left have low scores.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::exits::Exit;

/// Version of the file format. A reader refuses any other.
pub const SCHEMA: u32 = 1;

/// Where this project publishes its list.
pub const DEFAULT_URL: &str = "https://apeirs.github.io/nymdial/exits.json";

/// A list, or a single result in it, older than this isn't used.
pub const MAX_AGE: Duration = Duration::from_secs(48 * 3600);

/// A list dated further ahead than this isn't used either: otherwise a wrong date would keep it valid for good.
pub const MAX_AHEAD: Duration = Duration::from_secs(3600);

/// Largest file that is read. The published one is well under this even if it held every exit-capable node.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;

/// Budget for fetching the list. It runs next to the nym-api request, and a dialer starts without it when it's late.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

// --- the file ---

/// The whole file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExitList {
    /// [`SCHEMA`].
    pub schema: u32,
    /// When the pass ended, UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub generated_at: OffsetDateTime,
    /// `exit_health` version that measured it.
    pub probe_version: String,
    pub run: Run,
    pub exits: Vec<Entry>,
}

/// How the pass went as a whole.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    /// False when the pass says more about the probe or its test servers than about the exits. Never published.
    pub valid: bool,
    /// Why it isn't valid.
    pub problems: Vec<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub seconds: f64,
    /// Exits in the directory when the pass started, and how many of them were probed.
    pub in_directory: usize,
    pub probed: usize,
    pub concurrency: usize,
}

/// One exit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub node_id: u32,
    /// The node's ed25519 identity key.
    pub identity: String,
    /// Nym address of its IP Packet Router. This is what a reader matches on.
    pub address: String,
    /// Self-declared country (ISO 3166 alpha-2), if the directory has one.
    pub country: Option<String>,
    /// nym-node release version.
    pub version: String,
    pub ips: Vec<IpAddr>,
    pub state: State,
    /// When this exit was measured, UTC. Older than the list for an exit that wasn't in the last pass.
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    /// The last time every step worked, UTC.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_good: Option<OffsetDateTime>,
    /// 1, or 2 when something failed the first time.
    pub attempts: u32,
    pub steps: Steps,
}

/// The verdict on an exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Every step worked.
    Ok,
    /// The tunnel and DNS work, but one of the two TLS ports doesn't. Readers keep these.
    Partial,
    /// No tunnel, no DNS, or neither TLS port. Readers skip these.
    Failed,
    /// Not measured: the probe's own side failed, or its client's topology didn't have the exit. Readers keep these.
    Unknown,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::Partial => "partial",
            State::Failed => "failed",
            State::Unknown => "unknown",
        }
    }
}

/// The four steps, in the order they run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Steps {
    /// A new mixnet client and the IPR handshake with this exit.
    pub handshake: Step,
    /// A DNS-over-HTTPS lookup through the exit.
    pub dns: Step,
    /// TCP and TLS to a host on port 443, certificate checked.
    pub tls_443: Step,
    /// TCP and TLS to a public Electrum server on port 50002, certificate checked.
    pub tls_50002: Step,
}

impl Steps {
    pub const NAMES: [&'static str; 4] = ["handshake", "dns", "tls_443", "tls_50002"];

    pub fn all(&self) -> [&Step; 4] {
        [&self.handshake, &self.dns, &self.tls_443, &self.tls_50002]
    }
}

/// One step on one exit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Step {
    pub result: StepResult,
    /// How long it took, whether it worked or not.
    pub seconds: Option<f64>,
    /// The resolver or host that answered.
    pub via: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepResult {
    Ok,
    Failed,
    /// An earlier step failed, so this one couldn't run.
    NotRun,
}

impl Step {
    pub fn not_run() -> Self {
        Self { result: StepResult::NotRun, seconds: None, via: None, error: None }
    }
    pub fn ok(took: Duration, via: Option<&str>) -> Self {
        Self { result: StepResult::Ok, seconds: Some(round(took)), via: via.map(String::from), error: None }
    }
    pub fn failed(took: Duration, error: &str) -> Self {
        Self { result: StepResult::Failed, seconds: Some(round(took)), via: None, error: Some(clean(error, 240)) }
    }
    pub fn is_ok(&self) -> bool {
        self.result == StepResult::Ok
    }
}

fn round(d: Duration) -> f64 {
    (d.as_secs_f64() * 100.0).round() / 100.0
}

/// Text from outside, made fit to store and print: no control characters or text-direction overrides, bounded length.
pub fn clean(s: &str, max: usize) -> String {
    let odd = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
    };
    let mut out: String = s.chars().take(max).map(|c| if odd(c) { '\u{fffd}' } else { c }).collect();
    if s.chars().nth(max).is_some() {
        out.push('…');
    }
    out
}

/// Whether an IPR address is a whole Nym address on the node with this identity key.
pub fn address_ok(address: &str, identity: &str) -> bool {
    address.parse::<nym_smolmix::Recipient>().is_ok_and(|r| r.gateway().to_base58_string() == identity)
}

impl ExitList {
    /// Check a file against the rules a published one has to keep. Returns every fault found.
    pub fn faults(&self) -> Vec<String> {
        let mut f = vec![];
        if self.schema != SCHEMA {
            f.push(format!("schema {} instead of {SCHEMA}", self.schema));
        }
        if self.run.started_at > self.generated_at {
            f.push("the pass ended before it started".into());
        }
        if self.run.probed > self.run.in_directory {
            f.push(format!("{} exits probed of {} in the directory", self.run.probed, self.run.in_directory));
        }
        if self.run.valid != self.run.problems.is_empty() {
            f.push("`valid` and `problems` disagree".into());
        }
        let fresh = self.exits.iter().filter(|e| e.checked_at >= self.run.started_at).count();
        if fresh != self.run.probed {
            f.push(format!("{fresh} results from this pass, but `probed` says {}", self.run.probed));
        }
        let mut addresses = HashSet::new();
        for e in &self.exits {
            let mut bad = |what: &str| f.push(format!("node {}: {what}", e.node_id));
            if !addresses.insert(&e.address) {
                bad("listed twice");
            }
            if !address_ok(&e.address, &e.identity) {
                bad("the address doesn't parse, or isn't on this node");
            }
            if e.country.as_ref().is_some_and(|c| c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase())) {
                bad("the country isn't two capital letters");
            }
            if e.checked_at > self.generated_at || e.last_good.is_some_and(|t| t > e.checked_at) {
                bad("dates out of order");
            }
            if !(1..=2).contains(&e.attempts) {
                bad("not one or two attempts");
            }
            let all_ok = e.steps.all().iter().all(|s| s.is_ok());
            if (e.state == State::Ok) != all_ok {
                bad("the state doesn't match the steps");
            }
            if e.state == State::Ok && e.last_good != Some(e.checked_at) {
                bad("ok now, but `last_good` is another time");
            }
            for (name, s) in Steps::NAMES.iter().zip(e.steps.all()) {
                let whole = match s.result {
                    StepResult::Ok => s.seconds.is_some() && s.error.is_none(),
                    StepResult::Failed => s.seconds.is_some() && s.error.is_some(),
                    StepResult::NotRun => s.seconds.is_none(),
                };
                if !whole || s.seconds.is_some_and(|x| !x.is_finite() || x < 0.0) {
                    bad(&format!("step {name} is incomplete"));
                }
            }
        }
        f
    }
}

// --- the reader's side ---

/// What a dialer keeps of the file: which exits failed, and when that was measured. It reads only the fields it needs,
/// so a later file with more in it still works.
#[derive(Debug, Clone, PartialEq)]
pub struct HealthList {
    generated_at: OffsetDateTime,
    listed: usize,
    failed: HashMap<String, OffsetDateTime>,
}

#[derive(Deserialize)]
struct Head {
    schema: u32,
}
#[derive(Deserialize)]
struct Lean {
    #[serde(with = "time::serde::rfc3339")]
    generated_at: OffsetDateTime,
    run: LeanRun,
    exits: Vec<LeanEntry>,
}
#[derive(Deserialize)]
struct LeanRun {
    valid: bool,
}
#[derive(Deserialize)]
struct LeanEntry {
    address: String,
    state: String,
    #[serde(with = "time::serde::rfc3339")]
    checked_at: OffsetDateTime,
}

/// Where the file isn't what it should be, without repeating any of its text (this ends up in a terminal).
fn json_error(e: serde_json::Error) -> String {
    format!("not a list this version can read ({:?} error at line {}, column {})", e.classify(), e.line(), e.column())
}

impl HealthList {
    /// Read a file. Refuses one that is too large, has another schema version, or marks itself as invalid.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BYTES {
            return Err(format!("larger than {MAX_BYTES} bytes"));
        }
        let head: Head = serde_json::from_slice(bytes).map_err(json_error)?;
        if head.schema != SCHEMA {
            return Err(format!("schema version {}, and this nymdial reads version {SCHEMA}", head.schema));
        }
        let l: Lean = serde_json::from_slice(bytes).map_err(json_error)?;
        if !l.run.valid {
            return Err("it says its own measurement is invalid".into());
        }
        Ok(Self {
            generated_at: l.generated_at,
            listed: l.exits.len(),
            failed: l.exits.into_iter().filter(|e| e.state == "failed").map(|e| (e.address, e.checked_at)).collect(),
        })
    }

    /// Read the list from an `https://` URL or a local file.
    pub async fn load(from: &str) -> Result<Self, String> {
        let bytes = if from.starts_with("https://") {
            tokio::time::timeout(FETCH_TIMEOUT, fetch(from))
                .await
                .map_err(|_| format!("no complete answer within {FETCH_TIMEOUT:?}"))??
        } else if from.contains("://") {
            return Err("only https:// URLs and local files work".into());
        } else {
            read_file(from)?
        };
        Self::parse(&bytes)
    }

    /// Leave out the exits listed as failed, keeping the order of the rest. If the list can't be used now, `exits`
    /// comes back whole with the reason: the list is too old, or it calls more than half of `exits` failed. The second
    /// rule also means that this never returns an empty list for a non-empty one.
    pub fn apply(&self, exits: Vec<Exit>, now: OffsetDateTime) -> (Vec<Exit>, Result<usize, String>) {
        if let Err(e) = in_date(self.generated_at, now) {
            return (exits, Err(e));
        }
        let failed = |e: &Exit| self.failed.get(&e.ipr_address).is_some_and(|at| in_date(*at, now).is_ok());
        let n = exits.iter().filter(|e| failed(e)).count();
        if n * 2 > exits.len() {
            let why = format!("it lists {n} of the {} exits to choose from as failed, more than half", exits.len());
            return (exits, Err(why));
        }
        (exits.into_iter().filter(|e| !failed(e)).collect(), Ok(n))
    }

    /// How many exits the list has, whatever their state.
    pub fn listed(&self) -> usize {
        self.listed
    }

    pub fn generated_at(&self) -> OffsetDateTime {
        self.generated_at
    }
}

fn in_date(at: OffsetDateTime, now: OffsetDateTime) -> Result<(), String> {
    let age = now - at;
    if age > MAX_AGE {
        // The date, not the age: "48 hours old, and the limit is 48" helps nobody.
        let at = at.to_offset(time::UtcOffset::UTC);
        let (date, time) = (at.date(), at.time());
        let limit = MAX_AGE.as_secs() / 3600;
        return Err(format!(
            "it is from {date} {:02}:{:02} UTC, more than {limit} hours ago",
            time.hour(),
            time.minute()
        ));
    }
    if -age > MAX_AHEAD {
        return Err("it is dated in the future (is this computer's clock right?)".into());
    }
    Ok(())
}

async fn fetch(url: &str) -> Result<Vec<u8>, String> {
    let client = reqwest::Client::builder()
        .https_only(true) // redirects too
        .user_agent(concat!("nymdial/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > MAX_BYTES {
            return Err(format!("larger than {MAX_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn read_file(path: &str) -> Result<Vec<u8>, String> {
    if !std::fs::metadata(path).map_err(|e| e.to_string())?.is_file() {
        return Err("not a regular file".into());
    }
    let mut body = Vec::new();
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    file.take(MAX_BYTES as u64 + 1).read_to_end(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-26 12:00 UTC);

    fn exit(id: u32) -> Exit {
        Exit {
            node_id: id,
            identity: format!("id{id}"),
            ipr_address: format!("c{id}.e{id}@id{id}"),
            performance: 0.9,
            version: "1.46.0".into(),
            country: None,
            ips: vec![],
        }
    }

    /// A list with these (exit, state) results, `age_h` hours old.
    fn list(age_h: i64, states: &[(u32, &str)]) -> String {
        list_at(age_h, &states.iter().map(|(i, s)| (*i, *s, age_h)).collect::<Vec<_>>())
    }

    /// The same, with an age for each result.
    fn list_at(age_h: i64, states: &[(u32, &str, i64)]) -> String {
        let date =
            |h: i64| (NOW - time::Duration::hours(h)).format(&time::format_description::well_known::Rfc3339).unwrap();
        let exits: Vec<_> = states
            .iter()
            .map(|(i, s, h)| serde_json::json!({"node_id": i, "address": exit(*i).ipr_address, "state": s, "checked_at": date(*h)}))
            .collect();
        serde_json::json!({"schema": 1, "generated_at": date(age_h), "run": {"valid": true}, "exits": exits})
            .to_string()
    }

    fn apply(json: &str, ids: &[u32]) -> (Vec<u32>, Result<usize, String>) {
        let l = HealthList::parse(json.as_bytes()).unwrap();
        let (left, r) = l.apply(ids.iter().map(|i| exit(*i)).collect(), NOW);
        (left.iter().map(|e| e.node_id).collect(), r)
    }

    #[test]
    fn skips_failed_exits_and_only_those() {
        let l = list(3, &[(1, "ok"), (2, "failed"), (3, "partial"), (4, "unknown"), (5, "a-state-from-the-future")]);
        // 6 isn't in the list: that says nothing about it, so it stays. The order stays too.
        assert_eq!(apply(&l, &[6, 5, 4, 3, 2, 1]), (vec![6, 5, 4, 3, 1], Ok(1)));
        // a listed failure that isn't in our directory changes nothing
        assert_eq!(apply(&l, &[1, 3]), (vec![1, 3], Ok(0)));
    }

    #[test]
    fn an_exit_that_changed_its_address_is_not_skipped() {
        let l = HealthList::parse(list(1, &[(2, "failed")]).as_bytes()).unwrap();
        let mut moved = exit(2);
        moved.ipr_address = "new.key@id2".into();
        assert_eq!(l.apply(vec![exit(1), moved.clone()], NOW).0, vec![exit(1), moved]);
    }

    #[test]
    fn ignores_an_old_list_and_one_from_the_future() {
        let f = [(1, "failed")];
        assert_eq!(apply(&list(48, &f), &[1, 2, 3]), (vec![2, 3], Ok(1)));
        let (left, r) = apply(&list(49, &f), &[1, 2, 3]);
        assert_eq!(left, vec![1, 2, 3]);
        assert_eq!(r.unwrap_err(), "it is from 2026-12-24 11:00 UTC, more than 48 hours ago");
        assert_eq!(apply(&list(-1, &f), &[1, 2, 3]).0, vec![2, 3]); // a clock that is a little off
        let (left, r) = apply(&list(-2, &f), &[1, 2, 3]);
        assert_eq!(left, vec![1, 2, 3]);
        assert!(r.unwrap_err().contains("future"));
    }

    #[test]
    fn ignores_an_old_result_in_a_fresh_list() {
        let l = list_at(1, &[(1, "failed", 1), (2, "failed", 47), (3, "failed", 49)]);
        assert_eq!(apply(&l, &[1, 2, 3, 4, 5]), (vec![3, 4, 5], Ok(2)));
    }

    #[test]
    fn never_takes_more_than_half_and_never_everything() {
        let all: Vec<(u32, &str)> = (1..=10).map(|i| (i, "failed")).collect();
        let ids: Vec<u32> = (1..=10).collect();
        let (left, r) = apply(&list(1, &all), &ids);
        assert_eq!(left, ids);
        assert!(r.unwrap_err().contains("10 of the 10"));
        assert_eq!(apply(&list(1, &all[..5]), &ids), (vec![6, 7, 8, 9, 10], Ok(5)));
        let (left, r) = apply(&list(1, &all[..6]), &ids);
        assert_eq!(left, ids);
        assert!(r.is_err());
        // whatever the mix, something is left to dial
        for n in 1..=10usize {
            for failed in 0..=n {
                let (left, _) = apply(&list(1, &all[..failed]), &ids[..n]);
                assert!(left.len() * 2 >= n, "{n} exits, {failed} failed: {left:?}");
            }
        }
        assert_eq!(apply(&list(1, &all), &[]), (vec![], Ok(0)));
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        let good = list(1, &[(1, "failed")]);
        assert!(HealthList::parse(good.as_bytes()).is_ok());
        let v2 = good.replace("\"schema\":1", "\"schema\":2");
        assert!(HealthList::parse(v2.as_bytes()).unwrap_err().contains("schema version 2"));
        // an unknown version is named as such even when the rest looks different
        assert!(HealthList::parse(b"{\"schema\":7,\"nodes\":{}}").unwrap_err().contains("schema version 7"));
        assert!(HealthList::parse(good.replace("\"valid\":true", "\"valid\":false").as_bytes())
            .unwrap_err()
            .contains("invalid"));
        for broken in
            ["", "[]", "null", "<!doctype html><title>404</title>", "{}", "{\"schema\":1}", &good[..good.len() - 5]]
        {
            assert!(HealthList::parse(broken.as_bytes()).is_err(), "{broken}");
        }
        let mut big = good.clone().into_bytes();
        big.resize(MAX_BYTES + 1, b' ');
        assert!(HealthList::parse(&big).unwrap_err().contains("larger"));
        big.truncate(MAX_BYTES);
        assert!(HealthList::parse(&big).is_ok());
    }

    #[test]
    fn a_parse_error_does_not_repeat_the_file() {
        let e = HealthList::parse(
            b"{\"schema\":1,\"generated_at\":\"\\u001b[31mowned\",\"run\":{\"valid\":true},\"exits\":[]}",
        )
        .unwrap_err();
        assert!(!e.contains("owned") && !e.contains('\u{1b}'), "{e}");
    }

    #[tokio::test]
    async fn loads_a_file_and_refuses_other_sources() {
        let dir = std::env::temp_dir().join(format!("nymdial-health-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("exits.json");
        std::fs::write(&p, list(1, &[(1, "failed")])).unwrap();
        assert_eq!(HealthList::load(p.to_str().unwrap()).await.unwrap().failed.len(), 1);
        std::fs::write(&p, vec![b' '; MAX_BYTES + 100]).unwrap();
        assert!(HealthList::load(p.to_str().unwrap()).await.unwrap_err().contains("larger"));
        assert!(HealthList::load(dir.to_str().unwrap()).await.unwrap_err().contains("regular file"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(HealthList::load(p.to_str().unwrap()).await.is_err());
        assert!(HealthList::load("http://example.org/exits.json").await.unwrap_err().contains("https"));
        assert!(HealthList::load("file:///etc/hostname").await.is_err());
    }

    #[test]
    fn cleans_outside_text() {
        assert_eq!(clean("plain text, 1.2 s", 100), "plain text, 1.2 s");
        assert_eq!(clean("a\u{1b}[31m\nb\u{202e}c", 100), "a\u{fffd}[31m\u{fffd}b\u{fffd}c");
        assert_eq!(clean("abcdef", 3), "abc…");
    }
}
