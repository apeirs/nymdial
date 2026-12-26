//! Measuring one exit, and all of them.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nym_smolmix::{Recipient, SmolmixError, Tunnel};
use nymdial::dns::{self, DohClient, LookupError};
use nymdial::exits::Exit;
use nymdial::health::{clean, Entry, State, Step, StepResult, Steps};
use nymdial::tls;

/// Two hosts per port: when the first doesn't answer, the second decides whether it is the exit's fault. All four have
/// a certificate from a public CA, so an exit can't answer in their place.
const HOSTS_443: [&str; 2] = ["cloudflare.com", "github.com"];
const HOSTS_50002: [&str; 2] = ["electrum.blockstream.info", "electrum.acinq.co"];

/// Budgets. The handshake includes starting a mixnet client; DNS and TLS are per resolver and per host.
const HANDSHAKE: Duration = Duration::from_secs(40);
const DNS: Duration = Duration::from_secs(12);
const TLS: Duration = Duration::from_secs(15);
/// The most one exit can take, both tries together.
const EXIT: Duration = Duration::from_secs(150);

/// A pass with fewer exits than this, or a step that works on less than this share of them, isn't valid.
const MIN_EXITS: usize = 20;
const MIN_PASS: f64 = 0.5;
/// The most IP addresses of one node to copy. Operators write that list themselves, without a limit.
const MAX_IPS: usize = 8;

/// What one try gave. The error is why nothing was learned about the exit: our own client didn't start, or the exit
/// isn't in its topology any more.
pub type Try = Result<Steps, String>;

/// Time left for a step: its budget, or less if the exit's own deadline comes first.
fn budget(step: Duration, deadline: Instant) -> Duration {
    step.min(deadline.saturating_duration_since(Instant::now()))
}

/// Clients leave gateways below this directory performance out of their topology, so none can reach the exit
/// (`minimum_gateway_performance` in nym's client config).
const MIN_PERFORMANCE: f64 = 0.5;

/// Whether the network itself keeps clients away from this exit. For any other exit "cannot route" says something about
/// the topology this client happened to get.
fn below_minimum(exit: &Exit, e: &SmolmixError) -> bool {
    exit.performance < MIN_PERFORMANCE && matches!(e, SmolmixError::NymSdk(nym_sdk::Error::UnroutableRecipient { .. }))
}

/// Only these errors come from the exit. Everything else happened between us and our entry gateway or the nym-api.
fn exits_fault(e: &SmolmixError) -> bool {
    use nym_sdk::Error::*;
    matches!(
        e,
        SmolmixError::NymSdk(
            IPRConnectResponseTimeout
                | IPRClientStreamClosed
                | UnexpectedResponseType(_)
                | ConnectDenied(_)
                | IPRMessageVersionCheckFailed(_)
        )
    )
}

/// TCP and TLS to the first of `hosts` that answers.
async fn tls_step(
    tunnel: &Tunnel,
    doh: &DohClient,
    cache: &dns::Cache,
    hosts: [&str; 2],
    port: u16,
    end: Instant,
) -> Step {
    let t = Instant::now();
    let mut errors = vec![];
    for host in hosts {
        let addr = match cache.get(host, Instant::now()) {
            Some(ips) => Ok(ips[0]),
            None => lookup(tunnel, doh, cache, host, end).await.map(|(ip, _)| ip),
        };
        let ip = match addr {
            Ok(ip) => ip,
            Err(e) => {
                errors.push(format!("{host}: DNS: {e}"));
                continue;
            }
        };
        // Timed per host, without the lookup: the DNS step has that.
        let t = Instant::now();
        let limit = budget(TLS, end);
        let dial = async {
            let tcp =
                tunnel.tcp_connect(SocketAddr::new(IpAddr::V4(ip), port)).await.map_err(|e| format!("TCP: {e}"))?;
            let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
            tls::connector(&[]).connect(name, tcp).await.map_err(|e| format!("TLS: {e}"))
        };
        match tokio::time::timeout(limit, dial).await {
            Ok(Ok(_)) => return Step::ok(t.elapsed(), Some(host)),
            Ok(Err(e)) => errors.push(format!("{host}: {e}")),
            Err(_) => errors.push(format!("{host}: no TLS session within {limit:.0?}")),
        }
    }
    Step::failed(t.elapsed(), &errors.join("; "))
}

async fn lookup(
    tunnel: &Tunnel,
    doh: &DohClient,
    cache: &dns::Cache,
    host: &str,
    end: Instant,
) -> Result<(Ipv4Addr, String), String> {
    // Two resolvers, each with its own budget inside the client.
    let limit = budget(DNS * 2 + Duration::from_secs(1), end);
    match tokio::time::timeout(limit, doh.resolve(tunnel, host, 0)).await {
        Ok(Ok((ips, ttl, by))) => {
            let ip = ips[0];
            cache.put(host, ips, ttl, Instant::now());
            Ok((ip, by))
        }
        Ok(Err(LookupError::Retry(e) | LookupError::Bad(e))) => Err(e),
        Ok(Err(e)) => Err(format!("{e:?}")),
        Err(_) => Err(format!("no answer within {limit:.0?}")),
    }
}

/// One try on a new mixnet client. Leaves out the TLS steps that worked in `before`.
async fn attempt(exit: &Exit, cache: &dns::Cache, before: Option<&Steps>, end: Instant) -> Try {
    let mut s = Steps {
        handshake: Step::not_run(),
        dns: Step::not_run(),
        tls_443: Step::not_run(),
        tls_50002: Step::not_run(),
    };
    let ipr: Recipient = match exit.ipr_address.parse() {
        Ok(r) => r,
        Err(e) => {
            s.handshake = Step::failed(Duration::ZERO, &format!("the directory's address doesn't parse: {e}"));
            return Ok(s);
        }
    };
    let t = Instant::now();
    let limit = budget(HANDSHAKE, end);
    // Not cancelled when it runs late: a mixnet client dropped half-way can leave tasks behind (see rotate.rs).
    let mut up = tokio::spawn(Tunnel::new_with_ipr(ipr));
    let tunnel = match tokio::time::timeout(limit, &mut up).await {
        Ok(Ok(Ok(tunnel))) => tunnel,
        Ok(Ok(Err(e))) if exits_fault(&e) => {
            s.handshake = Step::failed(t.elapsed(), &e.to_string());
            return Ok(s);
        }
        Ok(Ok(Err(e))) if below_minimum(exit, &e) => {
            let why =
                format!("directory performance {:.0} %: clients don't route below 50 %", exit.performance * 100.0);
            s.handshake = Step::failed(t.elapsed(), &why);
            return Ok(s);
        }
        Ok(Ok(Err(e))) => return Err(e.to_string()),
        Ok(Err(e)) => return Err(format!("task failed: {e}")),
        Err(_) => {
            tokio::spawn(async move {
                if let Ok(Ok(late)) = up.await {
                    late.shutdown().await;
                }
            });
            s.handshake = Step::failed(t.elapsed(), &format!("no answer to the IPR handshake within {limit:.0?}"));
            return Ok(s);
        }
    };
    s.handshake = Step::ok(t.elapsed(), None);

    let doh = DohClient::new(dns::default_servers(), DNS);
    let t = Instant::now();
    match lookup(&tunnel, &doh, cache, HOSTS_443[0], end).await {
        Ok((_, by)) => {
            s.dns = Step::ok(t.elapsed(), Some(&by));
            if !before.is_some_and(|b| b.tls_443.is_ok()) {
                s.tls_443 = tls_step(&tunnel, &doh, cache, HOSTS_443, 443, end).await;
            }
            if !before.is_some_and(|b| b.tls_50002.is_ok()) {
                s.tls_50002 = tls_step(&tunnel, &doh, cache, HOSTS_50002, 50002, end).await;
            }
        }
        Err(e) => s.dns = Step::failed(t.elapsed(), &e),
    }
    let _ = tokio::time::timeout(Duration::from_secs(10), tunnel.shutdown()).await;
    Ok(s)
}

/// A step counts as working if it worked in either try. Otherwise the later result stands, if there is one.
fn merge(a: Steps, b: Steps) -> Steps {
    let pick = |a: Step, b: Step| if a.is_ok() || b.result == StepResult::NotRun { a } else { b };
    Steps {
        handshake: pick(a.handshake, b.handshake),
        dns: pick(a.dns, b.dns),
        tls_443: pick(a.tls_443, b.tls_443),
        tls_50002: pick(a.tls_50002, b.tls_50002),
    }
}

fn state(s: &Steps) -> State {
    match (s.handshake.is_ok() && s.dns.is_ok(), s.tls_443.is_ok(), s.tls_50002.is_ok()) {
        (true, true, true) => State::Ok,
        (true, false, false) | (false, ..) => State::Failed,
        _ => State::Partial,
    }
}

/// What two tries say together.
fn combine(first: Try, second: Try) -> Try {
    match (first, second) {
        (Ok(a), Ok(b)) => Ok(merge(a, b)),
        // Our own side failed. One real try is not enough to call somebody's node failed.
        (Ok(a), Err(why)) if state(&a) == State::Failed => Err(why),
        (Ok(a), Err(_)) => Ok(a),
        (Err(_), b) => b,
    }
}

async fn measure(exit: Exit, cache: &dns::Cache) -> Entry {
    let end = Instant::now() + EXIT;
    let mut attempts = 1;
    let mut result = attempt(&exit, cache, None, end).await;
    let good = |r: &Try| matches!(r, Ok(s) if state(s) == State::Ok);
    if !good(&result) && Instant::now() < end {
        attempts = 2;
        let second = attempt(&exit, cache, result.as_ref().ok(), end).await;
        result = combine(result, second);
    }
    entry(exit, result, attempts)
}

/// What goes into the file about an exit.
pub fn entry(exit: Exit, result: Try, attempts: u32) -> Entry {
    let (state, steps) = match result {
        Ok(s) => (state(&s), s),
        Err(why) => {
            let mut handshake = Step::not_run();
            handshake.error = Some(clean(&format!("not measured, the probe's own side failed: {why}"), 240));
            let steps = Steps { handshake, dns: Step::not_run(), tls_443: Step::not_run(), tls_50002: Step::not_run() };
            (State::Unknown, steps)
        }
    };
    let checked_at = super::now();
    Entry {
        node_id: exit.node_id,
        identity: exit.identity,
        address: exit.ipr_address,
        // Operators write these two themselves.
        country: exit.country.filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())),
        version: clean(&exit.version, 32),
        ips: exit.ips.into_iter().take(MAX_IPS).collect(),
        state,
        checked_at,
        last_good: (state == State::Ok).then_some(checked_at),
        attempts,
        steps,
    }
}

/// Probe `exits`, `concurrency` at a time.
pub async fn all(exits: Vec<Exit>, concurrency: usize) -> Vec<Entry> {
    let total = exits.len();
    let queue = Arc::new(Mutex::new(VecDeque::from(exits)));
    let cache = Arc::new(dns::Cache::default());
    let mut workers = tokio::task::JoinSet::new();
    for i in 0..concurrency {
        let (queue, cache) = (queue.clone(), cache.clone());
        workers.spawn(async move {
            tokio::time::sleep(Duration::from_secs(i as u64)).await; // don't start all clients at once
            let mut done = vec![];
            loop {
                let Some(exit) = queue.lock().unwrap().pop_front() else { return done };
                let label = exit.label();
                let t = Instant::now();
                let e = measure(exit, &cache).await;
                eprintln!("{}", line(&clean(&label, 40), &e, t.elapsed()));
                done.push(e);
            }
        });
    }
    let mut entries = Vec::with_capacity(total);
    while let Some(r) = workers.join_next().await {
        // A panic here is a bug in the probe, and would leave exits out without saying so.
        entries.extend(r.expect("probe worker"));
    }
    entries
}

fn line(label: &str, e: &Entry, took: Duration) -> String {
    let mut s = format!("{label:<16} {:<8} {:>5.1} s, {} tried:", e.state.as_str(), took.as_secs_f64(), e.attempts);
    for (name, step) in Steps::NAMES.iter().zip(e.steps.all()) {
        match (step.result, step.seconds) {
            (StepResult::Ok, Some(x)) => s += &format!(" {name} {x:.1}"),
            (StepResult::Failed, _) => s += &format!(" {name} FAILED ({})", step.error.as_deref().unwrap_or("?")),
            _ => s += &format!(" {name} -{}", step.error.as_ref().map(|e| format!(" ({e})")).unwrap_or_default()),
        }
    }
    s
}

/// Reasons why a pass says more about the probe, its network or its test hosts than about the exits.
pub fn problems(entries: &[Entry]) -> Vec<String> {
    let mut why = vec![];
    if entries.len() < MIN_EXITS {
        why.push(format!("only {} exits probed, and a pass needs {MIN_EXITS}", entries.len()));
    }
    let unknown = entries.iter().filter(|e| e.state == State::Unknown).count();
    if unknown * 2 > entries.len() {
        why.push(format!("{unknown} of {} exits couldn't be measured", entries.len()));
    }
    for (i, name) in Steps::NAMES.iter().enumerate() {
        let tried: Vec<bool> = entries
            .iter()
            .map(|e| e.steps.all()[i])
            .filter(|s| s.result != StepResult::NotRun)
            .map(|s| s.is_ok())
            .collect();
        let ok = tried.iter().filter(|ok| **ok).count();
        if !tried.is_empty() && (ok as f64) < MIN_PASS * tried.len() as f64 {
            why.push(format!("step {name} worked on only {ok} of {} exits", tried.len()));
        }
    }
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: u8 = 1;
    const BAD: u8 = 2;

    fn steps(r: [u8; 4]) -> Steps {
        let [handshake, dns, tls_443, tls_50002] = r.map(|x| match x {
            OK => Step::ok(Duration::from_secs(1), None),
            BAD => Step::failed(Duration::from_secs(2), "no"),
            _ => Step::not_run(),
        });
        Steps { handshake, dns, tls_443, tls_50002 }
    }

    fn result(state: State, steps: Steps) -> Entry {
        Entry {
            node_id: 1,
            identity: String::new(),
            address: String::new(),
            country: None,
            version: String::new(),
            ips: vec![],
            state,
            checked_at: crate::now(),
            last_good: None,
            attempts: 1,
            steps,
        }
    }

    fn pass(groups: &[(usize, [u8; 4])]) -> Vec<Entry> {
        groups.iter().flat_map(|(n, r)| vec![result(state(&steps(*r)), steps(*r)); *n]).collect()
    }

    #[test]
    fn states() {
        assert_eq!(state(&steps([OK, OK, OK, OK])), State::Ok);
        assert_eq!(state(&steps([OK, OK, OK, BAD])), State::Partial);
        assert_eq!(state(&steps([OK, OK, BAD, OK])), State::Partial);
        assert_eq!(state(&steps([OK, OK, BAD, BAD])), State::Failed);
        assert_eq!(state(&steps([OK, BAD, 0, 0])), State::Failed);
        assert_eq!(state(&steps([BAD, 0, 0, 0])), State::Failed);
    }

    #[test]
    fn a_second_try_can_only_help() {
        // the second try leaves out what already worked
        assert_eq!(merge(steps([OK, OK, OK, BAD]), steps([OK, OK, 0, OK])), steps([OK, OK, OK, OK]));
        assert_eq!(merge(steps([OK, OK, OK, BAD]), steps([BAD, 0, 0, 0])), steps([OK, OK, OK, BAD]));
        assert_eq!(merge(steps([BAD, 0, 0, 0]), steps([OK, OK, OK, OK])), steps([OK, OK, OK, OK]));
        assert_eq!(merge(steps([OK, BAD, 0, 0]), steps([BAD, 0, 0, 0])), steps([OK, BAD, 0, 0]));
    }

    #[test]
    fn two_tries_together() {
        let ours = |why: &str| -> Try { Err(why.into()) };
        let (ok, no_dns, no_50002) = (steps([OK; 4]), steps([OK, BAD, 0, 0]), steps([OK, OK, OK, BAD]));
        // two real tries: the step results are put together
        assert_eq!(combine(Ok(no_dns.clone()), Ok(ok.clone())), Ok(ok.clone()));
        assert_eq!(combine(Ok(no_dns.clone()), Ok(no_dns.clone())), Ok(no_dns.clone()));
        // the first says failed and our own side broke in the second: not measured
        assert_eq!(combine(Ok(no_dns.clone()), ours("no client")), ours("no client"));
        assert_eq!(combine(Ok(steps([BAD, 0, 0, 0])), ours("no client")), ours("no client"));
        // the first got further than that, so it stands
        assert_eq!(combine(Ok(no_50002.clone()), ours("no client")), Ok(no_50002));
        // our own side broke in the first: the second decides (a newly failed exit is tried again later in the pass)
        assert_eq!(combine(ours("first"), Ok(ok.clone())), Ok(ok));
        assert_eq!(combine(ours("first"), Ok(no_dns.clone())), Ok(no_dns));
        assert_eq!(combine(ours("first"), ours("second")), ours("second"));
    }

    #[test]
    fn a_normal_pass_is_valid_even_with_many_dead_exits() {
        assert_eq!(problems(&pass(&[(90, [OK; 4]), (10, [BAD, 0, 0, 0])])), Vec::<String>::new());
        assert_eq!(problems(&pass(&[(60, [OK; 4]), (40, [OK, BAD, 0, 0])])), Vec::<String>::new());
    }

    #[test]
    fn a_pass_that_fails_at_one_step_everywhere_is_not_valid() {
        let p = problems(&pass(&[(5, [OK; 4]), (95, [OK, OK, OK, BAD])]));
        assert_eq!(p, vec!["step tls_50002 worked on only 5 of 100 exits"]);
        assert!(problems(&pass(&[(100, [OK, BAD, 0, 0])]))[0].contains("step dns"));
        // our own network gone for two thirds of the pass must not mark two thirds of the nodes in public
        assert!(!problems(&pass(&[(34, [OK; 4]), (66, [BAD, 0, 0, 0])])).is_empty());
        assert!(problems(&pass(&[(100, [BAD, 0, 0, 0])]))[0].contains("step handshake"));
    }

    #[test]
    fn a_pass_with_too_little_in_it_is_not_valid() {
        assert!(problems(&[])[0].contains("only 0 exits"));
        assert!(problems(&pass(&[(19, [OK; 4])]))[0].contains("only 19 exits"));
        let mut p = pass(&[(40, [OK; 4])]);
        p.extend(vec![result(State::Unknown, steps([0; 4])); 41]);
        assert_eq!(problems(&p), vec!["41 of 81 exits couldn't be measured"]);
    }
}
