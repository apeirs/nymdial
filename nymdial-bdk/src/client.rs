//! `ElectrumApi` over the mixnet: electrum-client's own `RawClient` on nymdial's stream, plus what it doesn't do
//! itself (pinned TLS, time limits, reconnects, checks on answers that would make the code above it panic).

use std::borrow::Borrow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bdk_electrum::electrum_client::{
    self, raw_client::RawClient, Batch, BroadcastPackageRes, ElectrumApi, EstimationMode, GetBalanceRes, GetHeadersRes,
    GetHistoryRes, GetMerkleRes, ListUnspentRes, MempoolInfoRes, Param, RawHeaderNotification, ScriptStatus,
    ServerFeaturesRes, TxidFromPosRes,
};
use bdk_wallet::bitcoin::consensus::encode::deserialize;
use bdk_wallet::bitcoin::hex::FromHex;
use bdk_wallet::bitcoin::{block, Amount, Script, Transaction, Txid};
use nymdial::Dialer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::runtime::Handle;

use crate::stream::{wait, BlockingStream, CallClock};
use crate::tls::TlsPolicy;
use crate::{Error, Fingerprint, Trust};

type Reply<T> = Result<T, electrum_client::Error>;

/// The Electrum server: a host name (looked up through the mixnet) or IPv4 address, and its TLS port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub host: String,
    pub port: u16,
}

impl Server {
    /// `host:port`, with or without `ssl://` in front. Plain-text `tcp://` is refused: the exit could read it.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        if s.starts_with("tcp://") {
            return Err(Error::Input(format!(
                "{s}: only TLS servers; over plain TCP the exit could read and change everything"
            )));
        }
        let rest = s.strip_prefix("ssl://").unwrap_or(s);
        let bad = || Error::Input(format!("{s}: the server is HOST:PORT, for example electrum.blockstream.info:50002"));
        let (host, port) = rest.rsplit_once(':').ok_or_else(bad)?;
        let port: u16 = port.parse().map_err(|_| bad())?;
        if port == 0 || host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            return Err(bad());
        }
        Ok(Self { host: host.to_ascii_lowercase(), port })
    }
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

impl FromStr for Server {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Self::parse(s)
    }
}

/// Time and size limits.
#[derive(Debug, Clone)]
pub struct Limits {
    /// For one request, or one batch of at most `batch` requests, from sending it to the last byte of the answer.
    pub call: Duration,
    /// For one connection: a new exit if the old one is dead, DNS, TCP and TLS.
    pub connect: Duration,
    /// How often a call is repeated on a new connection after the old one failed. From the second repeat on, the
    /// connection goes over a new exit. Broadcasts are never repeated.
    pub retries: usize,
    /// Largest JSON-RPC message accepted, in bytes. A 4 MB transaction in hex is 8 MB.
    pub max_message: usize,
    /// Requests per batch. BDK sends some batches with one request per transaction; they are split at this size, so
    /// that `call` covers a bounded amount of data.
    pub batch: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            // Measured on 2026-12-27: a batch of 50 transactions, 260 kB, took 39 to 135 s through the mixnet.
            call: Duration::from_secs(180),
            connect: Duration::from_secs(180),
            retries: 2,
            max_message: 10 * 1024 * 1024,
            batch: 50,
        }
    }
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
type Opening = Pin<Box<dyn Future<Output = Result<Box<dyn Io>, Error>> + Send>>;

/// Opens the TCP connection. The mixnet is the only implementation; the tests have another for their mock server.
pub(crate) trait Dial: Send + Sync {
    fn dial(self: Arc<Self>, server: Server, new_exit: bool) -> Opening;
}

impl Dial for Dialer {
    fn dial(self: Arc<Self>, server: Server, new_exit: bool) -> Opening {
        Box::pin(async move {
            let open = async {
                if new_exit {
                    self.rotate().await?;
                }
                self.connect(&server.host, server.port).await
            };
            match open.await {
                Ok(s) => Ok(Box::new(s) as Box<dyn Io>),
                Err(e) => {
                    let (server, reason) = (server.to_string(), e.to_string());
                    Err(match e {
                        nymdial::Error::NoIpv4(_) | nymdial::Error::Invalid(_) | nymdial::Error::NoExit(_) => {
                            Error::Unreachable { server, reason }
                        }
                        nymdial::Error::Dns { reason: r, .. } if r.contains("NXDOMAIN") => {
                            Error::Unreachable { server, reason }
                        }
                        _ => Error::Connect { server, reason },
                    })
                }
            }
        })
    }
}

type Conn = RawClient<BlockingStream<tokio_rustls::client::TlsStream<Box<dyn Io>>>>;

/// An Electrum server reached through the mixnet, for [`bdk_electrum::BdkElectrumClient`].
///
/// Calls block, and run one at a time. When a connection dies, the call is repeated on a new one ([`Limits::retries`]).
/// Subscriptions don't survive that: after a reconnect, `script_pop` says "not subscribed", and `block_headers_pop`
/// stays empty until you subscribe again.
pub struct NymElectrum {
    dial: Arc<dyn Dial>,
    rt: Handle,
    server: Server,
    tls: Arc<TlsPolicy>,
    limits: Limits,
    clock: Arc<Mutex<CallClock>>,
    conn: Mutex<Option<Conn>>,
    deadline: Mutex<Option<Instant>>,
    prefetched: Mutex<HashMap<Txid, Vec<u8>>>,
    known: Mutex<HashSet<Txid>>,
    connections: AtomicUsize,
    /// Height of the tip the server named last.
    tip: AtomicUsize,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn bad(what: impl Into<String>) -> electrum_client::Error {
    Error::BadAnswer(what.into()).into()
}

/// Higher than any chain will get in our lifetime, low enough that BDK's height arithmetic can't overflow.
const MAX_HEIGHT: usize = 100_000_000;

/// Transactions fetched ahead for one batch of histories; more than that are fetched one by one by BDK.
const MAX_PREFETCH: usize = 5_000;

impl NymElectrum {
    /// Connect through `dialer`, which has to run on `rt` (a multi-threaded runtime), and agree on the protocol
    /// version.
    pub fn connect(
        dialer: Arc<Dialer>,
        rt: Handle,
        server: Server,
        trust: Trust,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::with_dial(dialer, rt, server, trust, limits)
    }

    pub(crate) fn with_dial(
        dial: Arc<dyn Dial>,
        rt: Handle,
        server: Server,
        trust: Trust,
        limits: Limits,
    ) -> Result<Self, Error> {
        if rt.runtime_flavor() == tokio::runtime::RuntimeFlavor::CurrentThread {
            return Err(Error::Input("nymdial-bdk needs a multi-threaded tokio runtime".into()));
        }
        let now = Instant::now();
        let c = Self {
            tls: Arc::new(TlsPolicy::new(server.to_string(), trust)?),
            clock: Arc::new(Mutex::new(CallClock { until: now, budget: limits.call, last: false })),
            dial,
            rt,
            server,
            limits: Limits { batch: limits.batch.max(1), ..limits },
            conn: Mutex::new(None),
            deadline: Mutex::new(None),
            prefetched: Default::default(),
            known: Default::default(),
            connections: Default::default(),
            tip: Default::default(),
        };
        c.call(true, |_| Ok(())).map_err(|e| match Error::find(&e) {
            Some(e) => e.clone(),
            None => Error::Connect { server: c.server.to_string(), reason: e.to_string() },
        })?;
        Ok(c)
    }

    pub fn server(&self) -> &Server {
        &self.server
    }

    /// Fingerprint of the certificate the server showed in the last good handshake.
    pub fn certificate(&self) -> Option<Fingerprint> {
        self.tls.seen()
    }

    /// Connections opened so far: 1, plus one per reconnect.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::Relaxed)
    }

    pub(crate) fn claimed_tip(&self) -> usize {
        self.tip.load(Ordering::Relaxed)
    }

    /// Fail every call after this moment, however far it is. [`Limits`] bound each call; this bounds a whole sync,
    /// which a server could otherwise drag out for ever by claiming that every address has been used.
    pub fn set_deadline(&self, at: Option<Instant>) {
        *lock(&self.deadline) = at;
    }

    /// Transactions the wallet already has, for example from its database: they aren't fetched ahead. Use it along
    /// with `BdkElectrumClient::populate_tx_cache`.
    pub fn mark_known(&self, txids: impl IntoIterator<Item = Txid>) {
        lock(&self.known).extend(txids);
    }

    fn arm(&self, budget: Duration) -> Result<Instant, Error> {
        let now = Instant::now();
        let mut until = now + budget;
        let mut last = false;
        if let Some(d) = *lock(&self.deadline) {
            if d <= now {
                return Err(Error::OutOfTime);
            }
            if d < until {
                until = d;
                last = true;
            }
        }
        *lock(&self.clock) = CallClock { until, budget, last };
        Ok(until)
    }

    fn open(&self, new_exit: bool) -> Result<Conn, Error> {
        let until = self.arm(self.limits.connect)?;
        let (tls, dial, server) = (self.tls.clone(), self.dial.clone(), self.server.clone());
        // A task of its own, so that it runs on the runtime, and isn't cut off half-way through setting up a tunnel.
        let task = self.rt.spawn(async move {
            let name = rustls::pki_types::ServerName::try_from(server.host.clone())
                .map_err(|e| Error::Input(format!("{server}: {e}")))?;
            let (cfg, verdict) = tls.config()?;
            let tcp = dial.dial(server.clone(), new_exit).await?;
            let handshake = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp);
            const TLS: Duration = Duration::from_secs(30);
            let stream = match tokio::time::timeout(TLS, handshake).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    return Err(verdict
                        .refusal()
                        .unwrap_or(Error::Tls { server: server.to_string(), reason: e.to_string() }))
                }
                Err(_) => return Err(Error::Timeout { what: "the TLS handshake", after: TLS }),
            };
            match stream.get_ref().1.peer_certificates() {
                Some([cert, ..]) => tls.accept(cert)?,
                _ => return Err(Error::Tls { server: server.to_string(), reason: "no certificate".into() }),
            }
            Ok(stream)
        });
        let stream = match wait(&self.rt, until, task) {
            Some(Ok(r)) => r?,
            Some(Err(e)) => return Err(Error::Connect { server: self.server.to_string(), reason: e.to_string() }),
            None => {
                return Err(if lock(&self.clock).last {
                    Error::OutOfTime
                } else {
                    Error::Timeout { what: "connecting to the server", after: self.limits.connect }
                })
            }
        };
        self.connections.fetch_add(1, Ordering::Relaxed);
        let raw =
            RawClient::from(BlockingStream::new(stream, self.rt.clone(), self.clock.clone(), self.limits.max_message));
        // Protocol 1.6 wants server.version first. electrum-client sends an empty client name.
        self.arm(self.limits.call)?;
        raw.protocol_version().map_err(|e| match Error::find(&e) {
            Some(e) => e.clone(),
            None if broken(&e) => Error::Connect { server: self.server.to_string(), reason: e.to_string() },
            None => Error::BadAnswer(format!("server.version: {e}")),
        })?;
        Ok(raw)
    }

    /// Run `f` on the connection, opening one if there is none. If the connection fails under it, repeat it on a new
    /// one when `repeat` allows.
    fn call<T>(&self, repeat: bool, f: impl Fn(&Conn) -> Reply<T>) -> Reply<T> {
        let mut conn = lock(&self.conn);
        let mut failures = 0;
        loop {
            let (error, again) = match conn.as_ref() {
                None => match self.open(failures >= 2) {
                    Ok(c) => {
                        *conn = Some(c);
                        continue;
                    }
                    // Nothing was sent yet, so this can be repeated whatever the call is.
                    Err(e) => {
                        let again = e.worth_retrying();
                        (e.into(), again)
                    }
                },
                Some(c) => {
                    self.arm(self.limits.call)?;
                    let start = Instant::now();
                    let answer = f(c);
                    tracing::debug!("call {} took {:.2?}", c.calls_made().unwrap_or(0), start.elapsed());
                    match answer {
                        Ok(v) => return Ok(v),
                        // The server answered properly; the answer is no.
                        Err(
                            e @ (electrum_client::Error::Protocol(_)
                            | electrum_client::Error::AlreadySubscribed(_)
                            | electrum_client::Error::NotSubscribed(_)),
                        ) => return Err(e),
                        // Cut off, stalled, or not making sense. Either way this connection is done: what comes in
                        // next could be the rest of an old answer.
                        Err(e) => {
                            *conn = None;
                            let again = repeat && broken(&e);
                            (e, again)
                        }
                    }
                }
            };
            failures += 1;
            if !again || failures > self.limits.retries {
                return Err(error);
            }
            tracing::warn!("{error}; trying again on a new connection ({failures} of {})", self.limits.retries);
        }
    }

    fn batch<T: serde::de::DeserializeOwned>(&self, batch: Batch) -> Reply<Vec<T>> {
        self.batch_call(&batch)?.into_iter().map(|v| Ok(serde_json::from_value(v)?)).collect()
    }

    fn batch_hex(&self, batch: Batch) -> Reply<Vec<Vec<u8>>> {
        self.batch::<String>(batch)?.iter().map(|s| Ok(Vec::<u8>::from_hex(s)?)).collect()
    }

    /// BDK asks for the transactions of a history one by one, a mixnet round trip each. Fetch them in batches
    /// instead, and hand them out when it asks.
    fn prefetch(&self, histories: &[Vec<GetHistoryRes>]) -> Reply<()> {
        let mut want: Vec<Txid> = vec![];
        {
            let mut known = lock(&self.known);
            for h in histories.iter().flatten() {
                if want.len() < MAX_PREFETCH && known.insert(h.tx_hash) {
                    want.push(h.tx_hash);
                }
            }
        }
        for part in want.chunks(self.limits.batch) {
            let mut b = Batch::default();
            part.iter().for_each(|t| b.transaction_get(t));
            match self.batch_hex(b) {
                Ok(raw) => {
                    let mut cache = lock(&self.prefetched);
                    for (txid, raw) in part.iter().zip(raw) {
                        cache.insert(*txid, raw);
                    }
                }
                // One refused transaction fails the whole batch. BDK will ask for each and get the exact answer.
                Err(electrum_client::Error::Protocol(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// The connection failed, as opposed to a complete answer that makes no sense.
fn broken(e: &electrum_client::Error) -> bool {
    match e {
        electrum_client::Error::IOError(_) | electrum_client::Error::SharedIOError(_) => {
            Error::find(e).is_none_or(|e| e.worth_retrying())
        }
        _ => false,
    }
}

/// BDK adds up output values, and `Amount` panics on overflow. No valid transaction comes near.
fn check_tx(raw: &[u8]) -> Reply<()> {
    let tx: Transaction = deserialize(raw)?;
    let total = tx.output.iter().try_fold(Amount::ZERO, |sum, o| sum.checked_add(o.value));
    match total {
        Some(t) if t <= Amount::MAX_MONEY => Ok(()),
        _ => Err(bad("a transaction that pays out more than 21 million BTC")),
    }
}

fn check_height(h: usize) -> Reply<()> {
    if h > MAX_HEIGHT {
        return Err(bad(format!("block height {h}")));
    }
    Ok(())
}

/// Answer to `blockchain.block.headers`, in the form of protocol 1.4 (`hex`) or 1.6 (`headers`).
fn parse_headers(v: &serde_json::Value, asked: usize) -> Reply<GetHeadersRes> {
    let what = || bad("block headers that don't parse");
    let raw: Vec<u8> = match (&v["headers"], &v["hex"]) {
        (serde_json::Value::Array(a), _) => {
            let mut out = vec![];
            for h in a {
                let h = Vec::<u8>::from_hex(h.as_str().ok_or_else(what)?)?;
                if h.len() != 80 {
                    return Err(what());
                }
                out.extend(h);
            }
            out
        }
        (_, serde_json::Value::String(s)) => Vec::<u8>::from_hex(s)?,
        _ => return Err(what()),
    };
    let count = raw.len() / 80;
    if !raw.len().is_multiple_of(80) || v["count"].as_u64() != Some(count as u64) || count > asked {
        return Err(bad("a wrong number of block headers"));
    }
    let headers =
        raw.as_chunks::<80>().0.iter().map(|h| Ok(deserialize::<block::Header>(h)?)).collect::<Reply<Vec<_>>>()?;
    let mut res: GetHeadersRes =
        serde_json::from_value(serde_json::json!({ "max": v["max"].as_u64().unwrap_or(0), "count": count }))?;
    res.headers = headers;
    Ok(res)
}

macro_rules! pass_on {
    ($($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty;)*) => {
        $(fn $name(&self, $($arg: $ty),*) -> Reply<$ret> { self.call(true, |c| c.$name($($arg),*)) })*
    };
}

impl ElectrumApi for NymElectrum {
    pass_on! {
        estimate_fee(number: usize, mode: Option<EstimationMode>) -> f64;
        relay_fee() -> f64;
        script_subscribe(script: &Script) -> Option<ScriptStatus>;
        script_unsubscribe(script: &Script) -> bool;
        script_pop(script: &Script) -> Option<ScriptStatus>;
        script_get_balance(script: &Script) -> GetBalanceRes;
        script_get_history(script: &Script) -> Vec<GetHistoryRes>;
        script_list_unspent(script: &Script) -> Vec<ListUnspentRes>;
        transaction_get_merkle(txid: &Txid, height: usize) -> GetMerkleRes;
        txid_from_pos(height: usize, tx_pos: usize) -> Txid;
        txid_from_pos_with_merkle(height: usize, tx_pos: usize) -> TxidFromPosRes;
        server_features() -> ServerFeaturesRes;
        protocol_version() -> String;
        mempool_get_info() -> MempoolInfoRes;
        ping() -> ();
        calls_made() -> usize;
    }

    /// Repeated on a new connection if the old one breaks, except for methods that broadcast.
    fn raw_call(&self, method: &str, params: impl IntoIterator<Item = Param>) -> Reply<serde_json::Value> {
        let params: Vec<Param> = params.into_iter().collect();
        self.call(!method.contains("broadcast"), |c| c.raw_call(method, params.clone()))
    }

    fn batch_call(&self, batch: &Batch) -> Reply<Vec<serde_json::Value>> {
        let calls: Vec<_> = batch.iter().collect();
        let mut out = Vec::with_capacity(calls.len());
        for part in calls.chunks(self.limits.batch) {
            let mut b = Batch::default();
            part.iter().for_each(|(m, p)| b.raw(m.clone(), p.clone()));
            let repeat = !part.iter().any(|(m, _)| m.contains("broadcast"));
            out.extend(self.call(repeat, |c| c.batch_call(&b))?);
        }
        Ok(out)
    }

    fn block_headers_subscribe_raw(&self) -> Reply<RawHeaderNotification> {
        let tip = self.call(true, |c| c.block_headers_subscribe_raw())?;
        check_height(tip.height)?;
        self.tip.store(tip.height, Ordering::Relaxed);
        Ok(tip)
    }

    fn block_headers_pop_raw(&self) -> Reply<Option<RawHeaderNotification>> {
        let tip = self.call(true, |c| c.block_headers_pop_raw())?;
        tip.as_ref().map_or(Ok(()), |t| check_height(t.height))?;
        Ok(tip)
    }

    fn block_header_raw(&self, height: usize) -> Reply<Vec<u8>> {
        self.call(true, |c| c.block_header_raw(height))
    }

    fn block_headers(&self, start_height: usize, count: usize) -> Reply<GetHeadersRes> {
        // Not RawClient's version: it slices the answer by the server's own `count` and panics when that is too high.
        let v = self.raw_call("blockchain.block.headers", [Param::Usize(start_height), Param::Usize(count)])?;
        parse_headers(&v, count)
    }

    fn batch_script_subscribe<'s, I>(&self, scripts: I) -> Reply<Vec<Option<ScriptStatus>>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.call(true, |c| c.batch_script_subscribe(scripts.clone()))
    }

    fn batch_script_get_balance<'s, I>(&self, scripts: I) -> Reply<Vec<GetBalanceRes>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        let mut b = Batch::default();
        scripts.into_iter().for_each(|s| b.script_get_balance(s.borrow()));
        self.batch(b)
    }

    fn batch_script_get_history<'s, I>(&self, scripts: I) -> Reply<Vec<Vec<GetHistoryRes>>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        let mut b = Batch::default();
        scripts.into_iter().for_each(|s| b.script_get_history(s.borrow()));
        let histories = self.batch(b)?;
        self.prefetch(&histories)?;
        Ok(histories)
    }

    fn batch_script_list_unspent<'s, I>(&self, scripts: I) -> Reply<Vec<Vec<ListUnspentRes>>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        let mut b = Batch::default();
        scripts.into_iter().for_each(|s| b.script_list_unspent(s.borrow()));
        self.batch(b)
    }

    fn transaction_get_raw(&self, txid: &Txid) -> Reply<Vec<u8>> {
        let ahead = lock(&self.prefetched).remove(txid);
        let raw = match ahead {
            Some(raw) => raw,
            None => self.call(true, |c| c.transaction_get_raw(txid))?,
        };
        check_tx(&raw)?;
        Ok(raw)
    }

    fn batch_transaction_get_raw<'t, I>(&self, txids: I) -> Reply<Vec<Vec<u8>>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'t Txid>,
    {
        let mut b = Batch::default();
        txids.into_iter().for_each(|t| b.transaction_get(t.borrow()));
        let txs = self.batch_hex(b)?;
        txs.iter().try_for_each(|t| check_tx(t))?;
        Ok(txs)
    }

    fn batch_block_header_raw<I>(&self, heights: I) -> Reply<Vec<Vec<u8>>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<u32>,
    {
        let mut b = Batch::default();
        heights.into_iter().for_each(|h| b.block_header(*h.borrow()));
        self.batch_hex(b)
    }

    fn batch_estimate_fee<I>(&self, numbers: I) -> Reply<Vec<f64>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<usize>,
    {
        let mut b = Batch::default();
        numbers.into_iter().for_each(|n| b.estimate_fee(*n.borrow(), None));
        self.batch(b)
    }

    fn batch_transaction_get_merkle<I>(&self, txids_and_heights: I) -> Reply<Vec<GetMerkleRes>>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<(Txid, usize)>,
    {
        let mut b = Batch::default();
        txids_and_heights.into_iter().for_each(|t| b.transaction_get_merkle(t.borrow()));
        self.batch(b)
    }

    /// Not repeated when the connection breaks: the server may have it already. On such an error, look the
    /// transaction up before sending it again.
    fn transaction_broadcast_raw(&self, raw_tx: &[u8]) -> Reply<Txid> {
        self.call(false, |c| c.transaction_broadcast_raw(raw_tx))
    }

    /// Not repeated, like [`transaction_broadcast_raw`](Self::transaction_broadcast_raw).
    fn transaction_broadcast_package_raw<T: AsRef<[u8]>>(&self, raw_txs: &[T]) -> Reply<BroadcastPackageRes> {
        self.call(false, |c| c.transaction_broadcast_package_raw(raw_txs))
    }
}
