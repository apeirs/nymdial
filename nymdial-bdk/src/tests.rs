//! Offline tests against a mock Electrum server on localhost: real TCP, real TLS, real BDK. Only the mixnet is
//! missing: `Local` dials the mock directly. It exists in test builds only.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bdk_electrum::electrum_client::{self, ElectrumApi};
use bdk_electrum::BdkElectrumClient;
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::hashes::{sha256d, Hash};
use bdk_wallet::bitcoin::{
    absolute, block::Header, constants::genesis_block, transaction::Version, Amount, Network, OutPoint, ScriptBuf,
    Sequence, Transaction, TxIn, TxMerkleNode, TxOut, Txid, Witness,
};
use bdk_wallet::KeychainKind;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::runtime::Runtime;

use crate::client::{Dial, Io};
use crate::*;

/// Account 0 of the BIP 84 test vectors, public part (the published zpub, written as an xpub).
const BIP84: &str = "wpkh(xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)";

// --- the mock's chain: 10 blocks after the real genesis, three transactions of the wallet ---

struct Chain {
    headers: Vec<Header>,
    txs: Vec<Transaction>,
    /// (script, [(height, txid)])
    history: Vec<(ScriptBuf, Vec<(i64, Txid)>)>,
    /// txid -> (height, merkle siblings, position)
    proofs: Vec<(Txid, usize, Vec<Txid>, usize)>,
}

fn tx(spends: OutPoint, pays: &[(ScriptBuf, u64)]) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: spends,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: pays.iter().map(|(s, v)| TxOut { script_pubkey: s.clone(), value: Amount::from_sat(*v) }).collect(),
    }
}

fn elsewhere(n: u8) -> OutPoint {
    OutPoint::new(Txid::from_byte_array([n; 32]), 0)
}

fn chain() -> Chain {
    let w = watch_only(BIP84, None, Network::Bitcoin).unwrap();
    let addr = |k, i| w.peek_address(k, i).address.script_pubkey();
    let (r0, r1, c0) =
        (addr(KeychainKind::External, 0), addr(KeychainKind::External, 1), addr(KeychainKind::Internal, 0));
    let other = ScriptBuf::from_bytes(vec![0x51]);

    // 60,000 come in at block 5; block 7 spends them: 25,000 back as change, 30,000 out. 7,000 more are unconfirmed.
    let filler = tx(elsewhere(1), &[(other.clone(), 1)]);
    let a = tx(elsewhere(2), &[(r0.clone(), 60_000)]);
    let b = tx(OutPoint::new(a.compute_txid(), 0), &[(other.clone(), 30_000), (c0.clone(), 25_000)]);
    let c = tx(elsewhere(3), &[(r1.clone(), 7_000)]);
    let (fi, ai, bi, ci) = (filler.compute_txid(), a.compute_txid(), b.compute_txid(), c.compute_txid());

    let mut headers = vec![genesis_block(Network::Bitcoin).header];
    for h in 1..=10 {
        let root = match h {
            5 => sha256d::Hash::hash(&[fi.to_byte_array(), ai.to_byte_array()].concat()).to_byte_array(),
            7 => bi.to_byte_array(),
            _ => [h as u8; 32],
        };
        let prev: Header = headers[h - 1];
        headers.push(Header {
            prev_blockhash: prev.block_hash(),
            merkle_root: TxMerkleNode::from_byte_array(root),
            time: prev.time + 600,
            ..prev
        });
    }
    Chain {
        headers,
        history: vec![(r0, vec![(5, ai), (7, bi)]), (c0, vec![(7, bi)]), (r1, vec![(0, ci)])],
        proofs: vec![(ai, 5, vec![fi], 1), (bi, 7, vec![], 0)],
        txs: vec![a, b, c],
    }
}

fn script_hash(s: &ScriptBuf) -> String {
    use bdk_wallet::bitcoin::hashes::sha256;
    let mut h = sha256::Hash::hash(s.as_bytes()).to_byte_array();
    h.reverse();
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn answer(c: &Chain, method: &str, p: &Value) -> Result<Value, String> {
    let header = |h: usize| c.headers.get(h).map(serialize_hex).ok_or("no such block");
    Ok(match method {
        "server.version" => json!(["mock 1.0", "1.4"]),
        "server.ping" => Value::Null,
        "blockchain.headers.subscribe" => json!({ "height": c.headers.len() - 1, "hex": header(c.headers.len() - 1)? }),
        "blockchain.block.header" => json!(header(p[0].as_u64().unwrap() as usize)?),
        "blockchain.block.headers" => {
            let (from, n) = (p[0].as_u64().unwrap() as usize, p[1].as_u64().unwrap() as usize);
            let hex: Vec<String> = c.headers.iter().skip(from).take(n).map(serialize_hex).collect();
            json!({ "count": hex.len(), "hex": hex.concat(), "max": 2016 })
        }
        "blockchain.scripthash.get_history" => {
            let h = c
                .history
                .iter()
                .find(|(s, _)| json!(script_hash(s)) == p[0])
                .map(|(_, h)| h.clone())
                .unwrap_or_default();
            json!(h.iter().map(|(h, t)| json!({ "height": h, "tx_hash": t, "fee": 100 })).collect::<Vec<_>>())
        }
        "blockchain.transaction.get" => {
            json!(serialize_hex(c.txs.iter().find(|t| json!(t.compute_txid()) == p[0]).ok_or("no such transaction")?))
        }
        "blockchain.transaction.get_merkle" => {
            let (_, h, m, pos) = c.proofs.iter().find(|x| json!(x.0) == p[0]).ok_or("not in a block")?;
            json!({ "block_height": h, "merkle": m, "pos": pos })
        }
        "blockchain.transaction.broadcast" => json!(Txid::from_byte_array([9; 32])),
        m => return Err(format!("unknown method {m}")),
    })
}

// --- the mock server ---

enum Act {
    /// The honest answer.
    Honest,
    /// This result instead.
    Lie(Value),
    /// These bytes instead of a JSON-RPC message.
    Bytes(Vec<u8>),
    /// Close the connection without an answer.
    Cut,
    /// Keep the connection open and say nothing more.
    Stall,
    /// An error answer, sent after the answer to the next request.
    LateError,
    /// Notifications without end.
    Flood,
    /// The honest answer, but only after this long.
    Late(Duration),
}

type Script = Box<dyn Fn(usize, &str) -> Act + Send + Sync>;

struct Mock {
    rt: Runtime,
    port: u16,
    fingerprint: Fingerprint,
    accepted: Arc<AtomicUsize>,
    /// (connection, method) of every request received
    requests: Arc<Mutex<Vec<(usize, String)>>>,
}

struct Identity {
    cert: CertificateDer<'static>,
    key: Vec<u8>,
}

fn identity() -> Identity {
    let k = rcgen::generate_simple_self_signed(vec!["mock.test".to_string()]).unwrap();
    Identity { cert: k.cert.der().clone(), key: k.signing_key.serialize_der() }
}

/// An X.509 v1 certificate, as old openssl recipes make them. rcgen only makes v3, so this is put together by hand.
fn v1_identity() -> Identity {
    fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
        let body = parts.concat();
        let len = match body.len() {
            n @ 0..=127 => vec![n as u8],
            n @ 128..=255 => vec![0x81, n as u8],
            n => vec![0x82, (n >> 8) as u8, n as u8],
        };
        [vec![tag], len, body].concat()
    }
    let k = rcgen::KeyPair::generate().unwrap();
    let public = rcgen::PublicKeyData::subject_public_key_info(&k);
    let ecdsa_sha256 = der(0x30, &[&der(0x06, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]])]);
    let cn = der(0x30, &[&der(0x06, &[&[0x55, 0x04, 0x03]]), &der(0x0c, &[b"mock.test"])]);
    let name = der(0x30, &[&der(0x31, &[&cn])]);
    let validity = der(0x30, &[&der(0x17, &[b"200101000000Z"]), &der(0x17, &[b"490101000000Z"])]);
    let tbs = der(0x30, &[&der(0x02, &[&[1]]), &ecdsa_sha256, &name, &validity, &name, &public]);
    let signature = rcgen::SigningKey::sign(&k, &tbs).unwrap();
    let cert = der(0x30, &[&tbs, &ecdsa_sha256, &der(0x03, &[&[0], &signature])]);
    assert_eq!(crate::tls::v1_key(&cert), Some(&public[..]));
    Identity { cert: cert.into(), key: k.serialize_der() }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Shows a certificate without checking that the key belongs to it.
#[derive(Debug)]
struct Shows(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for Shows {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn mock(script: impl Fn(usize, &str) -> Act + Send + Sync + 'static) -> Mock {
    let id = identity();
    mock_as(id.cert, &id.key, rustls::ALL_VERSIONS, script)
}

fn mock_as(
    cert: CertificateDer<'static>,
    key: &[u8],
    versions: &[&'static rustls::SupportedProtocolVersion],
    script: impl Fn(usize, &str) -> Act + Send + Sync + 'static,
) -> Mock {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let key = provider().key_provider.load_private_key(PrivatePkcs8KeyDer::from(key.to_vec()).into()).unwrap();
    let fingerprint = Fingerprint::of(&cert);
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Shows(Arc::new(rustls::sign::CertifiedKey::new(vec![cert], key)))));
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted, requests) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(vec![])));
    let (acc, reqs, chain, script): (_, _, _, Arc<Script>) =
        (accepted.clone(), requests.clone(), Arc::new(chain()), Arc::new(Box::new(script)));
    rt.spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let n = acc.fetch_add(1, SeqCst) + 1;
            let (tls, reqs, chain, script) = (tls.clone(), reqs.clone(), chain.clone(), script.clone());
            tokio::spawn(async move {
                let Ok(s) = tls.accept(tcp).await else { return };
                let _ = serve(n, s, &chain, &script, &reqs).await;
            });
        }
    });
    Mock { rt, port, fingerprint, accepted, requests }
}

async fn serve(
    n: usize,
    s: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    chain: &Chain,
    script: &Script,
    reqs: &Mutex<Vec<(usize, String)>>,
) -> std::io::Result<()> {
    let (r, mut w) = tokio::io::split(s);
    let mut lines = BufReader::new(r).lines();
    let mut late: Vec<u8> = vec![];
    while let Some(line) = lines.next_line().await? {
        let v: Value = serde_json::from_str(&line)?;
        // electrum-client sends a batch as one line per request; accept a JSON array too.
        for q in v.as_array().cloned().unwrap_or_else(|| vec![v]) {
            let method = q["method"].as_str().unwrap().to_string();
            reqs.lock().unwrap().push((n, method.clone()));
            let reply = |r: Result<Value, String>| match r {
                Ok(v) => json!({ "jsonrpc": "2.0", "id": q["id"], "result": v }),
                Err(e) => json!({ "jsonrpc": "2.0", "id": q["id"], "error": { "code": 1, "message": e } }),
            };
            let out = match script(n, &method) {
                Act::Honest => reply(answer(chain, &method, &q["params"])).to_string().into_bytes(),
                Act::Lie(v) => reply(Ok(v)).to_string().into_bytes(),
                Act::Bytes(b) => b,
                Act::Cut => return Ok(()),
                Act::Stall => std::future::pending().await,
                Act::LateError => {
                    late = format!("{}\n", reply(Err("missing".into()))).into_bytes();
                    continue;
                }
                Act::Late(d) => {
                    tokio::time::sleep(d).await;
                    reply(answer(chain, &method, &q["params"])).to_string().into_bytes()
                }
                Act::Flood => {
                    let some = b"{\"jsonrpc\":\"2.0\",\"method\":\"x\",\"params\":[]}\n".repeat(400);
                    loop {
                        w.write_all(&some).await?;
                    }
                }
            };
            w.write_all(&out).await?;
            w.write_all(b"\n").await?;
            w.write_all(&std::mem::take(&mut late)).await?;
        }
        w.flush().await?;
    }
    Ok(())
}

/// Dials the mock, whatever the host name. Remembers which dials asked for a new exit.
struct Local {
    port: u16,
    dials: Mutex<Vec<bool>>,
}

impl Dial for Local {
    fn dial(
        self: Arc<Self>,
        server: Server,
        new_exit: bool,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Box<dyn Io>, Error>> + Send>> {
        self.dials.lock().unwrap().push(new_exit);
        Box::pin(async move {
            match tokio::net::TcpStream::connect(("127.0.0.1", self.port)).await {
                Ok(s) => Ok(Box::new(s) as Box<dyn Io>),
                Err(e) => Err(Error::Connect { server: server.to_string(), reason: e.to_string() }),
            }
        })
    }
}

fn fast() -> Limits {
    Limits { call: Duration::from_millis(1500), connect: Duration::from_secs(5), ..Limits::default() }
}

impl Mock {
    fn server(&self) -> Server {
        Server { host: "mock.test".into(), port: self.port }
    }
    fn dial(&self) -> Arc<Local> {
        Arc::new(Local { port: self.port, dials: Mutex::new(vec![]) })
    }
    fn client(&self, trust: Trust) -> Result<NymElectrum, Error> {
        NymElectrum::with_dial(self.dial(), self.rt.handle().clone(), self.server(), trust, fast())
    }
    fn pinned(&self) -> NymElectrum {
        self.client(Trust::Pin(self.fingerprint)).unwrap()
    }
    fn sync(&self) -> Result<Synced, electrum_client::Error> {
        let mut w = watch_only(BIP84, None, Network::Bitcoin).unwrap();
        sync(&BdkElectrumClient::new(self.pinned()), &mut w, 20)
    }
    fn count(&self, method: &str) -> usize {
        self.requests.lock().unwrap().iter().filter(|(_, m)| m == method).count()
    }
}

fn honest(_: usize, _: &str) -> Act {
    Act::Honest
}

#[track_caller]
fn is_expected(s: &Synced) {
    assert_eq!(s.balance.confirmed.to_sat(), 25_000);
    assert_eq!(s.balance.untrusted_pending.to_sat(), 7_000);
    assert_eq!(s.balance.total().to_sat(), 32_000);
    assert_eq!((s.transactions, s.unspent, s.ignored, s.height), (3, 2, 0, 10));
}

fn text<T>(r: Result<T, electrum_client::Error>) -> String {
    match r {
        Ok(_) => panic!("should have failed"),
        Err(e) => Error::find(&e).map_or_else(|| e.to_string(), |e| e.to_string()),
    }
}

// --- history to balance ---

#[test]
fn script_history_becomes_the_right_balance() {
    let m = mock(honest);
    is_expected(&m.sync().unwrap());
    assert_eq!(m.accepted.load(SeqCst), 1);
    // each transaction was fetched once, ahead of BDK
    assert_eq!(m.count("blockchain.transaction.get"), 3);
}

#[test]
fn a_block_that_arrives_during_the_sync_does_no_harm() {
    let c = chain();
    let tip = json!({ "height": 6, "hex": serialize_hex(&c.headers[6]) });
    // Told that block 6 is the newest, while the histories already have a transaction in block 7.
    let m = mock(move |_, q| if q == "blockchain.headers.subscribe" { Act::Lie(tip.clone()) } else { Act::Honest });
    assert_eq!(m.sync().unwrap().balance.total().to_sat(), 32_000);
}

#[test]
fn an_error_in_the_middle_of_a_batch_does_not_mix_up_the_answers() {
    let asked = AtomicUsize::new(0);
    let m = mock(move |_, q| match q {
        "blockchain.transaction.get" if asked.fetch_add(1, SeqCst) == 0 => Act::LateError,
        _ => Act::Honest,
    });
    is_expected(&m.sync().unwrap());
}

#[test]
fn works_from_inside_async_code() {
    let m = mock(honest);
    let host = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    is_expected(&host.block_on(async { m.sync() }).unwrap());
}

#[test]
fn bip84_descriptor_is_the_published_one() {
    let w = watch_only(BIP84, None, Network::Bitcoin).unwrap();
    let a = |k, i| w.peek_address(k, i).address.to_string();
    assert_eq!(a(KeychainKind::External, 0), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    assert_eq!(a(KeychainKind::External, 1), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
    assert_eq!(a(KeychainKind::Internal, 0), "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el");
}

// --- certificates ---

#[test]
fn self_signed_with_the_right_pin() {
    let m = mock(honest);
    let c = m.pinned();
    c.ping().unwrap();
    assert_eq!(c.certificate(), Some(m.fingerprint));
}

#[test]
fn wrong_pin_fails_with_both_fingerprints_and_sends_nothing() {
    let m = mock(honest);
    let wrong = Fingerprint::of(b"another certificate");
    let e = m.client(Trust::Pin(wrong)).err().unwrap();
    assert!(
        matches!(e, Error::CertificateChanged { pinned, received, .. } if pinned == wrong && received == m.fingerprint)
    );
    let e = e.to_string();
    assert!(e.contains(&wrong.to_string()) && e.contains(&m.fingerprint.to_string()), "{e}");
    assert_eq!(m.accepted.load(SeqCst), 1, "a wrong certificate isn't tried again");
    assert!(m.requests.lock().unwrap().is_empty());
}

#[test]
fn public_ca_mode_rejects_self_signed_and_shows_its_fingerprint() {
    let m = mock(honest);
    let e = m.client(Trust::PublicCa).err().unwrap();
    assert!(matches!(e, Error::NotTrusted { received, .. } if received == m.fingerprint), "{e}");
    assert_eq!(m.accepted.load(SeqCst), 1);
    assert!(m.requests.lock().unwrap().is_empty());
}

#[test]
fn a_copied_certificate_without_its_key_fails() {
    for (real, thief) in [(identity(), identity()), (v1_identity(), v1_identity())] {
        copied_certificate(&real, &thief);
    }
}

fn copied_certificate(real: &Identity, thief: &Identity) {
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        // With the real key, the same setup works in this TLS version ...
        let m = mock_as(real.cert.clone(), &real.key, &[version], honest);
        m.pinned().ping().unwrap();
        // ... and with the pinned certificate, but another key behind it, it doesn't.
        let m = mock_as(real.cert.clone(), &thief.key, &[version], honest);
        assert_eq!(m.fingerprint, Fingerprint::of(&real.cert));
        for trust in [Trust::Pin(m.fingerprint), Trust::FirstUse(PinStore::new("/nonexistent/pins.json"))] {
            let e = m.client(trust).err().unwrap();
            assert!(matches!(&e, Error::Tls { reason, .. } if reason.contains("BadSignature")), "{version:?}: {e}");
        }
        assert!(m.requests.lock().unwrap().is_empty());
    }
}

#[test]
fn an_x509_v1_certificate_works_with_a_pin_and_on_first_use_only() {
    let id = v1_identity();
    for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let m = mock_as(id.cert.clone(), &id.key, &[version], honest);
        m.pinned().ping().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let first_use = Trust::FirstUse(PinStore::new(dir.path().join("pins.json")));
        m.client(first_use.clone()).unwrap().ping().unwrap();
        m.client(first_use).unwrap().ping().unwrap();

        let asked = m.requests.lock().unwrap().len();
        let e = m.client(Trust::PublicCa).err().unwrap();
        assert!(matches!(e, Error::NotTrusted { .. }), "{e}");
        let e = m.client(Trust::Pin(Fingerprint::of(b"another"))).err().unwrap();
        assert!(matches!(e, Error::CertificateChanged { .. }), "{e}");
        assert_eq!(m.requests.lock().unwrap().len(), asked);
    }
}

#[test]
fn only_an_exact_x509_v1_certificate_gives_a_key() {
    use crate::tls::v1_key;
    assert_eq!(v1_key(&identity().cert), None, "v3");
    let v1 = v1_identity().cert.to_vec();
    for n in 0..v1.len() {
        assert_eq!(v1_key(&v1[..n]), None, "cut at {n}");
    }
    assert_eq!(v1_key(&[&v1[..], &[0]].concat()), None, "a byte too many");
    // 30 82 hi lo ... -> the same length written longer than need be, which DER forbids
    assert_eq!(v1[..2], [0x30, 0x82]);
    assert_eq!(v1_key(&[&[0x30, 0x83, 0], &v1[2..]].concat()), None, "not DER");
    // Whatever byte is changed, no panic.
    for i in 0..v1.len() {
        for b in [0, 1, 0x30, 0x7f, 0x80, 0x84, 0xff] {
            let mut bad = v1.clone();
            bad[i] = b;
            let _ = v1_key(&bad);
        }
    }
}

#[test]
fn two_first_uses_at_once_pin_one_certificate() {
    use rustls::client::danger::ServerCertVerifier;
    let dir = tempfile::tempdir().unwrap();
    let store = PinStore::new(dir.path().join("pins.json"));
    let policy = Arc::new(crate::tls::TlsPolicy::new("mock.test:1".into(), Trust::FirstUse(store.clone())).unwrap());
    let (a, b) = (identity().cert, identity().cert);
    // Both handshakes check their certificate before either is done.
    for cert in [&a, &b] {
        let (_, verdict) = policy.config().unwrap();
        let (name, now) = ("mock.test".try_into().unwrap(), rustls::pki_types::UnixTime::now());
        verdict.verify_server_cert(cert, &[], &name, &[], now).unwrap();
    }
    policy.accept(&a).unwrap();
    assert!(matches!(policy.accept(&b), Err(Error::CertificateChanged { .. })));
    assert_eq!(policy.seen(), Some(Fingerprint::of(&a)));
    assert_eq!(store.get("mock.test:1").unwrap(), Some(Fingerprint::of(&a)));
}

#[test]
fn first_use_stores_the_pin_and_a_changed_certificate_fails() {
    let dir = tempfile::tempdir().unwrap();
    let store = PinStore::new(dir.path().join("deep/pins.json"));
    let m = mock(honest);
    m.client(Trust::FirstUse(store.clone())).unwrap();
    let name = m.server().to_string();
    assert_eq!(store.get(&name).unwrap(), Some(m.fingerprint));
    m.client(Trust::FirstUse(store.clone())).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(store.path()).unwrap().permissions().mode() & 0o777, 0o600);
    }

    // Same name and port in the store, another certificate on the server.
    let m2 = mock(honest);
    let e =
        NymElectrum::with_dial(m2.dial(), m2.rt.handle().clone(), m.server(), Trust::FirstUse(store.clone()), fast())
            .err()
            .unwrap();
    let s = e.to_string();
    assert!(matches!(e, Error::CertificateChanged { .. }), "{s}");
    assert!(
        s.contains(&m.fingerprint.to_string()) && s.contains(&m2.fingerprint.to_string()) && s.contains("pins.json"),
        "{s}"
    );
    assert_eq!(store.get(&name).unwrap(), Some(m.fingerprint), "the stored pin stays");
}

#[test]
fn a_certificate_that_changes_between_reconnects_fails() {
    let dir = tempfile::tempdir().unwrap();
    let store = PinStore::new(dir.path().join("pins.json"));
    let m = mock(|_, method| if method == "server.ping" { Act::Cut } else { Act::Honest });
    let m2 = mock(honest);
    // First dial reaches m, later ones m2.
    struct Moves(AtomicUsize, [u16; 2]);
    impl Dial for Moves {
        fn dial(
            self: Arc<Self>,
            s: Server,
            _: bool,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Box<dyn Io>, Error>> + Send>> {
            let port = self.1[self.0.fetch_add(1, SeqCst).min(1)];
            Arc::new(Local { port, dials: Mutex::new(vec![]) }).dial(s, false)
        }
    }
    let d = Arc::new(Moves(AtomicUsize::new(0), [m.port, m2.port]));
    let c = NymElectrum::with_dial(d, m.rt.handle().clone(), m.server(), Trust::FirstUse(store), fast()).unwrap();
    assert!(text(c.ping()).contains("CERTIFICATE CHANGED"));
    assert!(m2.requests.lock().unwrap().is_empty());
}

#[test]
fn a_broken_pin_store_is_an_error_not_a_first_use() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pins.json");
    let m = mock(honest);
    for junk in ["", "{", "[1]", &format!("{{\"{}\": \"zz\"}}", m.server())] {
        std::fs::write(&path, junk).unwrap();
        let e = m.client(Trust::FirstUse(PinStore::new(&path))).err().unwrap();
        assert!(matches!(e, Error::PinStore { .. }), "{junk:?}: {e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), junk);
    }
    assert_eq!(m.accepted.load(SeqCst), 0);
}

#[test]
fn two_writers_do_not_lose_each_others_pins() {
    let dir = tempfile::tempdir().unwrap();
    let store = PinStore::new(dir.path().join("pins.json"));
    let pin = Fingerprint::of(b"x");
    std::thread::scope(|s| {
        for t in 0..8 {
            let store = &store;
            s.spawn(move || (0..10).for_each(|i| store.add(&format!("s{t}-{i}:1"), pin).unwrap()));
        }
    });
    for t in 0..8 {
        for i in 0..10 {
            assert_eq!(store.get(&format!("s{t}-{i}:1")).unwrap(), Some(pin));
        }
    }
}

#[test]
fn fingerprints_parse_the_usual_ways() {
    let f = Fingerprint::of(b"x");
    let s = f.to_string();
    let plain = s.replace(':', "");
    for form in [s.clone(), plain.clone(), plain.to_lowercase(), format!("sha256:{plain}"), format!(" SHA256:{s} ")] {
        assert_eq!(form.parse::<Fingerprint>().unwrap(), f, "{form}");
    }
    for bad in
        ["", "sha256:", &plain[1..], &format!("{plain}0"), &plain.replace(&plain[..1], "g"), "é".repeat(32).as_str()]
    {
        assert!(bad.parse::<Fingerprint>().is_err(), "{bad}");
    }
}

// --- connections that die ---

#[test]
fn a_cut_connection_is_replaced_mid_sync() {
    let m = mock(|conn, method| match (conn, method) {
        (1, "blockchain.transaction.get") => Act::Cut,
        _ => Act::Honest,
    });
    is_expected(&m.sync().unwrap());
    assert_eq!(m.accepted.load(SeqCst), 2);
}

#[test]
fn a_stalled_read_hits_the_timeout_then_reconnects() {
    let m = mock(|conn, method| match (conn, method) {
        (1, "server.ping") => Act::Stall,
        _ => Act::Honest,
    });
    let c = m.pinned();
    let t = Instant::now();
    c.ping().unwrap();
    let took = t.elapsed();
    assert!(took >= fast().call && took < fast().call * 2, "{took:?}");
    assert_eq!(c.connections(), 2);
}

#[test]
fn a_server_that_always_stalls_ends_in_a_timeout_after_the_retries() {
    let m = mock(|_, method| if method == "server.ping" { Act::Stall } else { Act::Honest });
    let d = m.dial();
    let c = NymElectrum::with_dial(d.clone(), m.rt.handle().clone(), m.server(), Trust::Pin(m.fingerprint), fast())
        .unwrap();
    let t = Instant::now();
    let e = text(c.ping());
    assert!(e.contains("took longer than 1.5s"), "{e}");
    assert!(t.elapsed() < fast().call * 4);
    // first connection, one reconnect as is, one on a new exit
    assert_eq!(*d.dials.lock().unwrap(), [false, false, true]);
    // and the client is usable again afterwards
    c.relay_fee().unwrap_err();
    assert_eq!(c.connections(), 4);
}

#[test]
fn a_slow_drip_does_not_extend_the_timeout() {
    // The answer is a line that never ends, one byte at a time: every read succeeds, the call must still end.
    let id = identity();
    let rt = Runtime::new().unwrap();
    let key = PrivatePkcs8KeyDer::from(id.key.clone());
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.cert.clone()], key.into())
        .unwrap();
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = l.local_addr().unwrap().port();
    rt.spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg.clone()));
            tokio::spawn(async move {
                let mut s = tls.accept(tcp).await.unwrap();
                while s.write_all(b" ").await.is_ok() && s.flush().await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            });
        }
    });
    let t = Instant::now();
    let limits = Limits { retries: 0, ..fast() };
    let e = NymElectrum::with_dial(
        Arc::new(Local { port, dials: Mutex::new(vec![]) }),
        rt.handle().clone(),
        Server { host: "mock.test".into(), port },
        Trust::Pin(Fingerprint::of(&id.cert)),
        limits,
    )
    .err()
    .unwrap();
    assert!(matches!(e, Error::Timeout { .. }), "{e}");
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
}

#[test]
fn the_default_limits_wait_for_a_slow_answer() {
    // On a slow day the mixnet needs far more than 30 s for a large answer. Giving up starts it from the beginning.
    let m = mock(|_, method| if method == "server.ping" { Act::Late(Duration::from_secs(32)) } else { Act::Honest });
    let (dial, pin) = (m.dial(), Trust::Pin(m.fingerprint));
    let c = NymElectrum::with_dial(dial, m.rt.handle().clone(), m.server(), pin, Limits::default()).unwrap();
    c.ping().unwrap();
    assert_eq!((c.connections(), m.count("server.ping")), (1, 1));
}

#[test]
fn time_limits_hold_while_data_keeps_coming() {
    let m = mock(|_, method| if method == "server.ping" { Act::Flood } else { Act::Honest });
    let c = m.pinned();
    let budget = Duration::from_millis(700);
    c.set_deadline(Some(Instant::now() + budget));
    let (done, wait) = std::sync::mpsc::channel();
    let t = Instant::now();
    std::thread::spawn(move || done.send(text(c.ping())));
    let e = wait.recv_timeout(Duration::from_secs(20)).expect("still reading");
    assert!(e.contains("time budget"), "{e}");
    assert!(t.elapsed() < budget * 4, "{:?}", t.elapsed());
}

#[test]
fn the_stream_looks_at_the_clock_even_if_it_never_waits() {
    use std::io::Read;
    let rt = Runtime::new().unwrap();
    let budget = Duration::from_millis(100);
    let t = Instant::now();
    let clock = crate::stream::CallClock { until: Instant::now() + budget, budget, last: false };
    // Always has data, so reading it is never pending. Empty lines, so it isn't too long either.
    let endless = tokio::io::join(tokio::io::repeat(b'\n'), tokio::io::sink());
    let mut s = crate::stream::BlockingStream::new(endless, rt.handle().clone(), Arc::new(Mutex::new(clock)), 1000);
    while s.read(&mut [0; 100]).is_ok() {
        assert!(t.elapsed() < Duration::from_secs(5), "still reading");
    }
    assert!(t.elapsed() >= budget);
}

#[test]
fn nothing_listening_is_a_connect_error_and_is_retried() {
    let m = mock(honest);
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let d = Arc::new(Local { port, dials: Mutex::new(vec![]) });
    let e =
        NymElectrum::with_dial(d.clone(), m.rt.handle().clone(), m.server(), Trust::PublicCa, fast()).err().unwrap();
    assert!(matches!(e, Error::Connect { .. }), "{e}");
    assert_eq!(d.dials.lock().unwrap().len(), 3);
}

#[test]
fn a_broadcast_is_never_repeated() {
    let m = mock(|_, method| if method.contains("broadcast") { Act::Cut } else { Act::Honest });
    let c = m.pinned();
    c.transaction_broadcast(&chain().txs[0]).unwrap_err();
    assert_eq!(m.count("blockchain.transaction.broadcast"), 1);
    c.ping().unwrap();
}

#[test]
fn the_deadline_for_everything_holds() {
    let m = mock(|_, method| if method == "blockchain.scripthash.get_history" { Act::Stall } else { Act::Honest });
    let c = m.pinned();
    c.set_deadline(Some(Instant::now() + Duration::from_millis(300)));
    let t = Instant::now();
    let mut w = watch_only(BIP84, None, Network::Bitcoin).unwrap();
    let e = text(sync(&BdkElectrumClient::new(c), &mut w, 20));
    assert!(e.contains("time budget"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_single_threaded_runtime_is_refused_instead_of_hanging() {
    let m = mock(honest);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let e = NymElectrum::with_dial(m.dial(), rt.handle().clone(), m.server(), Trust::Pin(m.fingerprint), fast())
        .err()
        .unwrap();
    assert!(matches!(e, Error::Input(_)));
}

// --- hostile answers: an error every time, no panic, no hang ---

#[test]
fn hostile_answers_are_errors() {
    let c = chain();
    let h = serialize_hex(&c.headers[10]);
    let rich = |value: u64, n: usize| {
        let w = watch_only(BIP84, None, Network::Bitcoin).unwrap();
        let s = w.peek_address(KeychainKind::External, 0).address.script_pubkey();
        serialize_hex(&tx(elsewhere(8), &vec![(s, value); n]))
    };
    let lies: Vec<(&'static str, Value)> = vec![
        ("server.version", json!(null)),
        ("server.version", json!([])),
        ("blockchain.headers.subscribe", json!({ "height": 4294967295u64, "hex": h })),
        ("blockchain.headers.subscribe", json!({ "height": 18446744073709551615u64, "hex": h })),
        ("blockchain.headers.subscribe", json!({ "height": -1, "hex": h })),
        ("blockchain.headers.subscribe", json!({ "height": 10, "hex": "00" })),
        ("blockchain.headers.subscribe", json!({ "height": 99_999_999, "hex": h })),
        ("blockchain.block.headers", json!({ "count": 1000, "hex": h, "max": 2016 })),
        ("blockchain.block.headers", json!({ "count": 0, "hex": "", "max": 2016 })),
        ("blockchain.block.headers", json!({ "count": 18446744073709551615u64, "hex": "", "max": 2016 })),
        ("blockchain.block.headers", json!({ "count": 1, "hex": "zz", "max": 2016 })),
        ("blockchain.block.headers", json!({ "count": 1, "headers": ["00"], "max": 2016 })),
        ("blockchain.block.headers", json!({ "count": 1, "headers": [h], "max": 2016 })),
        ("blockchain.block.headers", json!([])),
        ("blockchain.scripthash.get_history", json!({})),
        ("blockchain.scripthash.get_history", json!([{ "height": 5, "tx_hash": "00" }])),
        ("blockchain.scripthash.get_history", json!([{ "height": 5, "tx_hash": Txid::from_byte_array([7; 32]) }])),
        ("blockchain.transaction.get", json!("")),
        ("blockchain.transaction.get", json!("zz")),
        ("blockchain.transaction.get", json!(rich(u64::MAX, 1))),
        ("blockchain.transaction.get", json!(rich(u64::MAX / 2 + 1, 2))),
        ("blockchain.transaction.get", json!(rich(Amount::MAX_MONEY.to_sat(), 2))),
        ("blockchain.transaction.get_merkle", json!(null)),
    ];
    for (method, lie) in lies {
        let shown = format!("{method} {}", lie.to_string().chars().take(80).collect::<String>());
        let m = mock(move |_, q| if q == method { Act::Lie(lie.clone()) } else { Act::Honest });
        let mut w = watch_only(BIP84, None, Network::Bitcoin).unwrap();
        let t = Instant::now();
        let r = m
            .client(Trust::Pin(m.fingerprint))
            .map_err(electrum_client::Error::from)
            .and_then(|c| sync(&BdkElectrumClient::new(c), &mut w, 20));
        assert!(r.is_err(), "{shown}: {r:?}");
        assert!(t.elapsed() < Duration::from_secs(8), "{shown}: {:?}", t.elapsed());
    }
}

#[test]
fn false_merkle_proofs_and_heights_do_not_confirm_anything() {
    let some = Txid::from_byte_array([7; 32]);
    for lie in [
        json!({ "block_height": 5, "merkle": [some], "pos": 1 }),
        json!({ "block_height": 5, "merkle": [some, some], "pos": 0 }),
        json!({ "block_height": 5, "merkle": vec![some; 1000], "pos": u64::MAX }),
    ] {
        let m = mock(move |_, q| if q.ends_with("get_merkle") { Act::Lie(lie.clone()) } else { Act::Honest });
        let s = m.sync().unwrap();
        assert_eq!(s.balance.confirmed.to_sat(), 0, "{s:?}");
    }
}

#[test]
fn a_wrong_transaction_is_not_believed() {
    // Pays the wallet, but isn't the transaction with the id that was asked for.
    let w = watch_only(BIP84, None, Network::Bitcoin).unwrap();
    let s = w.peek_address(KeychainKind::External, 0).address.script_pubkey();
    let fake = json!(serialize_hex(&tx(elsewhere(8), &[(s, 1_000_000)])));
    let m = mock(move |_, q| if q == "blockchain.transaction.get" { Act::Lie(fake.clone()) } else { Act::Honest });
    let r = m.sync();
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn junk_and_endless_lines_are_errors() {
    for junk in
        [vec![b'x'; 10], vec![0xff; 100], b"{}".to_vec(), b"null".to_vec(), b"{\"id\":99999,\"result\":1}".to_vec()]
    {
        let m = mock(move |_, q| if q == "server.ping" { Act::Bytes(junk.clone()) } else { Act::Honest });
        let c = m.pinned();
        let t = Instant::now();
        assert!(c.ping().is_err());
        assert!(t.elapsed() < Duration::from_secs(8));
    }
    let m = mock(|_, q| if q == "server.ping" { Act::Bytes(vec![b' '; 300_000]) } else { Act::Honest });
    let limits = Limits { max_message: 100_000, ..fast() };
    let c =
        NymElectrum::with_dial(m.dial(), m.rt.handle().clone(), m.server(), Trust::Pin(m.fingerprint), limits).unwrap();
    let e = text(c.ping());
    assert!(e.contains("longer than 100000 bytes"), "{e}");
    assert_eq!(c.connections(), 1, "not asked again");
}

#[test]
fn deeply_nested_json_does_not_overflow_the_stack() {
    let m = mock(|_, q| if q == "server.ping" { Act::Bytes(vec![b'['; 1_000_000]) } else { Act::Honest });
    assert!(m.pinned().ping().is_err());
}

#[test]
fn a_server_for_another_network_is_named_as_such() {
    let m = mock(honest);
    let d = "wpkh(tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M/<0;1>/*)";
    let mut w = watch_only(d, None, Network::Signet).unwrap();
    let e = text(sync(&BdkElectrumClient::new(m.pinned()), &mut w, 20));
    assert!(e.contains("another network"), "{e}");
}

// --- descriptors and addresses ---

/// Strings with the form of private keys, made up on the spot: no real key, not even a public test one, is in here.
fn made_up_private_keys() -> Vec<String> {
    use bdk_wallet::bitcoin::{bip32::Xpriv, NetworkKind, PrivateKey};
    let k = [0x42u8; 32];
    vec![
        Xpriv::new_master(NetworkKind::Main, &k).unwrap().to_string(),
        Xpriv::new_master(NetworkKind::Test, &k).unwrap().to_string(),
        PrivateKey::from_slice(&k, NetworkKind::Main).unwrap().to_wif(),
        PrivateKey::from_slice(&k, NetworkKind::Test).unwrap().to_wif(),
    ]
}

#[test]
fn private_descriptors_are_refused_and_not_quoted() {
    for key in made_up_private_keys() {
        let tail = if key.len() > 60 { "/<0;1>/*" } else { "" };
        for d in [
            format!("wpkh({key}{tail})"),
            format!("wpkh([deadbeef/84h/0h/0h]{key}{tail})"),
            format!("wpkh({key}{tail}"),           // doesn't parse either
            format!("wpkh({key}{tail})#aaaaaaaa"), // wrong checksum
        ] {
            assert!(has_private_key(&d));
            for (main, change) in [(d.as_str(), None), ("wpkh(xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/0/*)", Some(d.as_str()))] {
                let e = watch_only(main, change, Network::Bitcoin).unwrap_err().to_string();
                assert!(e.contains("private key"), "{e}");
                assert!(!e.contains(&key[4..20]), "quotes the key");
            }
        }
        // cut short: not a valid key any more, still not quoted
        let cut = &key[..key.len() - 3];
        let e = watch_only(&format!("wpkh({cut}{tail})"), None, Network::Bitcoin).unwrap_err().to_string();
        assert!(!e.contains(&key[4..20]), "quotes the key");
    }
    assert!(!has_private_key(BIP84));
}

#[test]
fn descriptor_mistakes_get_a_hint() {
    let e = |d: &str, c, n| watch_only(d, c, n).unwrap_err().to_string();
    assert!(e(&format!("{BIP84}#qqqqqqqq"), None, Network::Bitcoin).contains("checksum"));
    assert!(e(BIP84, None, Network::Signet).contains("signet"));
    assert!(e(BIP84, Some(BIP84), Network::Bitcoin).contains("change"));
    assert!(e("hello", None, Network::Bitcoin).contains("doesn't parse"));
    // one path only, and two separate ones
    let single = BIP84.replace("<0;1>", "0");
    watch_only(&single, None, Network::Bitcoin).unwrap();
    watch_only(&single, Some(&BIP84.replace("<0;1>", "1")), Network::Bitcoin).unwrap();
}

#[test]
fn server_names() {
    let s = Server::parse("ssl://Electrum.Example.org:50002").unwrap();
    assert_eq!(s.to_string(), "electrum.example.org:50002");
    for bad in [
        "example.org",
        "example.org:",
        ":50002",
        "example.org:0",
        "example.org:99999",
        "a b:1",
        "[::1]:50002",
        "http://x:1",
    ] {
        assert!(Server::parse(bad).is_err(), "{bad}");
    }
    assert!(Server::parse("tcp://example.org:50001").unwrap_err().to_string().contains("TLS"));
}
