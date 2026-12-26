# nymdial

Open TCP and TLS connections through the [Nym mixnet](https://nym.com) from inside your own process. There is no
`nym-socks5-client` to install, init and keep running, and no local proxy port that any program on the machine
could use. A Rust crate plus a small CLI, MIT. For BDK wallets, [`nymdial-bdk/`](nymdial-bdk/) syncs from Electrum over it.

```
nymdial exits                      # the IP Packet Router exits the nym-api offers right now
nymdial whoami                     # fetch an IP-echo page through the mixnet, show which Nym node the server saw
nymdial get https://blockstream.info/api/blocks/tip/height
nymdial resolve electrum.blockstream.info mempool.space
nymdial connect electrum.blockstream.info 50002 --tls     # stdin/stdout pipe, e.g. Electrum JSON-RPC
nymdial --dead-first whoami        # put a dead exit first and watch it fail over
```

```rust
let dialer = nymdial::Dialer::start(nymdial::Config::default()).await?;
let stream = dialer.connect_tls("blockstream.info", 443).await?;   // tokio AsyncRead + AsyncWrite
```

> **Status, 2026-12-23 (0.2.0): the stall on long connections is fixed upstream, and nymdial now builds on that
> fix.** On nym-sdk 1.21.6 to 4.0.0, an IPR tunnel stops receiving for good once one reply frame from the exit is
> lost. [nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416) skips the lost frame after 1.5 s; it was merged
> into nym's `develop` branch on 2026-12-23. In a same-day test, 3 of 10 tunnels on 4.0.0 still answered after two
> minutes, against 10 of 10 on the fixed code. Single requests still fail now and then: 9 of 162 on the fixed code.
> See "The stall, and the fix".
>
> **No crate release has the fix yet**, so nymdial depends on nym-sdk and nym-smolmix **by git, pinned to the merge
> commit** `551b68d3`. That is unreleased code. nymdial goes back to crates.io versions once a release has the fix.

## Why

A wallet that wants its traffic on the mixnet today has two options. It can ship or require
`nym-socks5-client`: a second binary the user installs, initialises and keeps running, which listens on a
local port. Or it can link Nym's Rust crates. Nym's own [`nym-smolmix`](https://docs.rs/nym-smolmix) already
does the hard part there: a userspace TCP/IP stack (smoltcp) over an IP Packet Router (IPR) exit gateway, with a
`TcpStream` that works with tokio, rustls, hyper and tonic.

What `nym-smolmix` does not do yet, and what a wallet needs before it can rely on it:

- **Names.** `tcp_connect` takes a `SocketAddr`. Resolving the host with the system resolver would hand every
  server name, with your IP, to your ISP or DNS provider. nymdial resolves names through the mixnet.
- **Exits that don't work.** `nym-smolmix` picks one exit at random, weighted by its directory score, and if
  that exit doesn't answer, setup fails after up to 75 s. In my first live runs (November, nym-sdk 1.21.6), 28 of 47
  exits completed the IPR handshake and then carried no traffic at all. nymdial tries exits one after another with a short budget
  each, checks every new tunnel with a real lookup before handing it out, and moves to a new exit when a running
  tunnel stops working.
- **Timeouts.** Without them, a stalled mixnet connect waits forever. Every step in nymdial has a budget, and
  errors say which step failed.

Nym added exit rotation and DNS-over-HTTPS to the browser build of smolmix (mix-fetch) in October 2026. nymdial
is the same idea for native Rust, written so a wallet can use it as a drop-in dialer.

## Use

```toml
[dependencies]
nymdial = { git = "https://github.com/apeirs/nymdial" }
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
```

Needs Rust 1.94 or newer (nym-sdk 4.0.0 pulls in sqlx 0.9.1, which asks for it). The first build compiles nym-sdk and
takes a few minutes (9 minutes with 12 jobs on my laptop).

What the git pin means for a library user:

- Cargo downloads the nym repository on the first build: about 410 MB in `~/.cargo/git`.
- If your own crate also uses `nym-sdk` or `nym-smolmix`, give it the same `git` and `rev`. With the crates.io 4.0.0
  next to it, Cargo builds both copies and their types don't match.
- crates.io doesn't accept git dependencies, so a crate that depends on nymdial can't be published there for now.

```rust
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dialer = nymdial::Dialer::start(nymdial::Config::default()).await?;
    println!("exit: {}", dialer.exit().unwrap().exit.label());          // e.g. "node 2871 (GR)"

    let mut s = dialer.connect_tls("blockstream.info", 443).await?;
    s.write_all(b"GET /api/blocks/tip/height HTTP/1.1\r\nHost: blockstream.info\r\nConnection: close\r\n\r\n").await?;
    let mut out = String::new();
    s.read_to_string(&mut out).await?;

    dialer.shutdown().await;
    Ok(())
}
```

What you get:

| Call | Returns |
|---|---|
| `Dialer::start(Config)` | reads the exit list, brings up a tunnel on the first exit that passes the health check |
| `connect(host, port)` | `nymdial::TcpStream` (tokio `AsyncRead + AsyncWrite`); `host` is a name or an IPv4 literal |
| `connect_tls(host, port)` | rustls stream, certificate checked against `host` with the Mozilla roots (webpki-roots) |
| `connect_tls_alpn(host, port, &[b"h2"])` | the same, offering ALPN (HTTP/2, gRPC) |
| `resolve(host)` | IPv4 addresses, resolved through the mixnet |
| `rotate()` | moves to a different exit now (a fresh mixnet identity and exit, for example per broadcast) |
| `check()` | runs the health check now and fails over if it fails |
| `exit()`, `attempts()` | the exit in use (node id, country, IPs, setup time) and every exit tried so far |

Plugging the stream into other libraries:

- **HTTP (Esplora, mempool.space, block explorers):** `hyper::client::conn::http1::handshake(TokioIo::new(stream))`.
  `nymdial get` does exactly this (`src/bin/nymdial.rs`, `http_get`).
- **Electrum over TLS:** `connect_tls(host, 50002)`, then newline-delimited JSON-RPC. Many Electrum servers use
  self-signed certificates, which `connect_tls` rejects; for those, use `connect` and your own rustls config
  (pin the certificate, as Electrum clients do). [`nymdial-bdk`](nymdial-bdk/) does that for BDK wallets.
- **gRPC (lightwalletd):** `connect_tls_alpn(host, 443, &[b"h2"])` inside a tonic `Endpoint::connect_with_connector`
  service.

The CLI is the reference for each pattern (`get`, `whoami`, `connect --tls`, `bench`).

### From other languages: `nymdial connect --events`

Programs that aren't written in Rust can run `nymdial connect HOST PORT --events` as a child process, one per
connection, and talk to the server over its stdin and stdout. mixpool (Python) and zecmix (Go) do this.

- Give the child one end of a socketpair as both stdin and stdout, and keep the other end: it is then an
  ordinary socket for your HTTP, TLS or gRPC library (TLS stays in your process, end to end with the server).
- With `--events`, stderr carries one JSON object per line: an `attempt` per exit tried, then
  `{"event":"connected","exit":{"node_id":..,"country":..,"ips":[..]},"tunnel_s":..,"connect_s":..}` once the
  stream is open, or `{"event":"error","step":"exit|dns|tcp|tls|directory|input","message":..}`. Other lines
  are the human log. Wait for `connected` before you count the stream as open.
- `HOST` is passed unresolved; nymdial looks it up with DoH through its own tunnel.
- The process exits when the server closes the stream. Closing your end ends its stdin; the write side is then
  shut down and the reply still read to the end.
- Each process is a new ephemeral mixnet client, so each connection gets a fresh Nym identity and its own exit
  draw. That costs a tunnel setup (typically 5-15 s) per connection.

## What happens on a connect

1. **Exit list.** At start, nymdial reads two documents from the nym-api (`skimmed/exit-gateways/all` and
   `nym-nodes/described`). It keeps the nodes that hold the exit role in this epoch, support the IPR, announce an
   IPR address on their own gateway, and run a release that speaks IPR v9 (≥ 1.30.0). That is the same filter as
   nym-sdk's own discovery, plus node ids, countries and IPs, which nym-sdk doesn't keep. The list is fetched over
   the clearnet, as every Nym client fetches its topology: it tells the API that you use Nym, nothing about where
   you connect.
2. **Order.** The exits are put in a random order weighted by directory performance, without repeats
   (Efraimidis-Spirakis): better exits tend to come first, every allowed exit appears once, and two users don't
   walk the list in the same order. You can filter by country (`selection.countries`), skip low scores
   (`selection.min_performance`), exclude exits, or pin exits to try first (`exits`, with `pinned_only` to use
   nothing else).
3. **Tunnel.** For each exit in turn: a new ephemeral mixnet client (new identity, random entry gateway), then
   the IPR handshake (`nym_smolmix::Tunnel::new_with_ipr`). Each exit gets `attempt_timeout` (45 s), which
   covers the health check too. An attempt that runs over isn't cancelled half-way (a mixnet client dropped
   mid-handshake can leave tasks behind). It finishes in the background, and if it comes up late, nymdial shuts
   it down.
4. **Health check.** The tunnel must carry a real DNS-over-HTTPS lookup (TCP, TLS and HTTP/2 to a resolver,
   then one query) within 12 s per resolver, at most two resolvers. An exit that passes the IPR handshake but
   drops everything after it fails here, not on your first real connection. The resolver connection stays open,
   so the first real lookup is warm.
5. **DNS.** Names are resolved with DNS-over-HTTPS (RFC 8484) through the tunnel. The resolvers are Quad9
   (`9.9.9.9`) and Cloudflare (`1.1.1.1`), dialed at those pinned IPs and verified by
   hostname, over HTTP/2 connections that stay open. Queries carry ID 0, no client subnet, no cookie, and are
   padded to 128 bytes (RFC 8467). Answers are cached for their TTL (30 s to 1 h). NXDOMAIN is final; if every
   resolver fails, that counts against the tunnel, not the name.
6. **Connect.** If the tunnel has been quiet for 10 s, a quick DoH probe first, and a new exit if it fails
   (see "The stall, and the fix"). Then TCP through the tunnel within `connect_timeout` (30 s). If it times out,
   nymdial runs the health check. If the tunnel fails it (or the tunnel's channel is closed), nymdial moves to the next exit
   and tries the connect once more. If the tunnel is fine, the error is yours: the server is down, or the
   exit policy blocks the port.

## Proof it works (live, Nym mainnet, 2026-11-08, nymdial 0.1.0 on nym-sdk 1.21.6)

Raw output of every run is in `examples/`. These are the November runs, before the upstream fix; the December runs on
0.2.0 are in the next section.

Every "the server saw" line below is an IP-echo service answering through the mixnet, with the IP looked up in
the nym-api node list. My own IP never appeared.

| Run | What happened |
|---|---|
| `whoami` | exit node 2205 (FR) up in 9.3 s incl. health check; Cloudflare saw 103.82.101.72 = **Nym node 2205**; DNS+TCP+TLS 4.4 s, request 0.7 s; 15.2 s wall in all |
| `whoami --rotate` | node 3464 (AT) in 9.9 s, Cloudflare saw 188.137.153.141 = node 3464; `rotate()` to node 3092 (FR) in 5.4 s, then saw 87.106.222.6 = node 3092 |
| `--dead-first whoami` | the forced dead exit (a real IPR client key on a gateway it isn't registered at) timed out at 30 s; node 2296 (IN) came up in 6.0 s; Cloudflare saw 64.227.155.82 = node 2296 |
| `drill` (tunnel killed under the dialer) | request on node 2871 (GR) ok (saw 85.113.71.124 = node 2871); after the kill, the next connect timed out, the health check failed, two exits failed their checks, node 1791 (ES) came up and the same call returned HTTP 200 from 5.188.181.140 = node 1791, **185 s** after it started |
| `bench` Esplora (`blockstream.info/api/blocks/tip/height`) | 2 of 5 requests ok (8.4 s on a fresh tunnel); the others hit dead tunnels and failovers |
| `bench --interval 15` (api.ipify.org) | 5 of 8 ok; one tunnel (node 2570) served 4 requests over about 70 s, 3.3-15 s each, then stopped receiving |
| `connect electrum.blockstream.info 50002 --tls` | **failed**: 6 exits in a row came up and then failed the health check |

Over the morning runs: **16 of 47 exit attempts gave a working tunnel**, 28 completed the IPR handshake and
then carried nothing (not one DoH answer, even with a 60 s budget per resolver on a re-check), and 3 didn't
answer the handshake in time. Most of those "dead exits" were the stall described below, hitting before the first
answer. In the afternoon, stock nym-sdk: 11 of 18 exit attempts passed the health check, 7 of 8 `whoami` runs
succeeded, and a 12-request soak got 11 of 12 answered thanks to the liveness failover. The same runs with the
SDK patched to skip lost frames: **10 of 10 exits passed on the first try, 8 of 8 `whoami` runs and 24 of 24
soak requests succeeded**, each soak on a single exit for about 160 s. A working tunnel came up in a median 8.4 s (5.0-12.7 s) including the health check. On
a warm tunnel, a new HTTPS connection (DoH lookup, TCP, TLS) took 2-4.5 s and a request 0.6-1 s.

The network-requester path for comparison (`nymdial whoami-nr`: nym-sdk's in-process `Socks5MixnetClient`):
setup 1.3-4 s, an HTTPS GET in 2-2.7 s in two runs (api.ipify.org saw 45.154.206.253 = Nym node 2284). In a
third run, `NetworkRequesterSelector::any()` picked a requester on a gateway that isn't in the current topology
("no node with identity … is known"), and nothing could be sent at all. It chooses from all 892 described
nodes, not only the active ones.

## The stall, and the fix

**Symptom, on nym-sdk 1.21.6 to 4.0.0.** The handshake succeeds, packets flow both ways, then inbound stops for good
while outbound goes on. Nothing returns an error, so the app sees a stalled connection.

**Cause.** The IPR wraps every reply in a stream frame with a sequence number, and nym-sdk's `MixnetStream` delivers
frames strictly in order. A missing frame was only skipped when a large backlog had piled up behind it (256 frames in
1.21.6, 8 MiB in 4.0.0), which a tunnel with a few TCP connections never reaches. So one reply frame lost in the mixnet
blocked every frame after it. Report, logs and an experimental patch:
[nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400).

**Fix.** [#7416](https://github.com/nymtech/nym/pull/7416), merged 2026-12-23: an IPR tunnel skips a missing frame once
later ones have waited 1.5 s, and TCP inside the tunnel retransmits what was in it.

**Measured, 2026-12-23.** `src/bin/smolmix_repro.rs` is a loop on raw nym-smolmix with no nymdial code: open a tunnel,
then a plain-HTTP request to Cloudflare every 5 s by IP, up to 120 s, stop after two failures in a row. Ten pairs of
tunnels, one on crates.io 4.0.0 and one on the fixed commit, started 2 s apart, all ten reported:

| Pair | 4.0.0: requests ok / failed, last answer, end | `551b68d3`: ok / failed, last answer, end | frames skipped |
|---|---|---|---|
| 1 | 3 / 2, 16 s, **stalled** | 14 / 1, 123 s, full 2 min | 4 |
| 2 | 0 / 2, never, **stalled** | 10 / 3, 112 s, full 2 min | 3 |
| 3 | 4 / 2, 22 s, **stalled** | 16 / 1, 117 s, full 2 min | 2 |
| 4 | 1 / 2, 1 s, **stalled** | 18 / 0, 121 s, full 2 min | 2 |
| 5 | 14 / 1, 117 s, full 2 min | 17 / 0, 115 s, full 2 min | 2 |
| 6 | 5 / 3, 52 s, **stalled** | 18 / 0, 119 s, full 2 min | 1 |
| 7 | 6 / 2, 46 s, **stalled** | 14 / 1, 117 s, full 2 min | 2 |
| 8 | 6 / 2, 35 s, **stalled** | 16 / 1, 115 s, full 2 min | 2 |
| 9 | 17 / 0, 118 s, full 2 min | 15 / 1, 115 s, full 2 min | 4 |
| 10 | 18 / 0, 121 s, full 2 min | 15 / 1, 115 s, full 2 min | 3 |
| **Total** | **74 / 16, 3 of 10 full** | **153 / 9, 10 of 10 full** | **25** |

"Stalled" means two failures in a row (15 s timeouts, all of them), which ends the run. 4.0.0 doesn't log a missing frame,
so those logs show the stall, not its cause. To repeat it: `cargo run --release --bin smolmix_repro -- 1 5 120`; for the
other column, set both nym crates to `"=4.0.0"` in `Cargo.toml` first. Logs:
`examples/2026-12-23-repro-4.0.0.txt` and `examples/2026-12-23-repro-551b68d3.txt`.

The commit is 25 commits after the 4.0.0 release, and other changes are in it too (cover traffic, TLS provider). So this
compares the release with the fixed code, not the one patch by itself.

**nymdial 0.2.0 itself, same day:**

| Run | What happened |
|---|---|
| `whoami`, 10 runs in a row | 10 of 10 answered, each on the first exit tried, and each time the server saw that Nym exit's IP. Tunnel incl. health check 7.4-20.3 s (median 10.8 s), DNS+TCP+TLS 3.7-18.4 s (median 6.7 s), request 0.4-4.6 s (median 0.8 s). Six of the runs skipped a lost frame along the way |
| `connect electrum.blockstream.info 50002 --tls`, one connection held open | 613 s on node 2229 (JP): 37 of 37 `server.ping` calls answered, one every 15 s, median 1.2 s, slowest 4.3 s. One connection only, so this shows that it can last, not how often |

Logs: `examples/2026-12-23-whoami.txt` and `examples/2026-12-23-hold-tls.txt`.

**What can still go wrong.**

- The skip check runs when a frame arrives, so a gap can last longer than 1.5 s: in the 25 above, 1.5 to 6.2 s,
  median 2.7 s. Expect short pauses.
- Requests still fail now and then on a live tunnel: 9 of 162 in the table. Four got no answer within 15 s.
  In the other five the connection closed with no data and no error, four of them within about a second of a skipped
  frame. I haven't found the cause of those. Check that a reply is complete, and retry.
- The fix covers `nym_smolmix::Tunnel`, which nymdial uses. Streams opened directly with nym-sdk's `open_stream()` keep
  strict ordering.

**Liveness check in nymdial.** It stays, because an exit can also just go away. A tunnel that hasn't proved it is alive
for 10 s gets a quick DoH probe (8 s budget) before the next connect, and is replaced at once if the probe fails
(`Config::liveness_after`). It can't rescue a stream that is already open: **streams have no read timeout of their own,
so put a timeout on every read or request**, as the CLI does (30 s per HTTP exchange).

## Limits, plainly

- **IPv4 only.** The tunnel gets an IPv4 address from the IPR, and AAAA answers are not used (`nym-smolmix`
  limitation).
- **The exit sees where you connect.** It sees the destination IP and port, and with TLS the server name (SNI),
  but not the content. Plain HTTP is readable at the exit: use TLS.
- **One tunnel, one exit, one identity.** Every connection through a tunnel leaves from the same exit IP, so a
  server can link them to each other (not to you). Call `rotate()` between things that must not be linked, for
  example one exit per transaction broadcast.
- **What leaves outside the mixnet:** the nym-api directory fetch, and nym-sdk's own lookup of the entry
  gateway's hostname. Both say "this IP uses Nym", nothing more.
- **A dead tunnel gives no error.** nymdial probes a tunnel that has been quiet for 10 s before the next connect, and
  fails over when the probe fails. Streams already open on a dead tunnel are not moved to the new one. Put your own
  timeout on reads.
- **Exit policy.** Exits enforce the Nym exit policy, so some ports are refused at the exit. The common wallet
  ports (443, 50002) worked in these runs.
- **Unreleased dependency.** nymdial is pinned to one commit of nym's `develop` branch, not to a release, until a crate
  release has the stall fix (see "Use" for what that means in your own project).
- **Not audited.** It's a thin layer over Nym's crates (about 1,100 lines of library code, plus the CLI and
  tests), and it hasn't had an external review.

## Tests

`cargo test`: 24 unit tests and 1 doc test, all offline (no network): exit parsing against real nym-api records and the SDK's
filter rules, the weighted order (permutation, preference for performance, zero-score exits last, filters),
rotation with fake exits on a paused clock (a dead exit, a failing exit, the attempt cap, a late success that
must be shut down rather than leaked), DoH query building (ID 0, padding, no client subnet) and answer parsing
(CNAME chains, NXDOMAIN, SERVFAIL, garbage), the TTL cache, URL and IP parsing in the CLI, the `connect` pipe (returns when the server closes, half-closes when
the input ends) and the `--events` lines.

## License

MIT
