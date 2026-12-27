# nymdial-bdk

Sync a [BDK](https://bitcoindevkit.org) wallet from an Electrum server through the [Nym mixnet](https://nym.com). The
server sees the address of a Nym exit instead of yours. There is no proxy to install or run: the mixnet client runs
inside the process, through [nymdial](../README.md).

- A program, `cargo run --release -p nymdial-bdk -- sync`: it syncs a watch-only descriptor and prints the balance and
  the exit it used.
- A library: `NymElectrum` implements electrum-client's `ElectrumApi`, so `BdkElectrumClient::new(..)` takes it as is.
- TLS always, with a pinned certificate for self-signed servers.
- The connection to the server never goes around the mixnet. If the mixnet doesn't work, the sync fails.

## Sync a descriptor

You need Linux or macOS, Rust 1.94 or newer, a C compiler and git. In a clone of this repository:

```sh
cargo run --release -p nymdial-bdk -- sync \
  --descriptor 'wpkh(xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)' \
  --server electrum.blockstream.info:50002
```

That is the public BIP 84 test descriptor: empty now, but with 287 old transactions (on 2026-12-26). On a slow day a sync
can take 13 minutes, see [Measured](#measured). The output:

```
starting the mixnet client ...
exit node 2045 (DE), 37.120.162.20, up after 11.8 s; syncing with electrum.blockstream.info:50002 ...
balance       0 sat (0.00000000 BTC)
              confirmed 0, unconfirmed 0, immature 0
transactions  287 (unspent outputs: 0)
height        981693 on bitcoin
server        electrum.blockstream.info:50002, certificate valid under the public CAs
              sha256 36:EB:58:50:F2:7E:96:72:59:B8:5A:8A:DE:37:58:8F:FA:06:0B:22:D8:CE:C5:DF:40:A3:2D:50:3C:9B:44:7A
exit          node 2045 (DE), 37.120.162.20
time          90.6 s (11.8 s of it to start the mixnet client), 1 connection to the server
```

The first build downloads about 410 MB (the nym repository), needs about 4 GB of disk, and took 9.5 and 12.5 minutes in
two tries on a laptop that was busy with other work.

For a descriptor with money on it, try the key that was paid for block 9 in 2009. It still holds 18 BTC:

```sh
cargo run --release -p nymdial-bdk -- sync --server electrum.blockstream.info:50002 \
  --descriptor 'pk(0411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3)'
```

| Option | |
|---|---|
| `--descriptor-file FILE` | read the descriptor from a file (`-` for standard input) |
| `--change-descriptor` | for the change addresses, if the descriptor doesn't have both paths as `<0;1>` |
| `--network` | `bitcoin` (default), `testnet4` or `signet` |
| `--pin SHA256`, `--tofu` | for self-signed servers, see below |
| `--timeout S`, `--max-time S` | seconds for one answer (180) and for everything (1800) |
| `--exit ID`, `--country XX` | choose the mixnet exit |
| `--json` | print one JSON object |

`cargo run --release -p nymdial-bdk -- sync --help` has the rest.
A descriptor with a private key in it is refused before anything is sent, and is never printed.

## Self-signed servers

Many Electrum servers sign their own certificate. The default (public CAs) refuses those, so give the fingerprint you
expect:

```sh
cargo run --release -p nymdial-bdk -- sync --descriptor ... --server electrum.emzy.de:50002 \
  --pin AE:52:A2:30:7C:B9:87:80:24:B6:1D:BF:94:8D:3A:AC:8F:EA:70:5D:FE:FE:56:2C:C6:21:91:B6:99:5C:48:CC
```

(Seen by me on 2026-12-26. Don't rely on a fingerprint from a README.)

**Where to get it.** Best from the operator, over another channel. For your own server:
`openssl x509 -in cert.pem -noout -fingerprint -sha256`. Otherwise run `sync` without `--pin` a few times with different
`--country` values: each refusal shows the certificate as seen through that exit. If several exits show the same one, no
single exit made it up, but someone close to the server still could have.

**`--tofu`** accepts the first certificate, stores its fingerprint in `~/.config/nymdial-bdk/pins.json`, and refuses any
other from then on. That first connection is unprotected.

Any other certificate ends the sync before anything is sent to the server, and the message shows both fingerprints.

With a pin, the certificate's name, dates and issuer don't matter, but the server still has to prove that it holds the
certificate's key, so a copied certificate isn't enough. Old X.509 v1 certificates work too. Servers that renew their
certificate every few months (Let's Encrypt) are better used without a pin.

## As a library

```toml
[dependencies]
nymdial-bdk = { git = "https://github.com/apeirs/nymdial" }
```

```rust
let rt = tokio::runtime::Runtime::new()?;       // the mixnet client runs on this; BDK's calls stay blocking
let dialer = Arc::new(rt.block_on(nymdial::Dialer::start(nymdial::Config::default()))?);

let server = Server::parse("electrum.blockstream.info:50002")?;
let electrum = NymElectrum::connect(dialer.clone(), rt.handle().clone(), server, Trust::PublicCa, Limits::default())?;
let client = BdkElectrumClient::new(electrum);  // from bdk_electrum 0.24

let update = client.full_scan(wallet.start_full_scan().build(), 20, 20, false)?;
wallet.apply_update(update)?;
```

- For self-signed servers: `Trust::Pin(fingerprint)` or `Trust::FirstUse(PinStore::new(path))`.
- A dead connection is replaced and the call repeated, but **a broadcast is never repeated**: the server may have the
  transaction already, so look it up before you send it again.
- `set_deadline` limits a whole sync. Without it, a server can drag one out for as long as it likes.
- From async code, call it in `spawn_blocking`.

It works with bdk_wallet 3.2 and bdk_electrum 0.24. The doc comments have the rest.

## What is hidden, and what isn't

Nym hides your IP address from the server, and hides from your internet provider which server you use. The provider can
still see that you use Nym. The exit sees which server you connect to and how much data flows, but not the content.

**The Electrum server still learns your wallet.** A sync asks about all your addresses on one connection, so the server
can tell that they belong together, and sees their balance and history. It recognises them when you come back, whichever
exit you use. If that matters to you, use your own server.

**What goes outside the mixnet:** nymdial reads the list of exits from the nym-api, and the Nym client talks to its entry
gateway and to Nym's API. For the names of those Nym hosts it also asks public DNS resolvers (Cloudflare, Quad9) directly.
The Electrum server's name is only looked up through the mixnet.

**What the server is believed on.** Transactions are checked against their id, and confirmed ones against the block header
(Merkle proof). Proof of work isn't checked, so a dishonest server can leave transactions out or show payments that don't
exist. A server can also be far behind: compare the printed height with a block explorer. If a balance matters, ask a
second server.

## Limits

- `sync` keeps nothing: every run scans the whole wallet again.
- A slow or hostile server can use up the time until `--max-time`.
- If a connection dies without a word, the program notices after 180 s and prints nothing until then; three in a row take
  9 minutes or more. A broadcast can wait that long too.
- Exits are IPv4 only (as in nymdial), and servers without TLS or on `.onion` don't work.
- nym-sdk comes from git until a release has the fix nymdial needs, so this crate can't be on crates.io yet.

## Measured

On 2026-12-26, with the BIP 84 descriptor above: a full scan of 41 used addresses with 287 transactions. A new process and a
randomly drawn exit each time.

| Server | Runs | Synced | Time: median (range) |
|---|---|---|---|
| electrum.blockstream.info:50002, CA-signed | 10 | 10 | 76 s (64-212 s) |
| electrum.emzy.de:50002, self-signed, `--pin` | 5 | 5 | 73 s (69-165 s) |

Every run gave 0 sat and 287 transactions, the same as mempool.space's explorer. The times include 6 to 17 s to start the mixnet
client. In the 212 s run two answers took longer than 30 s, the limit then, and the sync reconnected twice before it finished. Other builds
and syncs ran on the same laptop during part of the runs. The speed depends mostly on the exit: if a sync is slow, run it
again for another one.

**On a slow day.** On 2026-12-27 from 08:00 to 08:50 CET the same sync from blockstream.info worked 10 of 10 times, over 10
different exits, with 289 transactions each time, but took 501 s (median; 310-793 s). Two of these ran side by side, with
other syncs on the same laptop. The first batch of transactions is 260 kB, and that answer alone took 39 to 135 s in seven
logged runs. In 2 of the 10 runs one answer took longer than even the new 180 s and was asked for again. With the earlier
limits (30 s for an answer, 600 s for everything) 21 of 24 syncs failed that morning.

## Tests

`cargo test -p nymdial-bdk` needs no network after the build. A mock Electrum server on localhost plays the changed and the
copied certificate, the cut connection, the stalled answer, and about 30 kinds of hostile answers. `tests/live.rs` goes
through the real mixnet and kills the tunnel just before the scan; run it with `-- --ignored`.

MIT.
