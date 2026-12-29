# Stream gap timeout with and without a timer, 27 December 2026

Twenty wallet syncs over the live mixnet, for a pull request to [nymtech/nym](https://github.com/nymtech/nym).

- `*-develop.txt`: Nym's `develop` at [053a6e54c](https://github.com/nymtech/nym/commit/053a6e54c18c2dbe81a3bb22889266f64bb425d2), 10 runs.
- `*-fix.txt`: the same commit plus [665bbf543](https://github.com/apeirs/nym/commit/665bbf543f7956b5b0b30758ca39ba9d92acccea), 10 runs.

Both are release builds of `nymdial-bdk` at 2ea3e304 with the same lock file and the Nym crates taken from a local checkout.
The runs went in two lanes at the same time (A and B). Each lane switched between the two builds, on one computer.
Exits were picked at random, so they differ between the builds. All 20 runs are here.

Each run was:

```sh
RUST_LOG='warn,nymdial=debug,nymdial_bdk=debug,nym_sdk=info,nym_sdk::mixnet::stream=trace,nym_smolmix=info' \
nymdial-bdk sync \
  --descriptor 'wpkh(xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)' \
  --server electrum.blockstream.info:50002
```

That is the public BIP 84 test wallet. The files hold the start and end time, the program's output and its log, with the colour codes removed.

| | `develop` | with the timer |
|---|---|---|
| Syncs that finished | 10 of 10 | 10 of 10 |
| Gaps skipped | 512 | 414 |
| Wait past the 1.5 s timeout before the skip, median / max | 1.46 s / 65.8 s | 0.001 s / 0.007 s |
| Time per sync, median (range) | 435 s (243-1,099) | 222 s (173-623) |

To get the gaps and their waits (in seconds) from the logs, run this in this folder:

```sh
cat *-develop.txt | grep -oE 'frames waited [0-9.]+(ms|s)'
cat *-fix.txt | grep -oE 'frames waited [0-9.]+(ms|s)'
```

The runs don't show fewer failures: every sync finished with both builds.
