# Stream gap timeout with and without a timer, 29 December 2026

Twenty wallet syncs over the live mixnet, for [nymtech/nym#7565](https://github.com/nymtech/nym/pull/7565). They repeat the [runs of 27 December](../2026-12-27-gap-timer), which used the first version of that pull request.

- `*-develop.txt`: Nym's `develop` at [053a6e54c](https://github.com/nymtech/nym/commit/053a6e54c18c2dbe81a3bb22889266f64bb425d2), 10 runs.
- `*-fix.txt`: the pull request at [b475aade9](https://github.com/apeirs/nym/commit/b475aade9a32deb82e187d27853abf4e8b6e14df), 10 runs. Later commits on the PR up to 93b941b68 change only specification text.

Both are release builds of `nymdial-bdk` at 2ea3e304 (Rust 1.99.1) with the same lock file and the Nym crates taken from a local checkout.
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
| Gaps skipped | 571 | 509 |
| Wait past the 1.5 s timeout before the skip, median / max | 0.56 s / 40.3 s | 0.001 s / 0.003 s |
| Skipped frames that arrived later | 192 of 618 | 190 of 571 |
| Time per sync, median (range) | 396 s (88-833) | 267 s (83-340) |

To get the gaps and their waits (in seconds) from the logs, run this in this folder:

```sh
cat *-develop.txt | grep -oE 'frames waited [0-9.]+(ms|s)'
cat *-fix.txt | grep -oE 'frames waited [0-9.]+(ms|s)'
```

The network lost far fewer frames towards the end: the seven runs that started after 17:30 skipped at most 8 gaps each and took 83 to 126 s. Four of them were with the timer and three on `develop`, so the times per sync are not a clean comparison.
The runs don't show fewer failures: every sync finished with both builds.
