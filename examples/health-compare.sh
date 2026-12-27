#!/usr/bin/env bash
# Does the exit health list make connecting faster? N pairs of fresh nymdial processes (default 10), one without the
# list and one with it, taking turns at going first. Each opens TLS to the same server and stops there.
#
#   examples/health-compare.sh [LIST [N [HOST PORT]]]
#
# LIST is a URL or a file; the default is the published list. "time" runs from the start of the process to the open
# connection: exit list, health list, tunnel, health check, DNS, TCP, TLS. "failed exits" are the ones tried first in vain; their
# node ids follow, and what nymdial did with the list.
set -euo pipefail
list=${1:-https://apeirs.github.io/nymdial/exits.json}
n=${2:-10} host=${3:-electrum.blockstream.info} port=${4:-50002}
nymdial=${NYMDIAL:-target/release/nymdial}
log=$(mktemp) times=$(mktemp)
pid=
trap '[ -z "$pid" ] || kill "$pid" 2>/dev/null || true; rm -f "$log" "$times"' EXIT
trap 'exit 130' INT TERM

now() { local t; t=$(date +%s%N); case $t in *N) t=${t%N}000000000 ;; esac; echo "$t"; } # older macOS: no %N, whole seconds

run() { # run PAIR without|with
  local opt=() start end result failed skipped which
  if [ "$2" = with ]; then opt=("--health=$list"); fi
  : >"$log" # now, not when the process below gets around to it: the last run's "connected" line would count
  start=$(now)
  # ${opt[@]+...}: the bash 3.2 that macOS has calls an empty array unbound; it has no `timeout` either
  "$nymdial" -v ${opt[@]+"${opt[@]}"} connect "$host" "$port" --tls --events </dev/null >/dev/null 2>"$log" &
  pid=$!
  local giveup=$((SECONDS + 400))
  # the process stays until the server hangs up; the clock stops at the "connected" line
  while kill -0 "$pid" 2>/dev/null && ! grep -q '"event":"connected"' "$log" && ((SECONDS < giveup)); do sleep 0.05; done
  end=$(now)
  if grep -q '"event":"connected"' "$log"; then result=connected; else result=FAILED; fi
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pid=
  failed=$(grep '"event":"attempt"' "$log" | grep -c '"ok":false' || true)
  # a run that gives up says how many it tried instead of listing them
  if [ "$result" = FAILED ]; then failed=$(grep -oE 'after [0-9]+ attempts' "$log" | head -1 | tr -dc 0-9 || true); fi
  skipped=$(grep -oE 'health list(: skipping| not used).*' "$log" | head -1 || true)
  which=$(grep '"event":"attempt"' "$log" | grep '"ok":false' | grep -oE '"node_id":[0-9]+' | cut -d: -f2 | paste -sd' ' - || true)
  if [ -n "$which" ]; then skipped="node $which${skipped:+; $skipped}"; fi
  awk -v p="$1" -v w="$2" -v r="$result" -v ms="$(((end - start) / 1000000))" -v f="$failed" -v s="$skipped" \
    'BEGIN { printf "%4d  %-8s %-10s %6.1f s  %2d failed exits  %s\n", p, w, r, ms / 1000, f, s }' | tee -a "$times"
}

echo "$host:$port, list: $list, started $(date -u +'%F %T') UTC"
for ((i = 1; i <= n; i++)); do
  if ((i % 2)); then run "$i" without; run "$i" with; else run "$i" with; run "$i" without; fi
done
sort -n -k 4,4 "$times" | awk '
  { n[$2]++; f[$2] += $6; if ($3 == "connected") t[$2, ++c[$2]] = $4 }
  function sum(w,  k) {
    k = c[w]
    printf "%-8s connected %d of %d, median %.1f s, slowest %.1f s, %d failed exits\n", w ":", k, n[w],
      k ? (t[w, int((k + 1) / 2)] + t[w, int(k / 2) + 1]) / 2 : 0, k ? t[w, k] : 0, f[w]
  }
  END { sum("without"); sum("with"); exit !(c["without"] + c["with"]) }' # nothing connected at all: exit code 1
