#!/usr/bin/env bash
# Four deterministic traces in a cyclic engine order. Run from repository root.
set -euo pipefail
out=${1:-stream-results}
mkdir -p "$out"
cargo build --locked --release --example run_benchmarks
runner="${CARGO_TARGET_DIR:-target}/release/examples/run_benchmarks"
engines=(explicit factorised indexed selective)
for i in 0 1 2 3; do
  seed=$((101+i))
  first=""
  for j in 0 1 2 3; do
    engine=${engines[$(((i+j)%4))]}
    dest="$out/$seed-$engine"
    args=(--seed "$seed" --engine "$engine" --topology stream --size 4 --steps 100 --csv "$dest.csv")
    if [[ -n "$first" ]]; then
      args+=(--replay "$first")
    else
      first="$dest.trace"
    fi
    "$runner" "${args[@]}"
  done
done
python3 scripts/plot_trials.py "$out/stream.svg" "$out"/{101,102,103,104}-{explicit,factorised,indexed,selective}.csv
