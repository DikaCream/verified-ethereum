#!/bin/bash
# Grid of real proofs: prove with the stable prover, verify with the instrumented production verifier.
cd /workspace/ethpq/vepc; : > grid.jsonl; : > grid.err
for spec in "fib 1000" "fib 10000" "fib 100000" "fib 1000000" "kec 8" "kec 64" "kec 512" "kec 4096"; do
  for r in 1 2 3 4; do
    ./target/release/pcount $spec $r >> grid.jsonl 2>> grid.err || echo "FAIL $spec $r" >> grid.err
    echo "$spec $r done" >&2
  done
done
