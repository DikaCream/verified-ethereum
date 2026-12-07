# Production Rust permutation counts for the pinned leanVM verifier (harness)

Supplementary harness for `research/notes/leanvm-rust-permutation-measurement.md` (verified-ethereum track).

- `instrument.patch` — applies to leanEthereum/leanVM@d3228718029c792de015f75f469624ba2ac8f080. Adds a counter in
  `crates/verifier/src/hash.rs::keccak_f` tagged by phase (seed, transcript duplex, Merkle root, bytecode IV, layout
  `tables()`), an op log (`a` absorb, `s` ordinary sample, `S` sample of a ground challenge, `g` grind,
  `[m q,w,h]` Merkle phase), and the `pcount` driver crate. No verifier logic changes; `cargo test -p verifier` passes.
- `pcount_main.rs` — the driver (also inside the patch): proves a Fibonacci or Keccak-chain program with the stable prover,
  verifies with `verify_execution`, round-trips `Proof::to_bytes`/`from_bytes` counting unpruning, and tampers one sibling.
- `check.py` — evaluates the credited formulas of PR #34 (transcript and Merkle) and PR #60 (unpruning) on the logs.
- `runall.sh` — the 32-proof grid; `grid.jsonl`, `grid.err` — raw output; `summary.json` — the note's table.

Reproduce: `git apply instrument.patch && cargo build --release -p pcount && ./runall.sh && python3 check.py grid.jsonl`.
Proofs are deterministic, so the numbers reproduce exactly (Rust 1.100.1, x86-64).
