# EIP-8288 `get_deps_hash` does not bind the scheme byte: an executable scheme-confusion attack

Track `verified-ethereum`, Target 6 / EIP-8288 integration. Non-formal. Defensive research on a draft EIP; nothing here is a deployed mainnet contract.

## Pins

- `ethereum/EIPs` `EIPS/eip-8288.md` blob `4478997e2df763c121921fc63f160c948a1b91e1` (tree `2349232722d54d6f82db4ac339e05afa93b9aaff`, 2026-12-06). Line numbers below refer to that blob.
- leanVM claim binding for contrast: `leanEthereum/leanVM@d3228718` `claim_list_digest` / separate XMSS and SPHINCS lists (`crates/aggregation/src/statement.rs`).
- PoC: https://github.com/DikaCream/verified-ethereum/tree/e58af98945b07c5638c104108824fdc7fe1fb523 (`scheme_confusion.py`). DEPS_HASH is instantiated as Keccak-256 so digests are concrete; the preimage-level bug does not depend on that choice.

## Claim

**The public commitment `get_deps_hash` (L159–162) hashes only `data_hash || verification_key_hash` per dependency.** The scheme byte that the 96-byte wire triple carries at offset 31 (L62, L92) is not in the preimage. Therefore:

1. `(LEANSPHINCS=0x10, H, P)` and `(LEANSTARK=0x11, H, P)` have the same single-dependency digest for every `(H, P)`.
2. The recursive STARK's closing check `get_deps_hash(filtered_deps) == deps_hash` (L208) does not bind which scheme was verified for each `(H, P)` pair.
3. When the circuit admits `LEANSTARK_SCHEME` verification (already present in the pseudocode at L186–187), a prover can satisfy a `block_deps_hash` that a client computed from leanSPHINCS dependencies by verifying a leanSTARK on the same `(H, P)` instead of a leanSPHINCS signature.
4. As a corollary of (1), `filterDiscards` (L201–205), which keys discards by `get_deps_hash([d])`, removes a SPHINCS triple whenever it removes a STARK triple with the same `(H, P)`.

This is a statement-binding failure of the EIP's own public input, in the same sense that a PCS opening which does not bind a verification key fails to bind its claims. It is not a claim about hash collisions, and it is not a claim that no adapter between leanVM and EIP-8288 can exist.

## Executable evidence

`python3 scheme_confusion.py` (stdlib + pycryptodome) prints `ALL_PASS` and the following concrete values for `H = 0x11…11`, `P = 0x22…22`:

| Fact | Result |
| --- | --- |
| 1. `get_deps_hash([(0x10,H,P)]) == get_deps_hash([(0x11,H,P)])` | both `3e92e0db88d6afea9edc4eedf62fffa4d92bcdfc310dccbe943747fe8302e871` |
| 1. preimage (64 B) | `1111…11 \|\| 2222…22` (no scheme byte) |
| 2. block requiring SPHINCS(H,P) vs STARK-only verification of (H,P) | same `block_deps_hash` |
| 3. `filter_discards([SPHINCS, STARK], discards=[STARK])` | `[]` (SPHINCS removed too) |
| 4. dedup keeps both full triples | two-scheme digest `42e656927e9f3f0c…cb3e` ≠ single-scheme digest |
| 5. wire96 differs only at byte 31 | `0x10` vs `0x11`; bytes 32..95 identical |

SHA-256 prefix of `scheme_confusion.py`: `23cbd56a64c71b1f`.

## Why this is load-bearing

- **Block validity (L229–232)** requires `block_deps_hash = get_deps_hash(dependencies(block))` and that the recursive STARK verify against that hash. Clients build `dependencies(block)` from frame triples that include the scheme (L96–106). The proof's public input only sees the scheme-free digest. So the client's scheme choice is not what the proof is checked against.
- **The circuit already branches on scheme (L182–189).** Direct deps are verified as SPHINCS or STARK. The closing hash check does not confirm that the scheme used in verification matches the scheme in `dependencies(block)`.
- **Frame reservation is not a fix.** L75 says a frame with `LEANSTARK_SCHEME` is invalid "until `get_deps_hash` is defined for it." Defining it as the same tag-dropping formula (the only formula in the file) re-enables the confusion. The reservation blocks STARK triples at the frame parser; it does not change L159–162, and the recursive private-input path (L186–187, L197) already names STARK verification.
- **leanVM does not have this confusion internally.** It binds XMSS and SPHINCS claims in separate digest components (`claim_list_digest` per scheme). The bug appears at the EIP-8288 aggregation surface where both schemes share one list and one hash that drops the discriminator.

## Suggested fix

Include the scheme in every hashed chunk, for example

```
get_deps_hash(deps) = DEPS_HASH(concat([
    bytes([t.scheme]) + t.data_hash + t.verification_key_hash
    for t in deps
]))
```

or a 32-byte left-padded scheme word if the circuit prefers 32-byte limbs. Then (0x10,H,P) and (0x11,H,P) get different digests, filterDiscards becomes scheme-exact, and a STARK verification cannot satisfy a SPHINCS-required `block_deps_hash`. Re-run `scheme_confusion.py` with that preimage: FACT1 and FACT2 fail (as they should), FACT3 keeps SPHINCS when only STARK is discarded.

## Relation to prior credited and rejected work

- **Credited `guest-8288-conformance` (pr on the ledger):** abstract-H formalization that `depWire96` separates schemes while `filterDiscards` drops `0x10` when `(dataHash, vkHash)` matches `0x11` via `depPair64`. This note supplies the executable digests, the block-level scheme-confusion attack (STARK verification satisfying a SPHINCS-required `block_deps_hash`), and the concrete fix. It does not re-prove the abstract-H lemmas.
- **Rejected PR #128 (`eip8288-matrix`):** compared digest layouts and hash choices and claimed necessary conditions for adapters. Its verdict asked for the concrete counterexample without universal hash-inequality or adapter-impossibility claims. This note keeps the counterexample, drops those overclaims, and centres the soundness attack on L208.
- **Open PR #70 (canonical adapter):** underdetermined `msghash`; orthogonal to whether `get_deps_hash` binds scheme.
- **Merged #132 (AggregateClaims decoding consequences):** leanVM-side sorting consumers; does not analyse EIP-8288 `get_deps_hash`.

## Limits

Non-formal. DEPS_HASH is unspecified in the EIP; the PoC uses Keccak-256 as a stand-in. No claim about BLAKE2s/BLAKE3 vs Keccak on particular inputs. No claim that every possible adapter is impossible: a wrapper could commit to both a scheme-aware digest and the current `get_deps_hash`, at extra cost. No Lean proof. LEANSTARK frame reservation currently prevents the attack at the transaction parser; the note argues that reservation is insufficient once STARK deps are admitted under the present hash formula. leanXMSS has no EIP-8288 scheme byte and is out of scope.
