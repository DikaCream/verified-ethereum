#!/usr/bin/env python3
"""Executable model of EIP-8288 get_deps_hash / filterDiscards scheme confusion.

Pin: ethereum/EIPs EIPS/eip-8288.md at the current master tip used below.
DEPS_HASH is unspecified in the EIP; we instantiate it as Keccak-256 so the
preimage-level bug is visible as concrete digests. Any other DEPS_HASH has the
same confusion, because the preimage drops the scheme byte before hashing.
"""
from Crypto.Hash import keccak

LEANSPHINCS = 0x10
LEANSTARK = 0x11

def k256(b: bytes) -> bytes:
    h = keccak.new(digest_bits=256); h.update(b); return h.digest()

def dep_pair64(data_hash: bytes, vk_hash: bytes) -> bytes:
    """The 64-byte chunk get_deps_hash hashes per dependency (EIP-8288 L159-162)."""
    assert len(data_hash) == 32 and len(vk_hash) == 32
    return data_hash + vk_hash

def get_deps_hash(deps):
    """EIP-8288 L159-162: scheme byte is not in the preimage."""
    return k256(b"".join(dep_pair64(d[1], d[2]) for d in deps))

def deduplicate_and_sort(deps):
    o = []
    for dep in sorted(deps):
        if not o or dep != o[-1]:
            o.append(dep)
    return o

def filter_discards(all_deps, discards):
    """EIP-8288 L201-205."""
    discard_hashes = {get_deps_hash([d]) for d in discards}
    return deduplicate_and_sort([d for d in all_deps if get_deps_hash([d]) not in discard_hashes])

def wire96(scheme: int, data_hash: bytes, vk_hash: bytes) -> bytes:
    """96-byte frame triple: 31 zero bytes + scheme byte + data_hash + vk_hash."""
    return bytes(31) + bytes([scheme]) + data_hash + vk_hash

def main():
    H = bytes.fromhex("11" * 32)  # data_hash / msghash / pub_input_hash
    P = bytes.fromhex("22" * 32)  # verification_key_hash / leanSPHINCS pk

    sphincs = (LEANSPHINCS, H, P)
    stark   = (LEANSTARK,   H, P)

    # --- Fact 1: get_deps_hash ignores the scheme byte ---
    h_sphincs = get_deps_hash([sphincs])
    h_stark   = get_deps_hash([stark])
    assert h_sphincs == h_stark, "scheme should not affect the digest"
    print("FACT1 get_deps_hash((0x10,H,P)) == get_deps_hash((0x11,H,P))")
    print("      digest =", h_sphincs.hex())
    print("      preimage (64 B) =", dep_pair64(H, P).hex())

    # --- Fact 2: a block that requires leanSPHINCS (H,P) has the same public
    #     deps_hash as a proof that only verified leanSTARK (H,P) ---
    block_deps = deduplicate_and_sort([sphincs])
    prover_verified = [stark]  # circuit verified a STARK, not a SPHINCS signature
    assert get_deps_hash(block_deps) == get_deps_hash(prover_verified)
    print("FACT2 block requiring SPHINCS(H,P) has deps_hash equal to a STARK-only verification of (H,P)")
    print("      block_deps_hash =", get_deps_hash(block_deps).hex())

    # --- Fact 3: filterDiscards is keyed by get_deps_hash([d]), so discarding a
    #     STARK triple also drops a SPHINCS triple with the same (H,P) ---
    all_deps = [sphincs, stark]
    filtered = filter_discards(all_deps, discards=[stark])
    assert sphincs not in filtered and stark not in filtered
    print("FACT3 discarding STARK(H,P) also removes SPHINCS(H,P) from filtered_deps")
    print("      all_deps schemes =", [d[0] for d in all_deps])
    print("      discards schemes =", [LEANSTARK])
    print("      filtered_deps    =", filtered)

    # --- Fact 4: dedup keeps both (full triples differ), so the concat preimage
    #     of a two-scheme list is H||P||H||P, not H||P ---
    both = deduplicate_and_sort([sphincs, stark])
    assert len(both) == 2
    h_both = get_deps_hash(both)
    assert h_both != h_sphincs
    print("FACT4 dedup keeps both schemes (sort key includes scheme), so")
    print("      get_deps_hash([(0x10,H,P),(0x11,H,P)]) != get_deps_hash([(0x10,H,P)])")
    print("      two-scheme digest =", h_both.hex())

    # --- Fact 5: wire encoding still carries the scheme; only the hash drops it ---
    w10, w11 = wire96(LEANSPHINCS, H, P), wire96(LEANSTARK, H, P)
    assert w10 != w11 and w10[31] == 0x10 and w11[31] == 0x11
    assert w10[32:] == w11[32:] == H + P
    print("FACT5 96-byte wire triples differ at byte 31 (scheme), share bytes 32..95")
    print("      wire SPHINCS[31] =", hex(w10[31]), " STARK[31] =", hex(w11[31]))

    print("ALL_PASS")

if __name__ == "__main__":
    main()
