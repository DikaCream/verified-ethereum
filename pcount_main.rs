//! Instrumentation driver (not upstream): prove Fibonacci programs with the stable prover, then run the
//! production verifier with Keccak-f counting on, and print one JSON line per run.
use isa::Prover;
use stable_lean_vm_core::StableProver;
use verifier::{E, K};
use zkdsl_compiler::{compile, parse};

fn fibonacci_program(fib_n: usize) -> (String, [E; 2]) {
    const UNROLL: usize = 1000;
    assert!(
        fib_n >= UNROLL && fib_n.is_multiple_of(UNROLL),
        "fib_n must be a positive multiple of {UNROLL}"
    );
    let blocks = fib_n / UNROLL;

    let (mut previous, mut current) = (K(1), K(2));
    for _ in 1..=fib_n {
        let next = previous * current;
        previous = current;
        current = next;
    }
    let public_input = [E::from(previous), E::new(0, 0)];

    // `K` blocks: each reads its boundary pair into locals, runs `UNROLL`
    // Fibonacci `MUL`s in registers, and writes the next pair (4 DEREFs per
    // block). The loop counter `x = gʲ` is the block index (×g each iteration);
    // block `j`'s boundary pair lives at cells `g^{2j}, g^{2j+1}`, so its base is
    // `b = x·x = g^{2j}`.
    let mut body = String::from("        b = x * x\n        f0 = buff[b]\n        f1 = buff[b * GEN]\n");
    for j in 2..=UNROLL + 1 {
        body.push_str(&format!("        f{j} = f{} * f{}\n", j - 2, j - 1));
    }
    body.push_str(&format!("        buff[b * GEN ** 2] = f{UNROLL}\n"));
    body.push_str(&format!("        buff[b * GEN ** 3] = f{}\n", UNROLL + 1));

    // Publish the result g^{F(N)} = buff[GEN ** {2K}] into cell m[0]: a pointer
    // whose value is g^0 (`p = 1`) addresses m[0] (`p[1] = m[1·g^0] = m[g^0]`),
    // and write-once forces m[0] to equal the seeded public input pi[0].
    let publish = format!("    p = 1\n    p[1] = buff[GEN ** {}]\n", 2 * blocks);

    let src = format!(
        "def main():\n\
        \x20   buff = HeapBuf({size})\n\
        \x20   buff[1] = 1\n\
        \x20   buff[GEN] = GEN\n\
        \x20   for x in mul_range(1, GEN ** {blocks}):\n\
        {body}\
        {publish}\
        \x20   return\n",
        size = 2 * blocks + 2,
    );
    (src, public_input)
}


fn keccak_program(k: usize) -> (String, [E; 2]) {
    let mut s = String::from("def main():\n    h0 = StackBuf(2)\n    h0[0] = 5\n    h0[1] = 7\n");
    for i in 1..=k {
        s.push_str(&format!("    h{i} = StackBuf(2)\n    keccak(h{}, h{}, h{i})\n", i - 1, i - 1));
    }
    s.push_str("    return\n");
    (s, [E::new(0, 0), E::new(0, 0)])
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let kind = args[1].clone();
    let n: usize = args[2].parse().unwrap();
    let rate: usize = args[3].parse().unwrap();
    let (src, pi) = if kind == "fib" { fibonacci_program(n) } else { keccak_program(n) };
    let compiled = compile(&parse(&src).unwrap());
    // count the bytecode IV hash at program construction
    verifier::hash::pc::start();
    let program = isa::Program::from(compiled);
    let (c0, log0) = verifier::hash::pc::stop();
    let public_input = verifier::Digest::from_halves(pi[0], pi[1]).0;
    let (proof, _stats) = StableProver::prove(&program, &[], pi, rate).expect("proves");
    verifier::hash::pc::start();
    let ok = verifier::verify_execution(program.bytecode(), &public_input, &proof).is_ok();
    let (c, log) = verifier::hash::pc::stop();
    let stream_len = proof.stream.len();
    let phases = proof.merkle_openings.len();
    println!("{{\"program\":\"{kind}\",\"n\":{n},\"log_inv_rate\":{rate},\"ok\":{ok},\"bytecode_words\":{},\"construct_counts\":{:?},\"construct_log\":\"{}\",\"verify_counts\":{:?},\"stream_len\":{stream_len},\"merkle_phases\":{phases},\"log\":\"{}\"}}",
        program.bytecode().len(), c0, log0, c, log);
    // wire round trip: count unpruning work in Proof::from_bytes
    let bytes = proof.to_bytes();
    verifier::hash::pc::start();
    let decoded = verifier::Proof::from_bytes(&bytes);
    let (cu, _) = verifier::hash::pc::stop();
    assert!(decoded.as_ref() == Some(&proof), "round trip");
    let phases_desc: Vec<String> = proof.merkle_openings.iter().map(|ph| format!("{{\"q\":{},\"h\":{},\"w\":{},\"pos\":{:?}}}", ph.len(), ph[0].siblings.len(), ph[0].leaf.len(), ph.iter().map(|p| p.leaf_index).collect::<Vec<_>>())).collect();
    eprintln!("UNPRUNE {{\"program\":\"{kind}\",\"n\":{n},\"log_inv_rate\":{rate},\"proof_bytes\":{},\"unprune_calls\":{},\"phases\":[{}]}}", bytes.len(), cu.iter().sum::<u64>(), phases_desc.join(","));
    // a tampered proof: flip one bit of the last Merkle sibling of the first phase
    let mut bad = proof.clone();
    if let Some(p) = bad.merkle_openings.get_mut(0).and_then(|ph| ph.last_mut()) { if let Some(s) = p.siblings.last_mut() { s[0] ^= 1; } }
    verifier::hash::pc::start();
    let r = verifier::verify_execution(program.bytecode(), &public_input, &bad);
    let (cb, _) = verifier::hash::pc::stop();
    eprintln!("tampered: {:?} counts {:?}", r.err(), cb);
}
