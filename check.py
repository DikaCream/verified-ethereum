"""Evaluate the credited leanvm-verifier-permutation-cost formulas on the op log the instrumented Rust verifier
emits, and compare with the counted Keccak-f calls per phase."""
import json, re, sys

def formula(ops):  # verbatim logic of the credited note's reduced reproduction
    n = result = 0
    ground = False
    for op in ops:
        if ground:
            assert op == "s"
            ground = False
        elif op == "s":
            result += 1 + max(n - 1, 0) // 4
            n = 0
        elif op == "g":
            result += 1 + n // 4
            n = 0
            ground = True
        else:
            n += 2 if op == "c" else 1
    return result + max(n - 1, 0) // 4

def analyse(row):
    log = row["log"]
    merkle = [tuple(map(int, m)) for m in re.findall(r"\[m(\d+),w(\d+),h(\d+)\]", log)]
    ops = re.sub(r"\[[^\]]*\]", "", log).replace("a", "r").replace("S", "s")
    C = formula(ops)
    M = sum(m * (8 * w // 136 + 1 + h) for m, w, h in merkle)
    L = row["bytecode_words"]
    ivlen = int(re.search(r"\[iv(\d+)\]", row["construct_log"]).group(1))
    seed_ordinary = (9 + 8 * L) // 136 + 2
    vc = row["verify_counts"]; cc = row["construct_counts"]
    return dict(n=row["n"], rate=row["log_inv_rate"], ok=row["ok"], L=L, iv_preimage=ivlen,
                A=ops.count("r"), S=ops.count("s") - ops.count("g"), G=ops.count("g"), phases=len(merkle),
                openings=sum(m for m, _, _ in merkle), formula_transcript=C, rust_transcript=vc[2],
                formula_merkle=M, rust_merkle=vc[3], rust_seed=vc[1], rust_tables=vc[5], rust_other=vc[0] + vc[4],
                iv_formula=(ivlen) // 136 + 1, rust_iv=cc[4],
                lean_ordinary_total=seed_ordinary + C + M, rust_verify_total=sum(vc), rust_total_incl_iv=sum(vc) + cc[4],
                match=(C == vc[2] and M == vc[3] and vc[1] == 1 and cc[4] == ivlen // 136 + 1))

if __name__ == "__main__":
    for line in open(sys.argv[1]):
        if line.startswith("{"):
            print(json.dumps(analyse(json.loads(line))))

def count_tree(queries, height):  # verbatim from the credited unprune note
    nodes = set(queries)
    carried = 0
    parents = 0
    for _ in range(height):
        carried += sum((n ^ 1) not in nodes for n in nodes)
        first = {n for n in nodes if n % 2 == 0 or (n ^ 1) not in nodes}
        parents += len(first)
        nodes = {n >> 1 for n in first}
    return carried, parents

def unprune(row):
    P = 0; per = []
    for ph in row["phases"]:
        d = len(set(ph["pos"])); S, I = count_tree(ph["pos"], ph["h"])
        p = S + d * (2 + 8 * ph["w"] // 136) - 1
        per.append(dict(q=ph["q"], d=d, h=ph["h"], w=ph["w"], S=S, P=p)); P += p
    return dict(program=row["program"], n=row["n"], rate=row["log_inv_rate"], proof_bytes=row["proof_bytes"],
                formula_unprune=P, rust_unprune=row["unprune_calls"], match=P == row["unprune_calls"], phases=per)
