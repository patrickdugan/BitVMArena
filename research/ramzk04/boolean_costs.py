"""Executable Boolean verifier kernels for RAMZK-04 using Arena's unmodified Circuit IR.

Compiles and evaluates Boolean circuits for:
1. Bitcoin payment statement checks (exact 64-bit amount, output index, P2WPKH script).
2. KoalaBear (P = 2^31 - 2^24 + 1) modular canonicality, addition, and multiplication
   primitives underlying the Spartan-WHIR verifier.
3. ZetaProofs payment-subrelation modular dot-product & CRT residue-linkage checks
   evaluated on the confirmed 10,000-satoshi invoice vectors.
4. RamFRI redesigned PG(2,3) local-test kernels (vertex, edge-pair, closed-star)
   and linear evaluation-binding inner-product checks over F_257.

Execution layer: evaluated_boolean_circuit (`corpus/bitvm_corpus/gc.py:Circuit`).
Garbling setup, full end-to-end WHIR verifier garbling, and Bitcoin Script execution
are NOT executed here and remain explicitly tracked as excluded costs.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import random
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "corpus"))
from bitvm_corpus.gc import Circuit  # noqa: E402

KOALABEAR_P = (1 << 31) - (1 << 24) + 1  # 2,130,706,433


class Builder:
    """Constant folding wrapper around Arena's unmodified Boolean Circuit IR."""

    def __init__(self, inputs: int):
        self.c = Circuit(inputs)

    def xor(self, a, b):
        if type(a) is bool:
            return self.not_(b) if a else b
        if type(b) is bool:
            return self.not_(a) if b else a
        return False if a == b else self.c.xor(a, b)

    def not_(self, a):
        return not a if type(a) is bool else self.c.not_(a)

    def and_(self, a, b):
        if type(a) is bool:
            return b if a else False
        if type(b) is bool:
            return a if b else False
        return a if a == b else self.c.and_(a, b)

    def all_(self, terms):
        result = True
        for term in terms:
            result = self.and_(result, term)
        return result

    def eq_bits(self, a, b):
        assert len(a) == len(b)
        return self.all_([self.not_(self.xor(x, y)) for x, y in zip(a, b)])

    def mux(self, selector, yes, no):
        return self.xor(no, self.and_(selector, self.xor(yes, no)))

    def add(self, a, b, carry=False):
        assert len(a) == len(b)
        out = []
        for x, y in zip(a, b):
            xy = self.xor(x, y)
            out.append(self.xor(xy, carry))
            carry = self.xor(x, self.and_(xy, self.xor(x, carry)))
        return out, carry

    def subtract(self, a, b):
        return self.add(a, [self.not_(x) for x in b], True)

    @staticmethod
    def const(value: int, width: int) -> list[bool]:
        return [bool((value >> i) & 1) for i in range(width)]

    def canonical(self, a, modulus: int):
        _, carry = self.subtract(a, self.const(modulus, len(a)))
        return self.not_(carry)

    def add_mod(self, a, b, modulus: int):
        width = len(a)
        raw, carry = self.add(a, b)
        raw.append(carry)
        reduced, large = self.subtract(raw, self.const(modulus, width + 1))
        return [self.mux(large, reduced[i], raw[i]) for i in range(width)]

    def mul_mod(self, a, b, modulus: int):
        result = [False] * len(a)
        current = a
        for i, bit in enumerate(b):
            term = [self.and_(bit, x) for x in current]
            result = self.add_mod(result, term, modulus)
            if i + 1 < len(b):
                current = self.add_mod(current, current, modulus)
        return result

    def scale_mod(self, a, scalar: int, modulus: int):
        result = [False] * len(a)
        current = a
        for i in range(scalar.bit_length()):
            if (scalar >> i) & 1:
                result = self.add_mod(result, current, modulus)
            if i + 1 < scalar.bit_length():
                current = self.add_mod(current, current, modulus)
        return result

    def finish(self, output):
        if type(output) is bool:
            zero = self.c.xor(0, 0)
            output = self.c.not_(zero) if output else zero
        self.c.outputs = [output]
        return self.c


def encode_ints(values: list[int], width: int) -> list[int]:
    if any(type(x) is not int or not 0 <= x < (1 << width) for x in values):
        raise ValueError("input out of bit width")
    return [(v >> i) & 1 for v in values for i in range(width)]


def encode_bytes_le(raw: bytes) -> list[int]:
    return [(b >> i) & 1 for b in raw for i in range(8)]


def circuit_counts(circuit: Circuit) -> dict:
    hist = Counter(g[0] for g in circuit.gates)
    return {
        "inputs_bits": circuit.inputs,
        "wires": circuit.wires,
        "AND": hist["AND"],
        "XOR": hist["XOR"],
        "NOT": hist["NOT"],
        "conditional_half_gate_table_bytes_128bit_labels": 32 * hist["AND"],
    }


def payment_statement_check_circuit(
    expected_vout: int,
    expected_amount_sat: int,
    expected_script: bytes,
) -> Circuit:
    """Boolean checker for (vout: u32, amount_sat: u64, script: 22B P2WPKH)."""
    script_bits = len(expected_script) * 8
    total_bits = 32 + 64 + script_bits
    b = Builder(total_bits)
    vout_w = list(range(0, 32))
    amt_w = list(range(32, 96))
    scr_w = list(range(96, 96 + script_bits))
    ok_vout = b.eq_bits(vout_w, Builder.const(expected_vout, 32))
    ok_amt = b.eq_bits(amt_w, Builder.const(expected_amount_sat, 64))
    scr_const = [bool((byte >> i) & 1) for byte in expected_script for i in range(8)]
    ok_scr = b.eq_bits(scr_w, scr_const)
    return b.finish(b.all_([ok_vout, ok_amt, ok_scr]))


def koalabear_add_check_circuit() -> Circuit:
    """Verify canonical a, b, c < P_KoalaBear and (a + b) mod P == c."""
    w = KOALABEAR_P.bit_length()  # 31
    b = Builder(3 * w)
    x = list(range(0, w))
    y = list(range(w, 2 * w))
    z = list(range(2 * w, 3 * w))
    checks = [b.canonical(x, KOALABEAR_P), b.canonical(y, KOALABEAR_P), b.canonical(z, KOALABEAR_P)]
    total = b.add_mod(x, y, KOALABEAR_P)
    checks.append(b.eq_bits(total, z))
    return b.finish(b.all_(checks))


def koalabear_mul_check_circuit() -> Circuit:
    """Verify canonical a, b, c < P_KoalaBear and (a * b) mod P == c."""
    w = KOALABEAR_P.bit_length()  # 31
    b = Builder(3 * w)
    x = list(range(0, w))
    y = list(range(w, 2 * w))
    z = list(range(2 * w, 3 * w))
    checks = [b.canonical(x, KOALABEAR_P), b.canonical(y, KOALABEAR_P), b.canonical(z, KOALABEAR_P)]
    prod = b.mul_mod(x, y, KOALABEAR_P)
    checks.append(b.eq_bits(prod, z))
    return b.finish(b.all_(checks))


def dot_mod_circuit(modulus: int, length: int) -> Circuit:
    """Verify canonical a[0..L], b[0..L], c < modulus and sum(a_i * b_i) mod p == c."""
    w = modulus.bit_length()
    b = Builder(w * (2 * length + 1))
    words = [list(range(i * w, (i + 1) * w)) for i in range(2 * length + 1)]
    checks = [b.canonical(word, modulus) for word in words]
    acc = [False] * w
    for left, right in zip(words[:length], words[length : 2 * length]):
        acc = b.add_mod(acc, b.mul_mod(left, right, modulus), modulus)
    checks.append(b.eq_bits(acc, words[-1]))
    return b.finish(b.all_(checks))


def grs_multi_vertex_circuit(modulus: int, num_edges: int, vertex_ports: list[list[int]]) -> Circuit:
    """Boolean checker for k simultaneous degree-4 GRS vertex checks sharing `num_edges` edge inputs."""
    w = modulus.bit_length()
    b = Builder(w * num_edges)
    words = [list(range(i * w, (i + 1) * w)) for i in range(num_edges)]
    checks = [b.canonical(word, modulus) for word in words]
    for ports in vertex_ports:
        total = [False] * w
        weighted = [False] * w
        for idx, edge_slot in enumerate(ports):
            word = words[edge_slot]
            total = b.add_mod(total, word, modulus)
            weighted = b.add_mod(weighted, b.scale_mod(word, idx, modulus), modulus)
        checks.extend(b.not_(bit) for bit in total + weighted)
    return b.finish(b.all_(checks))


def run_boolean_costs(payment_script_hex: str = "001474e3a1da42d2fe9e759967543a2bf687f8a64f06") -> dict:
    rng = random.Random(2026121104)
    rows = []

    # 1. Payment statement check (vout=1, amount=10,000, exact 22B P2WPKH script).
    script_bytes = bytes.fromhex(payment_script_hex)
    pay_c = payment_statement_check_circuit(1, 10_000, script_bytes)
    honest_bits = (
        encode_bytes_le((1).to_bytes(4, "little"))
        + encode_bytes_le((10_000).to_bytes(8, "little"))
        + encode_bytes_le(script_bytes)
    )
    bad_amt_bits = (
        encode_bytes_le((1).to_bytes(4, "little"))
        + encode_bytes_le((10_001).to_bytes(8, "little"))
        + encode_bytes_le(script_bytes)
    )
    bad_vout_bits = (
        encode_bytes_le((0).to_bytes(4, "little"))
        + encode_bytes_le((10_000).to_bytes(8, "little"))
        + encode_bytes_le(script_bytes)
    )
    bad_script = bytes([script_bytes[0] ^ 1]) + script_bytes[1:]
    bad_scr_bits = (
        encode_bytes_le((1).to_bytes(4, "little"))
        + encode_bytes_le((10_000).to_bytes(8, "little"))
        + encode_bytes_le(bad_script)
    )
    assert pay_c.evaluate(honest_bits) == [1]
    assert pay_c.evaluate(bad_amt_bits) == [0]
    assert pay_c.evaluate(bad_vout_bits) == [0]
    assert pay_c.evaluate(bad_scr_bits) == [0]
    rows.append(
        {
            "arm": "whir_payment_statement",
            "kernel": "payment_output_statement_equality",
            "checked_vectors": 4,
            **circuit_counts(pay_c),
        }
    )

    # 2. KoalaBear (P = 2^31 - 2^24 + 1) modular add & mul verifier primitives.
    kb_w = KOALABEAR_P.bit_length()
    kb_add = koalabear_add_check_circuit()
    kb_add_cases = [
        ([0, 0, 0], True),
        ([KOALABEAR_P - 1, 1, 0], True),
        ([KOALABEAR_P - 1, 2, 1], True),
        ([KOALABEAR_P - 1, 2, 2], False),
        ([KOALABEAR_P, 0, 0], False),
    ]
    for _ in range(10):
        x, y = rng.randrange(KOALABEAR_P), rng.randrange(KOALABEAR_P)
        kb_add_cases.append(([x, y, (x + y) % KOALABEAR_P], True))
        kb_add_cases.append(([x, y, (x + y + 1) % KOALABEAR_P], False))
    for vals, ok in kb_add_cases:
        assert kb_add.evaluate(encode_ints(vals, kb_w)) == [int(ok)]
    kb_add_counts = circuit_counts(kb_add)
    rows.append(
        {
            "arm": "whir_verifier_primitive",
            "kernel": "koalabear_add_mod_check",
            "modulus": KOALABEAR_P,
            "checked_vectors": len(kb_add_cases),
            **kb_add_counts,
        }
    )

    kb_mul = koalabear_mul_check_circuit()
    kb_mul_cases = [
        ([0, 0, 0], True),
        ([KOALABEAR_P - 1, KOALABEAR_P - 1, 1], True),
        ([123456789, 987654321, (123456789 * 987654321) % KOALABEAR_P], True),
        ([123456789, 987654321, ((123456789 * 987654321) + 1) % KOALABEAR_P], False),
        ([KOALABEAR_P, 1, 0], False),
    ]
    for _ in range(6):
        x, y = rng.randrange(KOALABEAR_P), rng.randrange(KOALABEAR_P)
        kb_mul_cases.append(([x, y, (x * y) % KOALABEAR_P], True))
        kb_mul_cases.append(([x, y, (x * y + 1) % KOALABEAR_P], False))
    for vals, ok in kb_mul_cases:
        assert kb_mul.evaluate(encode_ints(vals, kb_w)) == [int(ok)]
    kb_mul_counts = circuit_counts(kb_mul)
    rows.append(
        {
            "arm": "whir_verifier_primitive",
            "kernel": "koalabear_mul_mod_check",
            "modulus": KOALABEAR_P,
            "checked_vectors": len(kb_mul_cases),
            **kb_mul_counts,
        }
    )

    # 3. ZetaProofs payment-subrelation modular dot products (p = 65521, len 2 & len 4)
    # evaluated directly on the confirmed 10,000-satoshi invoice rows.
    p_crt = 65521
    for length, a_vec, b_vec in (
        (2, [250, 100], [32, 20]),
        (4, [100, 200, 150, 50], [30, 20, 16, 12]),
    ):
        assert sum(x * y for x, y in zip(a_vec, b_vec)) == 10_000
        dc = dot_mod_circuit(p_crt, length)
        cases = [
            (a_vec + b_vec + [10_000], True),
            (a_vec + b_vec + [10_001], False),
            ([p_crt] + [0] * (2 * length), False),
        ]
        for _ in range(4):
            ra = [rng.randrange(p_crt) for _ in range(length)]
            rb = [rng.randrange(p_crt) for _ in range(length)]
            rc = sum(x * y for x, y in zip(ra, rb)) % p_crt
            cases.append((ra + rb + [rc], True))
            cases.append((ra + rb + [(rc + 1) % p_crt], False))
        for vals, ok in cases:
            assert dc.evaluate(encode_ints(vals, p_crt.bit_length())) == [int(ok)]
        rows.append(
            {
                "arm": "zetaproofs_payment_subrelation",
                "kernel": f"crt_dot_product_p{p_crt}_len{length}",
                "modulus": p_crt,
                "length": length,
                "checked_vectors": len(cases),
                **circuit_counts(dc),
            }
        )

    # 4. RamFRI redesigned PG(2,3) local-test & evaluation-binding kernels over F_257.
    # Single vertex: 4 edges, 1 vertex check.
    v1_ports = [[0, 1, 2, 3]]
    # Edge-pair: 7 edges (shared edge 0 + 3 edges on u + 3 edges on v), 2 vertex checks.
    v2_ports = [[0, 1, 2, 3], [0, 4, 5, 6]]
    # Closed-star: 16 edges (4 center edges 0..3; neighbor i uses edge i + 3 outer edges), 5 vertex checks.
    v5_ports = [
        [0, 1, 2, 3],
        [0, 4, 5, 6],
        [1, 7, 8, 9],
        [2, 10, 11, 12],
        [3, 13, 14, 15],
    ]
    for name, n_edges, ports in (
        ("ramfri_pg23_single_vertex_4edges", 4, v1_ports),
        ("ramfri_pg23_edge_pair_7edges", 7, v2_ports),
        ("ramfri_pg23_closed_star_16edges", 16, v5_ports),
    ):
        gc = grs_multi_vertex_circuit(257, n_edges, ports)
        zero_vec = [0] * n_edges
        bad_vec = [1] + [0] * (n_edges - 1)
        oob_vec = [257] + [0] * (n_edges - 1)
        assert gc.evaluate(encode_ints(zero_vec, 9)) == [1]
        assert gc.evaluate(encode_ints(bad_vec, 9)) == [0]
        assert gc.evaluate(encode_ints(oob_vec, 9)) == [0]
        rows.append(
            {
                "arm": "ramfri_coding_research",
                "kernel": name,
                "modulus": 257,
                "edges": n_edges,
                "vertices_checked": len(ports),
                "checked_vectors": 3,
                **circuit_counts(gc),
            }
        )

    # RamFRI dual-vector linear evaluation binding kernel: <d, c> == y mod 257 (3 support coordinates).
    bind_c = dot_mod_circuit(257, 3)
    assert bind_c.evaluate(encode_ints([1, 5, 25, 7, 13, 29, (7 + 65 + 725) % 257], 9)) == [1]
    assert bind_c.evaluate(encode_ints([1, 5, 25, 7, 13, 29, (7 + 65 + 726) % 257], 9)) == [0]
    rows.append(
        {
            "arm": "ramfri_coding_research",
            "kernel": "ramfri_pg23_dual_eval_bind_3term",
            "modulus": 257,
            "length": 3,
            "checked_vectors": 2,
            **circuit_counts(bind_c),
        }
    )

    return {
        "schema": "ramzk04.arena_boolean_costs.v1",
        "execution_layer": "evaluated_boolean_circuit",
        "uses_existing_arena_ir": "corpus/bitvm_corpus/gc.py:Circuit",
        "garbling_executed": False,
        "full_whir_verifier_garbled_here": False,
        "bitcoin_script_dispute_executed": False,
        "reference_whir_bitvm_context": {
            "source_branch": "patrickdugan/zk-rusto-no-bitcoino (research/whir-trace05b-neon / research/whir-gpu-01)",
            "note": (
                "Full monolithic Spartan-WHIR SPARK BitVM3 verifier circuits for 116-bit JohnsonBound "
                "r1_f6_4_p16 (nvars=20) are profiled separately in whir-bitvm at ~6.3B-12B non-free gates "
                "(depending on blowup profile); this file compiles and evaluates exact self-contained "
                "Boolean verifier kernels directly in BitVMArena's unmodified Circuit IR."
            ),
            "koalabear_mul_and_gates": kb_mul_counts["AND"],
            "koalabear_add_and_gates": kb_add_counts["AND"],
            "quintic_extension_mul_schoolbook_est_and_gates": 25 * kb_mul_counts["AND"] + 24 * kb_add_counts["AND"],
        },
        "excluded_costs": [
            "full Poseidon2 permutation Boolean circuit for all WHIR Merkle openings",
            "full garbling table generation and streaming evaluation",
            "Bitcoin Script / BitVM3 settlement or dispute execution",
            "Ristretto255 group arithmetic inside Boolean circuits",
        ],
        "rows": rows,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = run_boolean_costs()
    if args.check:
        if result != json.loads(args.check.read_text(encoding="utf-8")):
            raise SystemExit("boolean costs receipt differs")
        print("boolean costs receipt replay matched")
    elif args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {args.output}")
    else:
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
