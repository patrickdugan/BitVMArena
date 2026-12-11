"""Executable Boolean verifier kernels for RAMZK-05 using Arena's unmodified Circuit IR.

Compiles and evaluates 14 self-contained Boolean verifier kernels covering:
1. Batched Bitcoin payment statement equality checkers (B = 1, 2, 4) and the 256-bit
   canonical Merkle multiproof anti-CVE-2012-2459 distinct-sibling check.
2. Field-native KoalaBear (P = 2^31 - 2^24 + 1) ZetaProofs verifier primitives:
   modular add, modular mul, Poseidon2 cube S-box (x^3 mod P), and 13-bit CRT prime
   (p = 7919) canonical range & dot-product checks (len = 4, 8).
3. Larger-graph RamFRI local MDS GRS vertex-syndrome verifier kernels over F_257 for
   PG(2,4) GRS[5,3,3], PG(2,5) GRS[6,3,4], PG(2,7) GRS[8,4,5], and PG(2,8) GRS[9,5,5].

Execution layer: evaluated_boolean_circuit (`corpus/bitvm_corpus/gc.py:Circuit`).
Garbling table generation, full monolithic WHIR verifier garbling, and Bitcoin Script
settlement/dispute execution are NOT executed here and remain explicitly tracked as excluded.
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
CRT_P_13BIT = 7919


class Builder:
    """Constant-folding wrapper around BitVMArena's unmodified Boolean Circuit IR."""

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

    def or_(self, a, b):
        return self.not_(self.and_(self.not_(a), self.not_(b)))

    def all_(self, terms):
        result = True
        for term in terms:
            result = self.and_(result, term)
        return result

    def any_(self, terms):
        result = False
        for term in terms:
            result = self.or_(result, term)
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
        scalar %= modulus
        if scalar == 0:
            return [False] * len(a)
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


def batch_payment_statement_circuit(entries: list[tuple[int, int, bytes]]) -> Circuit:
    """Boolean checker for B payment statements: each checks (vout: u32, amount: u64, script: 22B)."""
    per_bits = 32 + 64 + 22 * 8
    b = Builder(len(entries) * per_bits)
    checks = []
    for idx, (vout, amount_sat, script) in enumerate(entries):
        assert len(script) == 22
        off = idx * per_bits
        vout_w = list(range(off, off + 32))
        amt_w = list(range(off + 32, off + 96))
        scr_w = list(range(off + 96, off + per_bits))
        checks.append(b.eq_bits(vout_w, Builder.const(vout, 32)))
        checks.append(b.eq_bits(amt_w, Builder.const(amount_sat, 64)))
        scr_const = [bool((byte >> i) & 1) for byte in script for i in range(8)]
        checks.append(b.eq_bits(scr_w, scr_const))
    return b.finish(b.all_(checks))


def distinct_256bit_siblings_circuit() -> Circuit:
    """Anti-CVE-2012-2459 guard: outputs 1 iff 256-bit left != right."""
    b = Builder(512)
    diffs = [b.xor(i, 256 + i) for i in range(256)]
    return b.finish(b.any_(diffs))


def koalabear_add_circuit() -> Circuit:
    w = KOALABEAR_P.bit_length()
    b = Builder(3 * w)
    x, y, z = list(range(0, w)), list(range(w, 2 * w)), list(range(2 * w, 3 * w))
    checks = [b.canonical(x, KOALABEAR_P), b.canonical(y, KOALABEAR_P), b.canonical(z, KOALABEAR_P)]
    checks.append(b.eq_bits(b.add_mod(x, y, KOALABEAR_P), z))
    return b.finish(b.all_(checks))


def koalabear_mul_circuit() -> Circuit:
    w = KOALABEAR_P.bit_length()
    b = Builder(3 * w)
    x, y, z = list(range(0, w)), list(range(w, 2 * w)), list(range(2 * w, 3 * w))
    checks = [b.canonical(x, KOALABEAR_P), b.canonical(y, KOALABEAR_P), b.canonical(z, KOALABEAR_P)]
    checks.append(b.eq_bits(b.mul_mod(x, y, KOALABEAR_P), z))
    return b.finish(b.all_(checks))


def koalabear_x3_sbox_circuit() -> Circuit:
    """Poseidon2-16 KoalaBear S-box check: canonical x, y < P and x^3 mod P == y."""
    w = KOALABEAR_P.bit_length()
    b = Builder(2 * w)
    x, y = list(range(0, w)), list(range(w, 2 * w))
    x2 = b.mul_mod(x, x, KOALABEAR_P)
    x3 = b.mul_mod(x2, x, KOALABEAR_P)
    return b.finish(b.all_([b.canonical(x, KOALABEAR_P), b.canonical(y, KOALABEAR_P), b.eq_bits(x3, y)]))


def canonical_range_circuit(modulus: int) -> Circuit:
    w = modulus.bit_length()
    b = Builder(w)
    return b.finish(b.canonical(list(range(w)), modulus))


def dot_mod_circuit(modulus: int, length: int) -> Circuit:
    w = modulus.bit_length()
    b = Builder(w * (2 * length + 1))
    words = [list(range(i * w, (i + 1) * w)) for i in range(2 * length + 1)]
    checks = [b.canonical(word, modulus) for word in words]
    acc = [False] * w
    for left, right in zip(words[:length], words[length : 2 * length]):
        acc = b.add_mod(acc, b.mul_mod(left, right, modulus), modulus)
    checks.append(b.eq_bits(acc, words[-1]))
    return b.finish(b.all_(checks))


def general_grs_vertex_circuit(modulus: int, deg: int, k0: int) -> Circuit:
    """Boolean checker for one local GRS[deg, k0, d0=deg-k0+1] vertex syndrome over F_modulus."""
    r0 = deg - k0
    w = modulus.bit_length()
    b = Builder(w * deg)
    words = [list(range(i * w, (i + 1) * w)) for i in range(deg)]
    checks = [b.canonical(word, modulus) for word in words]
    for r in range(r0):
        acc = [False] * w
        for pos, word in enumerate(words):
            coeff = 1 if r == 0 else pow(pos, r, modulus)
            acc = b.add_mod(acc, b.scale_mod(word, coeff, modulus), modulus)
        checks.extend(b.not_(bit) for bit in acc)
    return b.finish(b.all_(checks))


def run_boolean_costs() -> dict:
    rng = random.Random(2026121105)
    rows = []

    # 1. Batched payment statement equality checkers (B = 1, 2, 4).
    sample_entries = [
        (i % 2, 10_000 + 375 * i, bytes([0x00, 0x14]) + bytes(((i * 17 + k) & 0xFF) for k in range(20)))
        for i in range(4)
    ]
    for b_sz in (1, 2, 4):
        subset = sample_entries[:b_sz]
        c = batch_payment_statement_circuit(subset)
        honest = []
        for vout, amt, scr in subset:
            honest += encode_bytes_le(vout.to_bytes(4, "little"))
            honest += encode_bytes_le(amt.to_bytes(8, "little"))
            honest += encode_bytes_le(scr)
        bad = list(honest)
        bad[-1] ^= 1
        assert c.evaluate(honest) == [1]
        assert c.evaluate(bad) == [0]
        rows.append({
            "arm": "whir_batch_payment_statement",
            "kernel": f"payment_batch_statement_eq_b{b_sz}",
            "batch_size": b_sz,
            "checked_vectors": 2,
            **circuit_counts(c),
        })

    # 2. Anti-CVE-2012-2459 256-bit distinct sibling check.
    dist_c = distinct_256bit_siblings_circuit()
    a_bits = [rng.randrange(2) for _ in range(256)]
    b_bits = list(a_bits)
    b_bits[127] ^= 1
    assert dist_c.evaluate(a_bits + b_bits) == [1]
    assert dist_c.evaluate(a_bits + a_bits) == [0]
    rows.append({
        "arm": "whir_batch_payment_statement",
        "kernel": "merkle_multiproof_256bit_distinct_siblings",
        "checked_vectors": 2,
        **circuit_counts(dist_c),
    })

    # 3. KoalaBear & Poseidon2-16 S-box verifier primitives.
    kb_w = KOALABEAR_P.bit_length()
    kb_add = koalabear_add_circuit()
    for vals, ok in (
        ([0, 0, 0], True),
        ([KOALABEAR_P - 1, 2, 1], True),
        ([KOALABEAR_P - 1, 2, 2], False),
        ([KOALABEAR_P, 0, 0], False),
    ):
        assert kb_add.evaluate(encode_ints(vals, kb_w)) == [int(ok)]
    kb_add_cnt = circuit_counts(kb_add)
    rows.append({
        "arm": "whir_and_zeta_koalabear_primitive",
        "kernel": "koalabear_add_mod_check",
        "modulus": KOALABEAR_P,
        "checked_vectors": 4,
        **kb_add_cnt,
    })

    kb_mul = koalabear_mul_circuit()
    for vals, ok in (
        ([KOALABEAR_P - 1, KOALABEAR_P - 1, 1], True),
        ([123456789, 987654321, (123456789 * 987654321) % KOALABEAR_P], True),
        ([123456789, 987654321, (123456789 * 987654321 + 1) % KOALABEAR_P], False),
        ([KOALABEAR_P, 1, 0], False),
    ):
        assert kb_mul.evaluate(encode_ints(vals, kb_w)) == [int(ok)]
    kb_mul_cnt = circuit_counts(kb_mul)
    rows.append({
        "arm": "whir_and_zeta_koalabear_primitive",
        "kernel": "koalabear_mul_mod_check",
        "modulus": KOALABEAR_P,
        "checked_vectors": 4,
        **kb_mul_cnt,
    })

    kb_x3 = koalabear_x3_sbox_circuit()
    for x in (0, 1, 7, 123456789, KOALABEAR_P - 1):
        y = pow(x, 3, KOALABEAR_P)
        assert kb_x3.evaluate(encode_ints([x, y], kb_w)) == [1]
        assert kb_x3.evaluate(encode_ints([x, (y + 1) % KOALABEAR_P], kb_w)) == [0]
    rows.append({
        "arm": "whir_and_zeta_koalabear_primitive",
        "kernel": "koalabear_poseidon2_x3_sbox_check",
        "modulus": KOALABEAR_P,
        "checked_vectors": 10,
        **circuit_counts(kb_x3),
    })

    # 4. Field-native ZetaProofs 13-bit CRT (p = 7919) canonical range & dot-product kernels.
    p_w = CRT_P_13BIT.bit_length()  # 13
    can_c = canonical_range_circuit(CRT_P_13BIT)
    assert can_c.evaluate(encode_ints([0], p_w)) == [1]
    assert can_c.evaluate(encode_ints([CRT_P_13BIT - 1], p_w)) == [1]
    assert can_c.evaluate(encode_ints([CRT_P_13BIT], p_w)) == [0]
    rows.append({
        "arm": "zetaproofs_koalabear_crt_13bit",
        "kernel": "crt_13bit_p7919_canonical_check",
        "modulus": CRT_P_13BIT,
        "checked_vectors": 3,
        **circuit_counts(can_c),
    })

    for length in (4, 8):
        dc = dot_mod_circuit(CRT_P_13BIT, length)
        a_v = [rng.randrange(CRT_P_13BIT) for _ in range(length)]
        b_v = [rng.randrange(CRT_P_13BIT) for _ in range(length)]
        c_v = sum(x * y for x, y in zip(a_v, b_v)) % CRT_P_13BIT
        assert dc.evaluate(encode_ints(a_v + b_v + [c_v], p_w)) == [1]
        assert dc.evaluate(encode_ints(a_v + b_v + [(c_v + 1) % CRT_P_13BIT], p_w)) == [0]
        assert dc.evaluate(encode_ints([CRT_P_13BIT] + [0] * (2 * length), p_w)) == [0]
        rows.append({
            "arm": "zetaproofs_koalabear_crt_13bit",
            "kernel": f"crt_13bit_p7919_dot_len{length}",
            "modulus": CRT_P_13BIT,
            "length": length,
            "checked_vectors": 3,
            **circuit_counts(dc),
        })

    # 5. Larger-graph RamFRI local GRS vertex-syndrome verifier kernels over F_257.
    for name, deg, k0 in (
        ("ramfri_pg24_grs533_vertex_check", 5, 3),
        ("ramfri_pg25_grs634_vertex_check", 6, 3),
        ("ramfri_pg27_grs845_vertex_check", 8, 4),
        ("ramfri_pg28_grs955_vertex_check", 9, 5),
    ):
        gc = general_grs_vertex_circuit(257, deg, k0)
        assert gc.evaluate(encode_ints([0] * deg, 9)) == [1]
        assert gc.evaluate(encode_ints([1] + [0] * (deg - 1), 9)) == [0]
        assert gc.evaluate(encode_ints([257] + [0] * (deg - 1), 9)) == [0]
        rows.append({
            "arm": "ramfri_stronger_local_codes",
            "kernel": name,
            "modulus": 257,
            "degree": deg,
            "local_k0": k0,
            "local_d0": deg - k0 + 1,
            "checked_vectors": 3,
            **circuit_counts(gc),
        })

    return {
        "schema": "ramzk05.arena_boolean_costs.v1",
        "execution_layer": "evaluated_boolean_circuit",
        "uses_existing_arena_ir": "corpus/bitvm_corpus/gc.py:Circuit",
        "garbling_executed": False,
        "full_whir_verifier_garbled_here": False,
        "bitcoin_script_dispute_executed": False,
        "reference_koalabear_context": {
            "koalabear_add_and_gates": kb_add_cnt["AND"],
            "koalabear_mul_and_gates": kb_mul_cnt["AND"],
            "quintic_extension_mul_schoolbook_est_and_gates": 25 * kb_mul_cnt["AND"] + 24 * kb_add_cnt["AND"],
            "note": (
                "Evaluates exact self-contained Boolean kernels in BitVMArena's unmodified Circuit IR; "
                "full end-to-end garbled WHIR verifier tables and Bitcoin Script dispute execution are excluded."
            ),
        },
        "excluded_costs": [
            "full Poseidon2 permutation Boolean circuit across all WHIR Merkle openings",
            "garbling table generation and streaming evaluation",
            "Bitcoin Script / BitVM3 settlement or dispute execution",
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
            raise SystemExit("RAMZK-05 boolean costs receipt differs")
        print("RAMZK-05 boolean costs receipt replay matched")
    elif args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"wrote {args.output}")
    else:
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
