"""Executable Boolean verifier kernels for RAMZK-06 using Arena's unmodified Circuit IR.

Compiles and evaluates 10 self-contained Boolean verifier kernels covering:
1. 116-bit Quintic vs 128-bit Poseidon12-Octic verifier arithmetic & Merkle digest checks:
   - 8-element vs 12-element KoalaBear Merkle digest equality (`poseidon8_digest_eq`, `poseidon12_digest_eq`)
   - Exact KoalaBear `F_P^5` (`X^5 + X^2 - 1`) vs `F_P^8` (`X^8 - 3`) extension addition & multiplication
2. Objective D private batch-clearing verifier boundary checks (`n = 8, 16`):
   - Signed 40-bit balance conservation (`sum(B_post) == sum(B_init)`) and non-negative solvency (`B_post >= 0`)
3. Objective A scaled payment-batch statement checkers (`B = 16, 32`):
   - Exact (vout: u32, amount: u64, script: 22B) equality checkers scaling RAMZK-05's B=1..4 kernels

Execution layer: evaluated_boolean_circuit (`corpus/bitvm_corpus/gc.py:Circuit`).
Garbling table generation, full monolithic WHIR verifier garbling, and Bitcoin Script
settlement/dispute execution are NOT executed here and remain explicitly excluded.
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
KB_WIDTH = 31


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

    def sub_mod(self, a, b, modulus: int):
        width = len(a)
        diff, borrow_not = self.subtract(a, b)
        # If a >= b (borrow_not == True), diff is already in [0, modulus); else add modulus.
        fixed, _ = self.add(diff, self.const(modulus, width))
        return [self.mux(borrow_not, diff[i], fixed[i]) for i in range(width)]

    def mul_mod(self, a, b, modulus: int):
        result = [False] * len(a)
        current = a
        for i, bit in enumerate(b):
            term = [self.and_(bit, x) for x in current]
            result = self.add_mod(result, term, modulus)
            if i + 1 < len(b):
                current = self.add_mod(current, current, modulus)
        return result

    def mul_small_const_mod(self, a, k: int, modulus: int):
        assert k >= 1
        out = a
        if k == 3:
            two = self.add_mod(a, a, modulus)
            return self.add_mod(two, a, modulus)
        raise ValueError(f"unsupported small constant {k}")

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


def encode_signed(values: list[int], width: int) -> list[int]:
    mask = (1 << width) - 1
    lo = -(1 << (width - 1))
    hi = (1 << (width - 1)) - 1
    out = []
    for v in values:
        if not (lo <= v <= hi):
            raise ValueError(f"signed value {v} out of {width}-bit range")
        u = v & mask
        out.extend((u >> i) & 1 for i in range(width))
    return out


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


def digest_eq_circuit(num_elems: int) -> Circuit:
    b = Builder(2 * num_elems * KB_WIDTH)
    lhs = [list(range(i * KB_WIDTH, (i + 1) * KB_WIDTH)) for i in range(num_elems)]
    off = num_elems * KB_WIDTH
    rhs = [list(range(off + i * KB_WIDTH, off + (i + 1) * KB_WIDTH)) for i in range(num_elems)]
    checks = [b.canonical(x, KOALABEAR_P) for x in lhs + rhs]
    checks.extend(b.eq_bits(x, y) for x, y in zip(lhs, rhs))
    return b.finish(b.all_(checks))


def ext_add_circuit(degree: int) -> Circuit:
    b = Builder(3 * degree * KB_WIDTH)
    a = [list(range(i * KB_WIDTH, (i + 1) * KB_WIDTH)) for i in range(degree)]
    o1 = degree * KB_WIDTH
    y = [list(range(o1 + i * KB_WIDTH, o1 + (i + 1) * KB_WIDTH)) for i in range(degree)]
    o2 = 2 * degree * KB_WIDTH
    c = [list(range(o2 + i * KB_WIDTH, o2 + (i + 1) * KB_WIDTH)) for i in range(degree)]
    checks = [b.canonical(v, KOALABEAR_P) for v in a + y + c]
    for i in range(degree):
        checks.append(b.eq_bits(b.add_mod(a[i], y[i], KOALABEAR_P), c[i]))
    return b.finish(b.all_(checks))


def quintic_mul_circuit() -> Circuit:
    """Exact KoalaBear F_P[X]/(X^5 + X^2 - 1) multiplication checker (X^5 = 1 - X^2)."""
    deg = 5
    b = Builder(3 * deg * KB_WIDTH)
    a = [list(range(i * KB_WIDTH, (i + 1) * KB_WIDTH)) for i in range(deg)]
    o1 = deg * KB_WIDTH
    y = [list(range(o1 + i * KB_WIDTH, o1 + (i + 1) * KB_WIDTH)) for i in range(deg)]
    o2 = 2 * deg * KB_WIDTH
    c = [list(range(o2 + i * KB_WIDTH, o2 + (i + 1) * KB_WIDTH)) for i in range(deg)]
    checks = [b.canonical(v, KOALABEAR_P) for v in a + y + c]

    # Schoolbook polynomial product in degree 0..8
    prod = [[False] * KB_WIDTH for _ in range(2 * deg - 1)]
    for i in range(deg):
        for j in range(deg):
            term = b.mul_mod(a[i], y[j], KOALABEAR_P)
            prod[i + j] = b.add_mod(prod[i + j], term, KOALABEAR_P)

    # Reduce X^8, X^7, X^6, X^5 top-down using X^5 = 1 - X^2:
    # X^k = X^(k-5) - X^(k-3)
    for k in range(2 * deg - 2, deg - 1, -1):
        coeff = prod[k]
        prod[k - 5] = b.add_mod(prod[k - 5], coeff, KOALABEAR_P)
        prod[k - 3] = b.sub_mod(prod[k - 3], coeff, KOALABEAR_P)

    for i in range(deg):
        checks.append(b.eq_bits(prod[i], c[i]))
    return b.finish(b.all_(checks))


def octic_mul_circuit() -> Circuit:
    """Exact KoalaBear F_P[X]/(X^8 - 3) multiplication checker (X^8 = 3)."""
    deg = 8
    b = Builder(3 * deg * KB_WIDTH)
    a = [list(range(i * KB_WIDTH, (i + 1) * KB_WIDTH)) for i in range(deg)]
    o1 = deg * KB_WIDTH
    y = [list(range(o1 + i * KB_WIDTH, o1 + (i + 1) * KB_WIDTH)) for i in range(deg)]
    o2 = 2 * deg * KB_WIDTH
    c = [list(range(o2 + i * KB_WIDTH, o2 + (i + 1) * KB_WIDTH)) for i in range(deg)]
    checks = [b.canonical(v, KOALABEAR_P) for v in a + y + c]

    prod = [[False] * KB_WIDTH for _ in range(2 * deg - 1)]
    for i in range(deg):
        for j in range(deg):
            term = b.mul_mod(a[i], y[j], KOALABEAR_P)
            prod[i + j] = b.add_mod(prod[i + j], term, KOALABEAR_P)

    # Reduce X^(8+k) = 3 * X^k for k in 0..6
    for k in range(deg - 1):
        scaled = b.mul_small_const_mod(prod[deg + k], 3, KOALABEAR_P)
        prod[k] = b.add_mod(prod[k], scaled, KOALABEAR_P)

    for i in range(deg):
        checks.append(b.eq_bits(prod[i], c[i]))
    return b.finish(b.all_(checks))


def batch_clearing_conservation_solvency_circuit(n: int, width: int = 40) -> Circuit:
    """Boolean checker for batch-clearing signed balance update, solvency, and conservation.

    Inputs (all `width`-bit two's complement, where `width=40` prevents signed overflow):
      - `b_init[0..n]`
      - `delta[0..n]`
      - `b_post[0..n]`
    Checks:
      1. `b_post[i] == b_init[i] + delta[i]` for all i
      2. `b_post[i] >= 0` (sign bit == 0) for all i
      3. `sum(delta[i]) == 0`
      4. `sum(b_post[i]) == sum(b_init[i])`
    """
    b = Builder(3 * n * width)
    b_init = [list(range(i * width, (i + 1) * width)) for i in range(n)]
    o1 = n * width
    delta = [list(range(o1 + i * width, o1 + (i + 1) * width)) for i in range(n)]
    o2 = 2 * n * width
    b_post = [list(range(o2 + i * width, o2 + (i + 1) * width)) for i in range(n)]

    checks = []
    sum_init = [False] * width
    sum_delta = [False] * width
    sum_post = [False] * width
    for i in range(n):
        updated, _ = b.add(b_init[i], delta[i])
        checks.append(b.eq_bits(updated, b_post[i]))
        # Non-negative solvency: MSB sign bit == 0
        checks.append(b.not_(b_post[i][width - 1]))
        sum_init, _ = b.add(sum_init, b_init[i])
        sum_delta, _ = b.add(sum_delta, delta[i])
        sum_post, _ = b.add(sum_post, b_post[i])

    checks.append(b.eq_bits(sum_delta, [False] * width))
    checks.append(b.eq_bits(sum_post, sum_init))
    return b.finish(b.all_(checks))


def batch_payment_statement_circuit(entries: list[tuple[int, int, bytes]]) -> Circuit:
    """Boolean checker for B payment statements: each checks (vout: u32, amount: u64, script: 22B)."""
    per_bits = 32 + 64 + 22 * 8
    b = Builder(len(entries) * per_bits)
    checks = []
    for idx, (vout, amount, script) in enumerate(entries):
        assert len(script) == 22
        off = idx * per_bits
        v_wires = list(range(off, off + 32))
        a_wires = list(range(off + 32, off + 96))
        s_wires = list(range(off + 96, off + per_bits))
        checks.append(b.eq_bits(v_wires, b.const(vout, 32)))
        checks.append(b.eq_bits(a_wires, b.const(amount, 64)))
        s_bits = [bool((byte >> bit) & 1) for byte in script for bit in range(8)]
        checks.append(b.eq_bits(s_wires, s_bits))
    return b.finish(b.all_(checks))


def quintic_mul_ref(a: list[int], y: list[int]) -> list[int]:
    p = KOALABEAR_P
    prod = [0] * 9
    for i in range(5):
        for j in range(5):
            prod[i + j] = (prod[i + j] + a[i] * y[j]) % p
    for k in range(8, 4, -1):
        c = prod[k]
        prod[k - 5] = (prod[k - 5] + c) % p
        prod[k - 3] = (prod[k - 3] - c) % p
    return prod[:5]


def octic_mul_ref(a: list[int], y: list[int]) -> list[int]:
    p = KOALABEAR_P
    prod = [0] * 15
    for i in range(8):
        for j in range(8):
            prod[i + j] = (prod[i + j] + a[i] * y[j]) % p
    for k in range(7):
        prod[k] = (prod[k] + 3 * prod[8 + k]) % p
    return prod[:8]


def evaluate_all() -> dict:
    rng = random.Random(20260606)
    kernels: dict[str, dict] = {}

    def record(name: str, circuit: Circuit, valid_cases: list[list[int]], invalid_cases: list[list[int]], note: str):
        for case in valid_cases:
            if circuit.evaluate(case) != [1]:
                raise AssertionError(f"{name}: valid case rejected")
        for case in invalid_cases:
            if circuit.evaluate(case) != [0]:
                raise AssertionError(f"{name}: invalid case accepted")
        kernels[name] = {
            **circuit_counts(circuit),
            "valid_cases_passed": len(valid_cases),
            "invalid_cases_rejected": len(invalid_cases),
            "note": note,
        }

    # 1. Poseidon2 8-elem vs 12-elem Merkle digest equality
    for elems, label in [(8, "poseidon8_digest_eq"), (12, "poseidon12_digest_eq")]:
        c = digest_eq_circuit(elems)
        valids, invalids = [], []
        for _ in range(3):
            d = [rng.randrange(KOALABEAR_P) for _ in range(elems)]
            valids.append(encode_ints(d + d, KB_WIDTH))
            bad = list(d)
            bad[-1] = (bad[-1] + 1) % KOALABEAR_P
            invalids.append(encode_ints(d + bad, KB_WIDTH))
        # Non-canonical >= P_KB check
        non_can = [KOALABEAR_P] + [0] * (elems - 1)
        invalids.append(encode_ints(non_can + non_can, KB_WIDTH))
        record(label, c, valids, invalids, f"{elems}-element KoalaBear Merkle digest equality + canonical range check")

    # 2. Extension addition F_P^5 vs F_P^8
    for deg, label in [(5, "koalabear_quintic_add"), (8, "koalabear_octic_add")]:
        c = ext_add_circuit(deg)
        valids, invalids = [], []
        for _ in range(3):
            a = [rng.randrange(KOALABEAR_P) for _ in range(deg)]
            y = [rng.randrange(KOALABEAR_P) for _ in range(deg)]
            s = [(x + z) % KOALABEAR_P for x, z in zip(a, y)]
            valids.append(encode_ints(a + y + s, KB_WIDTH))
            bad = list(s)
            bad[0] = (bad[0] + 1) % KOALABEAR_P
            invalids.append(encode_ints(a + y + bad, KB_WIDTH))
        record(label, c, valids, invalids, f"KoalaBear F_P^{deg} extension addition checker")

    # 3. Extension multiplication: Quintic (X^5 + X^2 - 1) vs Octic (X^8 - 3)
    cq = quintic_mul_circuit()
    valids, invalids = [], []
    for _ in range(2):
        a = [rng.randrange(KOALABEAR_P) for _ in range(5)]
        y = [rng.randrange(KOALABEAR_P) for _ in range(5)]
        prod = quintic_mul_ref(a, y)
        valids.append(encode_ints(a + y + prod, KB_WIDTH))
        bad = list(prod)
        bad[2] = (bad[2] + 1) % KOALABEAR_P
        invalids.append(encode_ints(a + y + bad, KB_WIDTH))
    record(
        "koalabear_quintic_mul_x5_p_x2_m1",
        cq,
        valids,
        invalids,
        "Exact KoalaBear F_P[X]/(X^5 + X^2 - 1) multiplication checker (116-bit PoseidonQuinticEngine verifier kernel)",
    )

    co = octic_mul_circuit()
    valids, invalids = [], []
    for _ in range(2):
        a = [rng.randrange(KOALABEAR_P) for _ in range(8)]
        y = [rng.randrange(KOALABEAR_P) for _ in range(8)]
        prod = octic_mul_ref(a, y)
        valids.append(encode_ints(a + y + prod, KB_WIDTH))
        bad = list(prod)
        bad[5] = (bad[5] + 1) % KOALABEAR_P
        invalids.append(encode_ints(a + y + bad, KB_WIDTH))
    record(
        "koalabear_octic_mul_x8_m3",
        co,
        valids,
        invalids,
        "Exact KoalaBear F_P[X]/(X^8 - 3) multiplication checker (128-bit Poseidon12OcticEngine verifier kernel)",
    )

    # 4. Objective D batch-clearing conservation + solvency (n=8, n=16)
    for n in (8, 16):
        cc = batch_clearing_conservation_solvency_circuit(n, width=40)
        b_init = [-500 if i == 0 else 10_000 + i * 333 for i in range(n)]
        delta = [1200 if i == 0 else (-1200 if i == 1 else (50 if i % 2 == 0 else -50)) for i in range(n)]
        assert sum(delta) == 0
        b_post = [x + d for x, d in zip(b_init, delta)]
        assert all(v >= 0 for v in b_post)
        valid = encode_signed(b_init + delta + b_post, 40)

        # Invalid 1: conservation broken
        bad_cons_post = list(b_post)
        bad_cons_post[0] += 1
        inv1 = encode_signed(b_init + delta + bad_cons_post, 40)
        # Invalid 2: insolvency (negative post balance)
        bad_init = list(b_init)
        bad_init[0] = -2000
        bad_post2 = [x + d for x, d in zip(bad_init, delta)]
        assert bad_post2[0] < 0
        inv2 = encode_signed(bad_init + delta + bad_post2, 40)
        record(
            f"batch_clearing_conservation_solvency_n{n}",
            cc,
            [valid],
            [inv1, inv2],
            f"Objective D batch-clearing signed conservation + non-negative solvency checker (n={n}, 40-bit two's complement)",
        )

    # 5. Scaled payment-batch statement checkers (B=16, B=32)
    for bsz in (16, 32):
        entries = [
            (i % 2, 100_000 + 7_777 * i, bytes([0x00, 0x14] + [(i * 19 + k) & 0xFF for k in range(20)]))
            for i in range(bsz)
        ]
        cp = batch_payment_statement_circuit(entries)
        valid = []
        for vout, amount, script in entries:
            valid.extend(encode_ints([vout], 32))
            valid.extend(encode_ints([amount], 64))
            valid.extend(encode_bytes_le(script))
        inv = list(valid)
        inv[-1] ^= 1
        inv_amt = list(valid)
        inv_amt[40] ^= 1
        record(
            f"batch_payment_statement_b{bsz}",
            cp,
            [valid],
            [inv, inv_amt],
            f"Objective A scaled payment-batch statement equality checker (B={bsz} invoices)",
        )

    octic_to_quintic_mul_and_ratio = round(
        kernels["koalabear_octic_mul_x8_m3"]["AND"] / kernels["koalabear_quintic_mul_x5_p_x2_m1"]["AND"],
        4,
    )
    digest12_to_digest8_and_ratio = round(
        kernels["poseidon12_digest_eq"]["AND"] / kernels["poseidon8_digest_eq"]["AND"],
        4,
    )

    return {
        "schema": "ramzk06.boolean_costs.v1",
        "execution_layer": "evaluated_boolean_circuit",
        "circuit_ir": "corpus/bitvm_corpus/gc.py:Circuit",
        "garbling_executed": False,
        "bitcoin_script_dispute_executed": False,
        "security_upgrade_ratios": {
            "octic_vs_quintic_mul_and_ratio": octic_to_quintic_mul_and_ratio,
            "poseidon12_vs_poseidon8_digest_eq_and_ratio": digest12_to_digest8_and_ratio,
        },
        "kernels": kernels,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", type=Path)
    mode.add_argument("--check", type=Path)
    args = ap.parse_args()

    payload = evaluate_all()
    rendered = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if args.write:
        args.write.parent.mkdir(parents=True, exist_ok=True)
        args.write.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"Wrote {args.write} ({len(payload['kernels'])} kernels)")
    else:
        existing = args.check.read_text(encoding="utf-8")
        if existing != rendered:
            raise SystemExit(f"RAMZK-06 boolean_costs mismatch against {args.check}")
        print(f"Verified {args.check} ({len(payload['kernels'])} kernels)")


if __name__ == "__main__":
    main()
