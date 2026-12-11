"""Executable Boolean verifier kernels using Arena's existing Circuit IR.

Counts cover the arithmetic kernels and their input range checks. Merkle hashing,
Fiat-Shamir, complete Freivalds composition, garbling and Bitcoin execution have
separate obligations. Half-gate payload uses two 16-byte labels per AND gate.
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


class Builder:
    """Constant folding around the unmodified Arena Boolean circuit builder."""
    def __init__(self, inputs):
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
        # Carry=1 exactly when a >= b.
        return self.add(a, [self.not_(x) for x in b], True)

    @staticmethod
    def const(value, width):
        return [bool(value >> i & 1) for i in range(width)]

    def canonical(self, a, modulus):
        _, carry = self.subtract(a, self.const(modulus, len(a)))
        return self.not_(carry)

    def add_mod(self, a, b, modulus):
        # Precondition: a,b are canonical. The enclosing kernel enforces it.
        width = len(a)
        raw, carry = self.add(a, b)
        raw.append(carry)
        reduced, large = self.subtract(raw, self.const(modulus, width + 1))
        return [self.mux(large, reduced[i], raw[i]) for i in range(width)]

    def mul_mod(self, a, b, modulus):
        result = [False] * len(a)
        current = a
        for i, bit in enumerate(b):
            term = [self.and_(bit, x) for x in current]
            result = self.add_mod(result, term, modulus)
            if i + 1 < len(b):
                current = self.add_mod(current, current, modulus)
        return result

    def scale_mod(self, a, scalar, modulus):
        result = [False] * len(a)
        current = a
        for i in range(scalar.bit_length()):
            if scalar >> i & 1:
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


def _settings(modulus, length):
    if type(modulus) is not int or not 3 <= modulus < (1 << 17):
        raise ValueError("kernel modulus must fit the toy bound")
    if type(length) is not int or not 1 <= length <= 128:
        raise ValueError("kernel length must be 1..128")
    # Primality is unnecessary for modular arithmetic correctness; the gym uses primes.
    return modulus.bit_length()


def parity_circuit(degree):
    if type(degree) is not int or not 2 <= degree <= 128:
        raise ValueError("degree must be 2..128")
    builder = Builder(degree)
    value = False
    for i in range(degree):
        value = builder.xor(value, i)
    return builder.finish(builder.not_(value))


def tanner_circuit(modulus=257, degree=8):
    width = _settings(modulus, degree)
    if degree > modulus:
        raise ValueError("local evaluation points must be distinct")
    builder = Builder(width * degree)
    words = [list(range(i * width, (i + 1) * width)) for i in range(degree)]
    checks = [builder.canonical(word, modulus) for word in words]
    total = [False] * width
    weighted = [False] * width
    for index, word in enumerate(words):
        total = builder.add_mod(total, word, modulus)
        weighted = builder.add_mod(weighted, builder.scale_mod(word, index, modulus), modulus)
    checks.extend(builder.not_(bit) for bit in total + weighted)
    return builder.finish(builder.all_(checks))


def dot_circuit(modulus=257, length=4):
    width = _settings(modulus, length)
    builder = Builder(width * (2 * length + 1))
    words = [list(range(i * width, (i + 1) * width)) for i in range(2 * length + 1)]
    checks = [builder.canonical(word, modulus) for word in words]
    total = [False] * width
    for left, right in zip(words[:length], words[length:2 * length]):
        total = builder.add_mod(total, builder.mul_mod(left, right, modulus), modulus)
    checks.extend(builder.not_(builder.xor(a, b)) for a, b in zip(total, words[-1]))
    return builder.finish(builder.all_(checks))


def encode(values, width):
    if any(type(x) is not int or not 0 <= x < (1 << width) for x in values):
        raise ValueError("input out of bit range")
    return [value >> i & 1 for value in values for i in range(width)]


def counts(circuit):
    histogram = Counter(gate[0] for gate in circuit.gates)
    return {"inputs_bits": circuit.inputs, "wires": circuit.wires,
            "AND": histogram["AND"], "XOR": histogram["XOR"], "NOT": histogram["NOT"],
            "conditional_half_gate_table_bytes_128bit_labels": 32 * histogram["AND"]}


def run_experiment():
    rows = []
    for degree in (3, 4, 6, 8, 12):
        circuit = parity_circuit(degree)
        for mask in range(1 << min(degree, 8)):
            bits = [mask >> i & 1 for i in range(degree)]
            assert circuit.evaluate(bits) == [int(sum(bits) % 2 == 0)]
        rows.append({"kernel": "binary_vertex_parity", "degree": degree,
                     "checked_vectors": 1 << min(degree, 8), **counts(circuit)})
    rng = random.Random(20261211)
    for degree in (4, 6, 8, 12):
        p = 257
        circuit = tanner_circuit(p, degree)
        cases = [[0] * degree, [1, p - 2, 1] + [0] * (degree - 3),
                 [p] + [0] * (degree - 1)]
        cases.extend([[rng.randrange(p) for _ in range(degree)] for _ in range(24)])
        for values in cases:
            expected = (all(x < p for x in values) and sum(values) % p == 0
                        and sum(i * x for i, x in enumerate(values)) % p == 0)
            assert circuit.evaluate(encode(values, p.bit_length())) == [int(expected)]
        rows.append({"kernel": "local_GRS_parity", "modulus": p, "degree": degree,
                     "checked_vectors": len(cases), **counts(circuit)})
    for p, length in ((257, 4), (257, 8), (65521, 4), (65521, 8)):
        circuit = dot_circuit(p, length)
        cases = []
        for _ in range(8):
            a = [rng.randrange(p) for _ in range(length)]
            b = [rng.randrange(p) for _ in range(length)]
            correct = sum(x * y for x, y in zip(a, b)) % p
            cases.extend([(a + b + [correct], True), (a + b + [(correct + 1) % p], False)])
        cases.append(([p] + [0] * (2 * length), False))
        for values, expected in cases:
            assert circuit.evaluate(encode(values, p.bit_length())) == [int(expected)]
        rows.append({"kernel": "modular_dot_product", "modulus": p, "length": length,
                     "checked_vectors": len(cases), **counts(circuit)})
    return {"schema": "ramzk01.arena_gates.v1", "execution_layer": "evaluated_boolean_circuit",
            "uses_existing_arena_ir": "corpus/bitvm_corpus/gc.py:Circuit",
            "range_checks_included": True, "garbling_executed": False,
            "full_verifier_compiled": False, "bitcoin_executed": False,
            "pq_security_proved": False,
            "excluded_costs": ["SHA-256 Merkle authentication", "statement commitment",
                               "challenge generation", "range-to-integer linkage", "complete matrix verifier",
                               "garbling setup", "Bitcoin script and dispute authorization"],
            "rows": rows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = run_experiment()
    if args.check:
        if result != json.loads(args.check.read_text()):
            raise SystemExit("gate receipt differs")
        print("gate receipt replay matched")
    elif args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print(f"wrote {args.output}")
    else:
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
