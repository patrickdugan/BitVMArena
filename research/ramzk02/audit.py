#!/usr/bin/env python3
"""Audit pinned RAMZK-02 evidence and enforce its execution and security scope."""

from __future__ import annotations

import argparse
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
L = 2**252 + 27742317777372353535851937790883648493
PRIMES = (65521, 65519, 65497, 65479, 65449, 65447, 65437, 65423, 65419, 65413, 65407)


def canonical(value):
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_upstream(upstream, record):
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True).strip()
    require(actual == record["commit"], "upstream commit mismatch")
    for relative, digest in record["upstream_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe provenance path")
        require(sha256((upstream / path).read_bytes()).hexdigest() == digest,
                "upstream content mismatch: " + relative)
    manifest = json.loads((upstream / "research/ramzk02/results/manifest.json").read_text())
    for relative, digest in manifest["source_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe source path")
        require(sha256((upstream / "research/ramzk02" / path).read_bytes()).hexdigest() == digest,
                "upstream source mismatch: " + relative)
    for relative, digest in manifest["dependencies"]["source_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe dependency path")
        require(sha256((upstream / "research/ramzk01" / path).read_bytes()).hexdigest() == digest,
                "frozen dependency mismatch: " + relative)
    for name, digest in manifest["receipt_sha256"].items():
        require(Path(name).name == name, "unsafe receipt path")
        require(sha256((upstream / "research/ramzk02/results" / name).read_bytes()).hexdigest() == digest,
                "upstream receipt mismatch: " + name)
    for name in ("ramfri_soundness.json", "private_matrix.json"):
        require((HERE / "upstream" / name).read_bytes() ==
                (upstream / "research/ramzk02/results" / name).read_bytes(),
                "imported receipt differs from pinned upstream: " + name)


def _fraction(value):
    require(type(value) is dict and set(value) == {"numerator", "denominator"}, "fraction schema mismatch")
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def crt_error(bound):
    require(type(bound) is int and 0 <= bound < L, "invalid integer residual bound")
    divisors = [1]
    product = 1
    for prime in PRIMES:
        product *= prime
        divisors += [value * prime for value in divisors]
    require(product > bound, "prime product fails integer coverage")
    if bound == 0:
        return Fraction(0)
    return Fraction(max(value for value in divisors if value <= bound), product)


def audit(ramfri, private):
    require(ramfri["schema"] == "ramzk02.ramfri_soundness.v1", "RamFRI schema mismatch")
    scope = ramfri["security_scope"]
    require(scope["global_finite_proximity_inequality"] is True, "finite theorem missing")
    for flag in ("asymptotic_locally_testable_family_proved", "zero_knowledge", "complete_fri_protocol",
                 "cryptographic_hash_binding_error_included"):
        require(scope[flag] is False, "RamFRI claim exceeds evidence: " + flag)
    certificate = ramfri["proximity_certificate"]
    require(certificate["alpha_is_exact"] is True, "finite constant is unproved")
    require(_fraction(certificate["alpha_lower_bound"]) == Fraction(2, 43), "finite constant changed")
    require(_fraction(certificate["alpha_upper_bound_from_witness"]) == Fraction(2, 43), "attaining witness changed")
    require(certificate["attaining_distance"] == 43, "distance certificate changed")
    query = ramfri["query_and_authentication"]
    t = query["iid_queries_needed"]
    require(type(t) is int and 1 <= t <= 10000 and 25**t * 2**128 <= 26**t and 25**(t - 1) * 2**128 > 26**(t - 1),
            "query threshold is not minimal")
    require(query["without_replacement_queries_needed"] == 26, "finite full-scan bound changed")
    require(query["opened_edge_symbols"] == query["total_edge_symbols"] == 52, "opening ledger changed")
    require(query["honest_membership_accepted"] and query["far_single_defect_word_rejected"],
            "authenticated verifier execution failed")

    require(private["schema"] == "ramzk02.private_matrix_execution.v1", "private protocol schema mismatch")
    require(private["execution_layer"] == "interactive_Ristretto255_commitment_and_Sigma_protocol",
            "private proof execution layer changed")
    controls = private["adversarial_checks"]
    require(type(controls) is dict and len(controls) == 16 and all(value is True for value in controls.values()),
            "executed adversarial control failed or is missing")
    for flag in ("post_quantum", "fiat_shamir", "malicious_verifier_zero_knowledge_proved",
                 "witness_values_in_saved_transcript", "raw_transcripts_saved"):
        require(private[flag] is False, "private protocol scope mismatch: " + flag)
    rows = private["rows"]
    require(len(rows) == 6 and {(r["dimension"], r["mode"]) for r in rows} ==
            {(n, mode) for n in (2, 4) for mode in ("direct", "field", "crt")}, "benchmark portfolio incomplete")
    comparisons = []
    for n in (2, 4):
        modes = {row["mode"]: row for row in rows if row["dimension"] == n}
        require(len({row["input_commitment_digest"] for row in modes.values()}) == 1,
                "compared modes use different input commitments")
        require(len({row["integer_residual_bound"] for row in modes.values()}) == 1,
                "compared modes use different integer bounds")
        for mode, row in modes.items():
            require(row["accepted"] is True and row["fixture_seeded"] is True, "honest native execution missing")
            require(row["input_bits"] == 16, "benchmark range changed")
            require(row["prover_tagged_json_bytes"] > 0 and
                    row["full_transcript_tagged_json_bytes"] > row["prover_tagged_json_bytes"], "wire accounting invalid")
            digest = row["transcript_sha256"]
            require(type(digest) is str and len(digest) == 64 and set(digest) <= set("0123456789abcdef"),
                    "transcript digest invalid")
            counts = row["component_counts"]
            quotient_bits = 1 + (n * 2**15 + 1).bit_length()
            auxiliaries = n**3 if mode == "direct" else n**2 if mode == "field" else 11 * (n*n + 3*n)
            products = n**3 if mode == "direct" else n**2 if mode == "field" else 11*n*n
            linears = n*n if mode == "direct" else n if mode == "field" else 22*n
            extra_bits = 11*n*(32 + 2*quotient_bits) if mode == "crt" else 0
            expected = {"input_commitments": 2*n*n, "auxiliary_commitments": auxiliaries,
                        "multiplication_proofs": products, "linear_proofs": linears,
                        "input_bit_or_proofs": 32*n*n, "auxiliary_bit_or_proofs": extra_bits,
                        "total_bit_or_proofs": 32*n*n + extra_bits}
            require(counts == expected, "hidden relation component ledger mismatch")
            for owner in ("prover_native_calls", "verifier_native_calls"):
                require(row[owner] and all(type(v) is int and v >= 0 for v in row[owner].values()),
                        "native counter ledger malformed")
                require(all(row[owner].get(key, 0) > 0 for key in
                            ("crypto_scalarmult_ristretto255", "crypto_core_ristretto255_add")),
                        "executed native group operations missing")
            error = _fraction(row["algebraic_error"])
            expected_error = Fraction(0) if mode == "direct" else Fraction(1, L) if mode == "field" else crt_error(row["integer_residual_bound"])
            require(error == expected_error and error <= Fraction(1, 2**128), "algebraic error ledger changed")
        comparisons.append({"dimension": n,
            "prover_tagged_json_bytes": {mode: row["prover_tagged_json_bytes"] for mode, row in sorted(modes.items())},
            "crt_to_field_bytes": {"numerator": modes["crt"]["prover_tagged_json_bytes"],
                                   "denominator": modes["field"]["prover_tagged_json_bytes"]},
            "crt_auxiliary_bit_or_proofs": modes["crt"]["component_counts"]["auxiliary_bit_or_proofs"],
            "field_auxiliary_bit_or_proofs": modes["field"]["component_counts"]["auxiliary_bit_or_proofs"]})
    return {"schema": "bitvmarena.ramzk02.audit.v1",
            "execution_layer": "pinned_native_receipt_and_scope_audit",
            "ramfri": {"exact_finite_alpha": {"numerator": 2, "denominator": 43},
                       "iid_queries_for_128_algebraic_bits": t, "opened_symbols": 52,
                       "verdict": ramfri["verdict"]},
            "private_matrix": {"honest_native_executions": 6, "adversarial_controls_passed": 16,
                               "comparisons": comparisons},
            "bitvm_script_executed": False, "garbled_full_verifier_executed": False,
            "post_quantum_protocol": False, "receipt_is_a_zk_proof": False,
            "evidence_scope": "upstream interactive native protocol runs; this companion audits saved evidence"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()
    pin = json.loads((HERE / "UPSTREAM.json").read_text())
    verify_upstream(args.upstream, pin)
    result = audit(*(json.loads((HERE / "upstream" / name).read_text())
                     for name in ("ramfri_soundness.json", "private_matrix.json")))
    result["upstream_commit"] = pin["commit"]
    payload = canonical(result)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload)
    else:
        require(args.check.read_text() == payload, "Arena audit receipt mismatch")
    print("verified pinned upstream sources, six native executions and finite RamFRI soundness ledger")


if __name__ == "__main__":
    main()
