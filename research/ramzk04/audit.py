#!/usr/bin/env python3
"""Audit pinned RAMZK-04 primary evidence, execution layers, and security scope."""

from __future__ import annotations

import argparse
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from boolean_costs import run_boolean_costs

HERE = Path(__file__).resolve().parent
L = 2**252 + 27742317777372353535851937790883648493
PRIMES = (65521, 65519, 65497, 65479, 65449, 65447, 65437, 65423, 65419, 65413, 65407)

IMPORTED_RECEIPTS = (
    "whir_full_zk_cpu.json",
    "whir_spark_cpu.json",
    "whir_spark_gpu.json",
    "whir_cold_cpu_verify_of_cpu_proof.json",
    "whir_cold_cpu_verify_of_gpu_proof.json",
    "zetaproofs_payment.json",
    "ramfri_arm.json",
    "summary.json",
)


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"


def require(condition, message: str):
    if not condition:
        raise ValueError(message)


def _fraction(value) -> Fraction:
    require(type(value) is dict and set(value) == {"numerator", "denominator"}, "fraction schema mismatch")
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def crt_error(bound: int) -> Fraction:
    require(type(bound) is int and 0 <= bound < L, "invalid integer residual bound")
    divisors = [1]
    product = 1
    for prime in PRIMES:
        product *= prime
        divisors += [v * prime for v in divisors]
    require(product > bound, "prime product fails integer coverage")
    if bound == 0:
        return Fraction(0)
    return Fraction(max(v for v in divisors if v <= bound), product)


def verify_upstream(upstream: Path, pin: dict):
    actual_head = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=upstream, text=True
    ).strip()
    require(actual_head == pin["commit"], "upstream commit mismatch")
    for relative, digest in pin["upstream_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe provenance path")
        require(
            sha256((upstream / path).read_bytes()).hexdigest() == digest,
            "upstream content mismatch: " + relative,
        )
    manifest = json.loads((upstream / "research/ramzk04/results/manifest.json").read_text("utf-8"))
    for relative, digest in manifest["source_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe source path")
        require(
            sha256((upstream / "research/ramzk04" / path).read_bytes()).hexdigest() == digest,
            "upstream source mismatch: " + relative,
        )
    for name, digest in manifest["receipt_sha256"].items():
        require(Path(name).name == name, "unsafe receipt path")
        require(
            sha256((upstream / "research/ramzk04/results" / name).read_bytes()).hexdigest() == digest,
            "upstream receipt mismatch: " + name,
        )
    for name in IMPORTED_RECEIPTS:
        require(
            (HERE / "upstream" / name).read_bytes()
            == (upstream / "research/ramzk04/results" / name).read_bytes(),
            "imported receipt differs from pinned upstream: " + name,
        )


def audit(receipts: dict[str, dict], boolean_costs: dict) -> dict:
    full_zk = receipts["whir_full_zk_cpu.json"]
    spark_cpu = receipts["whir_spark_cpu.json"]
    spark_gpu = receipts["whir_spark_gpu.json"]
    cold_cpu = receipts["whir_cold_cpu_verify_of_cpu_proof.json"]
    cold_gpu = receipts["whir_cold_cpu_verify_of_gpu_proof.json"]
    zeta = receipts["zetaproofs_payment.json"]
    ramfri = receipts["ramfri_arm.json"]
    summary = receipts["summary.json"]

    # 1. Core regtest payment receipt separation (never call SHA-256 receipt a ZK proof).
    core = summary["bitcoin_core_regtest_receipt"]
    require(core["core_version"] == 310100, "Core version mismatch")
    require(core["amount_sat"] == 10_000, "payment amount must be 10,000 sat")
    require(core["confirmations"] >= 6, "confirmation depth unmet")
    require(core["zk_proof_executed_by_core"] is False, "Core receipt must not claim ZK proof")

    # 2. WHIR Full-ZK & CPU/GPU SPARK verification & tamper gates.
    for label, rec, expect_zk in (
        ("full_zk_cpu", full_zk, True),
        ("spark_cpu", spark_cpu, False),
        ("spark_gpu", spark_gpu, False),
    ):
        require(rec["schema"] == "ramzk04.whir_payment_proof.v1", f"{label} schema mismatch")
        require(rec["zero_knowledge"] is expect_zk, f"{label} zero_knowledge mismatch")
        require(rec["verified"] is True, f"{label} proof unverified")
        require(rec["proof_bytes"] > 0 and rec["vk_bytes"] > 0, f"{label} empty proof/vk")
        require(rec["prove_ms"] > 0 and rec["verify_ms"] > 0, f"{label} non-positive timings")
        require(rec["peak_rss_bytes"] > 0, f"{label} missing peak RSS measurement")
        require(
            rec["public_statement"]["amount_sat"] == 10_000
            and rec["public_statement"]["public_input_count"] == 79
            and rec["public_statement"]["blockhash_display_hex"] == core["blockhash"]
            and rec["public_statement"]["recipient_script_hex"] == core["invoice_script_hex"]
            and rec["public_statement"]["output_index"] == core["vout"],
            f"{label} public statement does not match Core payment receipt",
        )
        require(
            len(rec["tamper_checks"]) >= 5 and all(c["rejected"] is True for c in rec["tamper_checks"]),
            f"{label} negative tamper checks incomplete or accepted",
        )

    require(
        full_zk["relation_digest_hex"]
        == spark_cpu["relation_digest_hex"]
        == spark_gpu["relation_digest_hex"],
        "R1CS relation digest mismatch across WHIR proof modes",
    )
    require(
        spark_cpu["vk_sha256"] == spark_gpu["vk_sha256"] == cold_cpu["vk_sha256"] == cold_gpu["vk_sha256"],
        "SPARK VK hash mismatch between CPU, GPU, and independent cold CPU verifier",
    )
    require(
        cold_cpu["verified"] is True and cold_gpu["verified"] is True,
        "independent pure-CPU cold verification failed",
    )
    require(
        cold_gpu["proof_sha256"] == spark_gpu["proof_sha256"],
        "cold verifier proof hash differs from GPU proof",
    )
    require(
        cold_cpu["proof_sha256"] == spark_cpu["proof_sha256"],
        "cold verifier proof hash differs from CPU proof",
    )
    require(
        len(cold_gpu["tamper_checks"]) >= 5 and all(c["rejected"] is True for c in cold_gpu["tamper_checks"]),
        "cold CPU verifier tamper checks failed",
    )
    hyd_tel = spark_gpu["gpu_hydration_telemetry"]
    gpu_tel = spark_gpu["gpu_prove_telemetry"]
    require(
        isinstance(hyd_tel, dict) and hyd_tel.get("vk_fixed_commitments_matched") is True,
        "GPU fixed commitment match assertion missing",
    )
    require(
        isinstance(gpu_tel, dict)
        and gpu_tel.get("gpu_kernel_ms", 0) > 0
        and gpu_tel.get("resident_handoff_hits", 0) > 0
        and gpu_tel.get("peak_vram_bytes", 0) > 0,
        "GPU prove telemetry missing executed CUDA measurements",
    )
    require(
        summary["whir_payment_proofs"]["transparent_spark_gpu_rtx5080"]["gpu_full_zk_supported"] is False,
        "GPU full-ZK scope must remain honestly labeled unsupported",
    )

    # 3. Experimental ZetaProofs payment subrelation & linkage cost audit.
    require(zeta["schema"] == "ramzk04.zetaproofs_payment_subrelation.v1", "ZetaProofs schema mismatch")
    require(zeta["all_honest_accepted"] is True, "ZetaProofs honest execution failed")
    require(zeta["shared_input_commitments_verified"] is True, "ZetaProofs shared commitment check missing")
    for flag in ("post_quantum", "fiat_shamir", "malicious_verifier_zero_knowledge_proved"):
        require(zeta[flag] is False, "ZetaProofs scope overclaim: " + flag)
    t_ctrls = zeta["tamper_controls"]
    require(
        len(t_ctrls) == 3 and all(v is True for v in t_ctrls.values()),
        "ZetaProofs tampered-amount controls failed",
    )
    z_rows = zeta["rows"]
    require(
        len(z_rows) == 6
        and {(r["dimension"], r["mode"]) for r in z_rows}
        == {(n, m) for n in (2, 4) for m in ("direct", "field", "crt")},
        "ZetaProofs mode/dimension matrix incomplete",
    )
    for n in (2, 4):
        by_mode = {r["mode"]: r for r in z_rows if r["dimension"] == n}
        require(len({r["input_commitment_digest"] for r in by_mode.values()}) == 1, "unmatched input commitments")
        for mode, row in by_mode.items():
            require(row["linked_amount_sat"] == 10_000, "ZetaProofs row not anchored to 10,000 sat")
            require(row["prover_ms"] > 0 and row["verifier_ms"] > 0, "ZetaProofs timings missing")
            require(row["prover_scalar_mults"] > 0 and row["verifier_scalar_mults"] > 0, "native group ops missing")
            quotient_bits = 1 + (n * 2**15 + 1).bit_length()
            extra_bits = 11 * n * (32 + 2 * quotient_bits) if mode == "crt" else 0
            require(
                row["component_counts"]["auxiliary_bit_or_proofs"] == extra_bits,
                "ZetaProofs auxiliary residue/quotient range proofs omitted or altered",
            )
            err = _fraction(row["algebraic_error"])
            expected_err = (
                Fraction(0)
                if mode == "direct"
                else Fraction(1, L)
                if mode == "field"
                else crt_error(row["integer_residual_bound"])
            )
            require(err == expected_err and err <= Fraction(1, 2**128), "ZetaProofs error ledger mismatch")
    cross = zeta["cross_backend_linkage_ledger"]
    require(
        cross["executed_public_amount_anchor"]["extra_r1cs_constraints"] == 0
        and cross["analyzed_private_amount_bridge_not_executed"]["option_b1_non_native_pedersen_in_r1cs"][
            "estimated_extra_r1cs_constraints"
        ]
        > 500_000,
        "cross-backend linkage ledger incomplete",
    )

    # 4. Separate RamFRI coding research arm audit.
    require(ramfri["schema"] == "ramzk04.ramfri_research_arm.v1", "RamFRI schema mismatch")
    require(ramfri["separate_from_payment_proof_backend"] is True, "RamFRI separation violated")
    require(ramfri["replaces_whir"] is False, "RamFRI must not claim to replace WHIR")
    require(
        ramfri["decision"] == "KEEP_SEPARATE_CODING_RESEARCH_ARM_DO_NOT_REPLACE_WHIR",
        "RamFRI decision mismatch",
    )
    by_tester = {t["tester"]: t for t in ramfri["tester_redesign"]["testers"]}
    expected_testers = {
        "single_vertex_baseline": ("2/43", 2263, 25, 26),
        "edge_pair_2vertex": ("4/43", 1109, 48, 52),
        "closed_star_5vertex": ("10/43", 416, 21, 26),
    }
    require(set(by_tester) == set(expected_testers), "RamFRI tester list mismatch")
    for name, (alpha_str, t_exp, num, den) in expected_testers.items():
        row = by_tester[name]
        require(row["exact_alpha"] == alpha_str, f"{name} alpha changed")
        t = row["min_queries_128bit_with_replacement"]
        require(
            t == t_exp and num**t * 2**128 <= den**t and num**(t - 1) * 2**128 > den**(t - 1),
            f"{name} 128-bit query threshold not minimal",
        )
        require(row["opened_symbols"] == 52 and row["sublinear_opening_achieved"] is False, f"{name} opening ledger changed")
    require(
        ramfri["folding_and_correlated_agreement"]["dyadic_folding_tower_available"] is False,
        "RamFRI dyadic folding status overclaimed",
    )
    eb = ramfri["evaluation_binding"]
    require(eb["unbound_local_tester_equivocation_attack"]["attack_succeeded"] is True, "equivocation control missing")
    require(eb["rs_quotient_control_F257"]["exact_mds_gap_verified"] is True, "RS quotient control failed")
    require(len(ramfri["explicit_requirements_ledger"]) == 5, "RamFRI requirements ledger incomplete")

    # 5. BitVMArena evaluated Boolean costs audit.
    require(boolean_costs["schema"] == "ramzk04.arena_boolean_costs.v1", "Boolean costs schema mismatch")
    require(boolean_costs["garbling_executed"] is False, "garbling scope mismatch")
    require(boolean_costs["bitcoin_script_dispute_executed"] is False, "Bitcoin Script scope mismatch")
    require(len(boolean_costs["rows"]) == 9, "expected 9 evaluated Boolean kernels")

    return {
        "schema": "bitvmarena.ramzk04.audit.v1",
        "execution_layer": "pinned_native_whir_zetaproofs_ramfri_and_boolean_audit",
        "whir_payment_proof": {
            "statement_schema": full_zk["statement_schema"],
            "relation_digest_hex": full_zk["relation_digest_hex"],
            "num_cons": full_zk["circuit_accounting"]["num_cons"],
            "num_vars": full_zk["circuit_accounting"]["num_vars"],
            "num_io": full_zk["circuit_accounting"]["num_io"],
            "sha256_compression_blocks": full_zk["circuit_accounting"]["sha256_compression_blocks"],
            "full_zk_cpu_verified": True,
            "full_zk_proof_bytes": full_zk["proof_bytes"],
            "spark_cpu_verified": True,
            "spark_gpu_rtx5080_pure_cpu_verified": True,
            "spark_vk_sha256": spark_cpu["vk_sha256"],
            "spark_cpu_proof_bytes": spark_cpu["proof_bytes"],
            "spark_gpu_proof_bytes": spark_gpu["proof_bytes"],
            "gpu_prove_speedup_vs_cpu": summary["whir_payment_proofs"]["transparent_spark_gpu_rtx5080"][
                "prove_speedup_vs_cpu"
            ],
        },
        "zetaproofs_subrelation": {
            "honest_executions": 6,
            "tamper_controls_passed": 3,
            "n2_crt_vs_field_byte_ratio": zeta["intra_zetaproofs_linkage_deltas"]["n2"]["crt_vs_field_byte_ratio"],
            "n4_crt_vs_field_byte_ratio": zeta["intra_zetaproofs_linkage_deltas"]["n4"]["crt_vs_field_byte_ratio"],
            "post_quantum": False,
        },
        "ramfri_research_arm": {
            "decision": ramfri["decision"],
            "single_vertex_alpha": "2/43",
            "edge_pair_alpha": "4/43",
            "closed_star_alpha": "10/43",
            "rs_quotient_control_mds_gap": "13/16",
            "replaces_whir": False,
        },
        "boolean_kernels_evaluated": len(boolean_costs["rows"]),
        "bitvm_settlement_executed": False,
        "red_team_executed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--check", type=Path)
    args = parser.parse_args()

    pin = json.loads((HERE / "UPSTREAM.json").read_text("utf-8"))
    verify_upstream(args.upstream, pin)
    receipts = {
        name: json.loads((HERE / "upstream" / name).read_text("utf-8"))
        for name in IMPORTED_RECEIPTS
    }
    bool_costs = json.loads((HERE / "results" / "boolean_costs.json").read_text("utf-8"))
    require(bool_costs == run_boolean_costs(), "boolean_costs.json replay mismatch")

    result = audit(receipts, bool_costs)
    result["upstream_commit"] = pin["commit"]
    payload = canonical(result)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8", newline="\n")
    else:
        require(args.check.read_text("utf-8") == payload, "Arena RAMZK-04 audit receipt mismatch")
    print("verified pinned RAMZK-04 WHIR Full-ZK/CPU/GPU, ZetaProofs linkage, RamFRI arm, and Boolean costs")


if __name__ == "__main__":
    main()
