#!/usr/bin/env python3
"""Audit pinned RAMZK-05 primary evidence, execution layers, crossover gates, and Boolean costs."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from boolean_costs import run_boolean_costs

HERE = Path(__file__).resolve().parent

IMPORTED_RECEIPTS = (
    "summary.json",
    "gpu_hiding_probe.json",
    "ramfri_study.json",
)


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"


def require(condition, message: str):
    if not condition:
        raise ValueError(message)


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
    manifest = json.loads((upstream / "research/ramzk05/results/manifest.json").read_text("utf-8"))
    for relative, digest in manifest["source_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe source path")
        require(
            sha256((upstream / "research/ramzk05" / path).read_bytes()).hexdigest() == digest,
            "upstream source mismatch: " + relative,
        )
    for relative, digest in manifest["receipt_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe receipt path")
        require(
            sha256((upstream / "research/ramzk05/results" / path).read_bytes()).hexdigest() == digest,
            "upstream receipt mismatch: " + relative,
        )
    for name in IMPORTED_RECEIPTS:
        require(
            (HERE / "upstream" / name).read_bytes()
            == (upstream / "research/ramzk05/results" / name).read_bytes(),
            "imported receipt differs from pinned upstream: " + name,
        )


def audit(receipts: dict[str, dict], boolean_costs: dict) -> dict:
    summary = receipts["summary.json"]
    gpu_probe = receipts["gpu_hiding_probe.json"]
    ramfri = receipts["ramfri_study.json"]

    require(summary["schema"] == "ramzk05.summary.v1", "summary schema mismatch")
    ex = summary["scope_exclusions"]
    require(
        ex["public_network_broadcast_executed"] is False
        and ex["settlement_execution_executed"] is False
        and ex["red_team_executed"] is False
        and ex["default_root_rust_crate_modified"] is False,
        "scope exclusions violated",
    )

    # 1. Core 31.1 regtest batch workload separation.
    core = summary["bitcoin_core_regtest_workload"]
    require(core["core_version"] == 310100, "Core version mismatch")
    require(core["same_block_payment_count"] == 32, "expected 32 same_block payments")
    require(core["multi_block_payment_count"] == 32, "expected 32 multi_block payments")
    require(core["multi_block_block_count"] == 4, "expected 4 multi_block blocks")
    require(core["same_block_confirmations"] >= 6, "same_block confirmation depth < 6")
    require(core["multi_block_min_confirmations"] >= 6, "multi_block confirmation depth < 6")
    require(core["synthetic_funds_only"] is True, "must use synthetic regtest funds only")
    require(core["zk_proof_executed_by_core"] is False, "Core workload must not claim ZK execution")

    # 2. Batched WHIR payment proofs & cold pure-CPU GPU verification.
    batch = summary["batched_whir_payments"]
    require(batch["primary_success_criterion_met"] is True, "primary batch Full-ZK success criterion unmet")
    require(
        batch["recursive_aggregation_supported_by_existing_backend"] is False,
        "recursive aggregation overclaimed on spartan-whir@14d6da42",
    )
    rows = batch["measured_and_accounted_rows"]
    by_case: dict[tuple[str, int, str], dict[str, dict]] = {}
    for row in rows:
        by_case.setdefault((row["topology"], row["batch_size"], row["strategy"]), {})[row["mode"]] = row
        if row["measured_proof"]:
            require(row["proof_bytes"] > 0 and row["prove_median_ms"] > 0, "empty batch proof metrics")
            require(row["verify_median_ms"] > 0 and row["peak_rss_mib"] > 0, "missing verify/RSS metrics")
            require(row["tamper_checks_rejected"] >= 4, "batch tamper checks incomplete")

    # Exact RAMZK-04 single-payment constraint parity (multi_block B=1 depth=4 -> 604,530 cons, 19 SHA-256 blocks).
    mb1 = by_case[("multi_block", 1, "single")]["full_zk_cpu"]
    require(mb1["num_cons"] == 604_530 and mb1["sha256_compression_blocks"] == 19, "RAMZK-04 B=1 parity broken")

    # Paired B=4 strategy comparison on same_block: shared_merkle_multiproof strictly beats combined_naive & shared_header.
    sb4_naive = by_case[("same_block", 4, "combined_naive")]["full_zk_cpu"]
    sb4_hdr = by_case[("same_block", 4, "shared_header")]["full_zk_cpu"]
    sb4_mp = by_case[("same_block", 4, "shared_merkle_multiproof")]["full_zk_cpu"]
    require(
        sb4_mp["num_cons"] < sb4_hdr["num_cons"] < sb4_naive["num_cons"],
        "same_block B=4 strategy constraint ordering violated",
    )
    require(
        sb4_mp["sha256_compression_blocks"] < sb4_hdr["sha256_compression_blocks"] < sb4_naive["sha256_compression_blocks"],
        "same_block B=4 SHA-256 reduction violated",
    )

    # Full-ZK amortization at B >= 8 strictly lowers bytes/payment and prove_ms/payment vs B=1.
    sb1 = by_case[("same_block", 1, "single")]["full_zk_cpu"]
    sb8_mp = by_case[("same_block", 8, "shared_merkle_multiproof")]["full_zk_cpu"]
    require(
        sb8_mp["bytes_per_payment"] < sb1["bytes_per_payment"] / 5.0
        and sb8_mp["prove_median_ms_per_payment"] < sb1["prove_median_ms_per_payment"],
        "same_block B=8 Full-ZK amortization gate unmet",
    )

    # Cold pure-CPU verification of GPU proofs must match vk_sha256 and proof_sha256.
    cold_map = batch["cold_pure_cpu_gpu_verifications"]
    require(len(cold_map) >= 3, "expected at least 3 cold pure-CPU GPU payment verifications")
    for tag, cold in cold_map.items():
        require(cold["verified"] is True and cold["tamper_rejected"] is True, f"{tag}: cold verify failed")
        matched = [
            r
            for r in rows
            if r["mode"] == "spark_gpu"
            and f"{r['topology']}_b{r['batch_size']}_{r['strategy']}" == tag
        ]
        require(len(matched) == 1, f"{tag}: unmatched spark_gpu receipt")
        require(
            matched[0]["vk_sha256"] == cold["vk_sha256"]
            and matched[0]["proof_sha256"] == cold["proof_sha256"],
            f"{tag}: cold verify VK/proof hash mismatch",
        )

    # 3. GPU Full-ZK Hiding-WHIR probe & honest visibility boundary.
    require(gpu_probe["schema"] == "ramzk05.gpu_hiding_whir_probe.v1", "gpu probe schema mismatch")
    require(gpu_probe["hybrid_pcs_gpu_hiding_supported"] is True, "hybrid GPU hiding probe failed")
    require(
        gpu_probe["end_to_end_spartan_full_zk_gpu_supported_zero_fork"] is False,
        "end-to-end zero-fork Spartan Full-ZK GPU overclaimed",
    )
    require(
        summary["gpu_full_zk_investigation"]["end_to_end_spartan_full_zk_gpu_supported_zero_fork"] is False,
        "summary GPU Full-ZK scope overclaimed",
    )
    probe_vars = [r["num_variables"] for r in gpu_probe["rows"]]
    require(probe_vars == [16, 18, 20], "gpu probe expected n_vars=[16, 18, 20]")
    for r in gpu_probe["rows"]:
        require(r["gpu_proof_verified_by_unmodified_cpu"] is True, "GPU hiding proof unverified on CPU")
        require(r["gpu_tampered_claim_rejected_by_cpu"] is True, "GPU hiding tamper accepted")
        require(r["commitment_bit_exact_with_cpu_same_seed"] is True, "GPU/CPU hiding commitment diverged")
        require(r["peak_vram_mib"] > 0, "GPU hiding VRAM missing")
    probe_n20 = gpu_probe["rows"][-1]
    require(probe_n20["gpu_commit_speedup"] > 2.0 and probe_n20["gpu_total_speedup"] > 1.5, "n_vars=20 speedup below gate")

    # 4. Field-native KoalaBear ZetaProofs & crossover audit.
    zeta = summary["zetaproofs_koalabear"]
    require(zeta["separate_from_payment_circuit"] is True, "ZetaProofs must stay separate from payments")
    xover = zeta["crossover_by_dimension"]
    require(set(xover.keys()) == {"n4", "n8", "n16", "n32", "n64", "n128"}, "missing Zeta dimensions")
    for row in zeta["rows"]:
        require(row["zero_wrap_certified"] is True, "Zeta row missing zero_wrap certification")
        require(
            row["max_equation_abs_bound"] < row["koalabear_half_modulus"],
            "Zeta row violates KoalaBear half-modulus wrap bound",
        )
        if row["mode"] == "field":
            require(row["algebraic_soundness_bits"] >= 153.0, "field Freivalds soundness < 153 bits")
        elif row["mode"] == "crt":
            require(row["algebraic_soundness_bits"] >= 129.0, "CRT Freivalds soundness < 129 bits")
    require(
        xover["n4"]["crt_vs_field_full_zk_bytes_ratio"] < 1.5,
        "KoalaBear n=4 CRT proof ratio failed to beat Ristretto255 7.13x penalty",
    )
    require(
        xover["n32"]["crt_cons"] < xover["n32"]["field_cons"] < xover["n32"]["direct_cons"]
        and xover["n32"]["crt_full_zk_bytes"] < xover["n32"]["field_full_zk_bytes"]
        and xover["n32"]["crt_full_zk_prove_ms"] < xover["n32"]["field_full_zk_prove_ms"],
        "KoalaBear n=32 CRT crossover gate unmet",
    )
    require(
        xover["n128"]["crt_cons"] < xover["n128"]["field_cons"] < xover["n128"]["direct_cons"],
        "KoalaBear n=128 constraint ordering violated",
    )
    z_cold = zeta["cold_pure_cpu_gpu_verifications"]
    require(len(z_cold) >= 3, "expected n=64 cold CPU GPU verifications for direct/field/crt")
    for k, c in z_cold.items():
        require(c["verified"] is True and c["tamper_rejected"] is True, f"zeta cold verify failed: {k}")

    # 5. Separate RamFRI coding research arm audit.
    require(ramfri["schema"] == "ramzk05.ramfri_research_arm.v1", "RamFRI schema mismatch")
    require(ramfri["separate_from_payment_proof_backend"] is True, "RamFRI separation violated")
    require(ramfri["replaces_whir"] is False, "RamFRI must not claim to replace WHIR")
    require(
        ramfri["decision"] == "KEEP_SEPARATE_CODING_RESEARCH_ARM_RETAIN_WHIR_OPERATIONAL",
        "RamFRI decision mismatch",
    )
    insts = ramfri["larger_graphs_and_local_codes"]["instances"]
    require(len(insts) == 8, "expected 8 PG(2,q) Tanner instances")
    pg23 = insts[0]
    require(
        pg23["block_length_n"] == 52 and pg23["dimension_k"] == 3 and pg23["distance_observed"] == 24,
        "PG(2,3) [52,3,24] baseline reproduction failed",
    )
    collapsed = [x for x in insts if x["dimension_k"] == 0]
    require(len(collapsed) == 1 and collapsed[0]["q"] == 4, "expected PG(2,4) k0=2 collapse")
    for inst in insts:
        if inst["dimension_k"] > 0:
            require(
                all(t["opened_fraction"] == 1.0 and not t["sublinear_opening_achieved"] for t in inst["testers"]),
                f"{inst['label']}: unexpected sublinear opening claim",
            )
    eb = ramfri["evaluation_binding_techniques"]
    require(
        eb["tensor_ligero_pg24_k0_3"]["honest_verified"] is True
        and eb["tensor_ligero_pg24_k0_3"]["forged_y_rejected_in_24_cols"] is True
        and eb["tensor_ligero_pg25_k0_4"]["honest_verified"] is True
        and eb["tensor_ligero_pg25_k0_4"]["forged_y_rejected_in_24_cols"] is True
        and eb["sumcheck_rs_quotient_m4_n64"]["forged_quotient_certified_mds_distance"] == 49
        and eb["sumcheck_rs_quotient_m5_n128"]["forged_quotient_certified_mds_distance"] == 97,
        "RamFRI evaluation-binding verification failed",
    )

    # 6. BitVMArena evaluated Boolean costs audit.
    require(boolean_costs["schema"] == "ramzk05.arena_boolean_costs.v1", "Boolean costs schema mismatch")
    require(boolean_costs["garbling_executed"] is False, "garbling scope overclaimed")
    require(boolean_costs["bitcoin_script_dispute_executed"] is False, "Bitcoin Script scope overclaimed")
    require(boolean_costs["full_whir_verifier_garbled_here"] is False, "full WHIR garbling overclaimed")
    require(len(boolean_costs["rows"]) == 14, "expected 14 evaluated RAMZK-05 Boolean kernels")

    # Gather best measured Full-ZK amortization entry for the audit digest.
    measured_highlights = [h for h in batch["amortization_highlights"] if h["full_zk_measured"]]
    best_zk = max(measured_highlights, key=lambda h: h["full_zk_bytes_per_payment_reduction_vs_b1_x"])

    return {
        "schema": "bitvmarena.ramzk05.audit.v1",
        "execution_layer": "pinned_batched_whir_koalabear_zeta_ramfri_and_boolean_audit",
        "batched_whir_payments": {
            "primary_success_criterion_met": True,
            "core_payments_observed": 64,
            "zk_proof_executed_by_core": False,
            "recursive_aggregation_supported_by_existing_backend": False,
            "measured_proof_receipts": sum(1 for r in rows if r["measured_proof"]),
            "cold_pure_cpu_gpu_verifications": len(cold_map),
            "best_full_zk_amortization": {
                "topology": best_zk["topology"],
                "batch_size": best_zk["batch_size"],
                "strategy": best_zk["strategy"],
                "full_zk_bytes_per_payment": best_zk["full_zk_bytes_per_payment"],
                "bytes_reduction_vs_b1_x": best_zk["full_zk_bytes_per_payment_reduction_vs_b1_x"],
                "prove_ms_per_payment": best_zk["full_zk_prove_ms_per_payment"],
                "prove_speedup_vs_b1_x": best_zk["full_zk_prove_per_payment_speedup_vs_b1_x"],
            },
        },
        "gpu_full_zk_investigation": {
            "hybrid_pcs_gpu_hiding_supported": True,
            "end_to_end_spartan_full_zk_gpu_supported_zero_fork": False,
            "n_vars_20_commit_speedup": round(probe_n20["gpu_commit_speedup"], 3),
            "n_vars_20_total_speedup": round(probe_n20["gpu_total_speedup"], 3),
        },
        "zetaproofs_koalabear": {
            "separate_from_payment_circuit": True,
            "ristretto255_ramzk04_n4_ratio": 7.13,
            "koalabear_n4_ratio": xover["n4"]["crt_vs_field_full_zk_bytes_ratio"],
            "full_crossover_dimension": 32,
            "n32_crt_vs_field_cons_ratio": xover["n32"]["crt_vs_field_cons_ratio"],
            "n32_crt_vs_field_prove_ratio": xover["n32"]["crt_vs_field_prove_ratio"],
            "n128_crt_vs_direct_cons_ratio": xover["n128"]["crt_vs_direct_cons_ratio"],
            "cold_pure_cpu_gpu_verifications": len(z_cold),
        },
        "ramfri_research_arm": {
            "decision": ramfri["decision"],
            "replaces_whir": False,
            "instances_evaluated": len(insts),
            "max_rate_achieved": summary["ramfri_research_arm"]["max_rate_achieved"],
            "max_certified_d_ss": summary["ramfri_research_arm"]["max_certified_d_ss"],
            "all_local_testers_saturate_100pct": True,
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
        require(args.check.read_text("utf-8") == payload, "Arena RAMZK-05 audit receipt mismatch")
    print(
        "verified pinned RAMZK-05 batched WHIR Full-ZK/CPU/GPU, GPU Hiding-WHIR probe, "
        "KoalaBear ZetaProofs crossover, RamFRI study, and 14 Boolean kernels"
    )


if __name__ == "__main__":
    main()
