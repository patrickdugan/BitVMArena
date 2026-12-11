#!/usr/bin/env python3
"""Audit pinned RAMZK-06 primary evidence, execution layers, memory/GPU/security/clearing gates, and Boolean costs."""

from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from boolean_costs import evaluate_all

HERE = Path(__file__).resolve().parent

IMPORTED_RECEIPTS = (
    "benchmark_summary.json",
    "manifest.json",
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
    manifest = json.loads((upstream / "research/ramzk06/results/manifest.json").read_text("utf-8"))
    for relative, digest in manifest["source_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe source path")
        require(
            sha256((upstream / "research/ramzk06" / path).read_bytes()).hexdigest() == digest,
            "upstream source mismatch: " + relative,
        )
    for relative, digest in manifest["receipt_sha256"].items():
        path = Path(relative)
        require(not path.is_absolute() and ".." not in path.parts, "unsafe receipt path")
        require(
            sha256((upstream / "research/ramzk06/results" / path).read_bytes()).hexdigest() == digest,
            "upstream receipt mismatch: " + relative,
        )
    for name in IMPORTED_RECEIPTS:
        require(
            (HERE / "upstream" / name).read_bytes()
            == (upstream / "research/ramzk06/results" / name).read_bytes(),
            "imported receipt differs from pinned upstream: " + name,
        )


def audit(receipts: dict[str, dict], boolean_costs: dict) -> dict:
    summary = receipts["benchmark_summary.json"]
    manifest = receipts["manifest.json"]

    require(summary["schema"] == "ramzk06.benchmark_summary.v1", "summary schema mismatch")
    require(manifest["schema"] == "ramzk06.manifest.v1", "manifest schema mismatch")
    ex = summary["scope_exclusions"]
    require(
        ex["public_network_broadcast_executed"] is False
        and ex["settlement_execution_executed"] is False
        and ex["red_team_executed"] is False
        and ex["default_root_rust_crate_modified"] is False
        and ex["honest_synthetic_and_regtest_only"] is True,
        "scope exclusions violated",
    )

    # Objective A: Memory ceiling broken on all 4 required targets with cold unmodified upstream verification.
    mp = summary["memory_profile"]
    cv = summary["cold_verify"]
    ab = summary["ab_memory_deltas"]
    require(ab["zeta_n64_crt"]["hwm_reduction_factor"] >= 3.0, "zeta n=64 HWM reduction < 3x")
    require(ab["multi_block_b8"]["hwm_reduction_factor"] >= 1.5, "multi_block B=8 HWM reduction < 1.5x")

    obj_a_targets = {}
    for target, cv_key, max_hwm_mib in [
        ("zeta_n128_crt_compact_staged_cpu", "zeta_n128_crt_cpu", 10_000.0),
        ("same_block_b32_compact_staged_cpu", "same_block_b32_cpu", 18_000.0),
        ("multi_block_b16_compact_staged_cpu", "multi_block_b16_cpu", 18_000.0),
        ("multi_block_b32_compact_staged_cpu", "multi_block_b32_cpu", 18_000.0),
    ]:
        row = mp[target]
        require(row["accounting_only"] is False, f"{target} must be a live proof")
        pr = row["proof_run"]
        require(pr["verified_in_process"] is True and pr["tamper_rejected_in_process"] is True, f"{target} unverified")
        require(pr["witness_hiding"] is True, f"{target} must be Full-ZK witness-hiding")
        require(pr["peak_hwm_mib"] <= max_hwm_mib, f"{target} exceeded HWM budget")
        cold = cv[cv_key]
        require(cold["tamper_rejected"] is True and cold["verify_ms"] > 0, f"{cv_key} cold verify invalid")
        require("14d6da4211eda59e65cfd0af5e2dcd89d523edc3" in cold["upstream_crate"], "cold verify not pinned upstream")
        require(cold["proof_bytes"] == pr["proof_bytes"], f"{cv_key} proof_bytes mismatch")
        obj_a_targets[target] = {
            "num_cons": row["num_cons"],
            "value_domain_size": row["value_domain_size"],
            "peak_hwm_mib": pr["peak_hwm_mib"],
            "proof_bytes": pr["proof_bytes"],
            "cold_upstream_verify_ms": cold["verify_ms"],
        }

    # Objective B: End-to-end RTX 5080 Full-ZK GPU witness hiding + unmodified upstream pure-CPU verify.
    gz = summary["gpu_full_zk"]
    gpu_zk_cases = [
        (k, v)
        for k, v in gz.items()
        if isinstance(v, dict)
        and v.get("proof_run", {}).get("mode") == "full_zk_gpu_staged"
    ]
    require(len(gpu_zk_cases) >= 1, "expected at least one end-to-end RTX 5080 Full-ZK GPU proof")
    gpu_summary = {}
    for k, v in gpu_zk_cases:
        pr = v["proof_run"]
        require(pr["witness_hiding"] is True, f"{k} must be witness-hiding")
        require(pr["verified_in_process"] is True and pr["tamper_rejected_in_process"] is True, f"{k} unverified")
        require((pr["gpu_mmcs_commits"] or 0) > 0, f"{k} did not execute GPU MMCS commits")
        require(k in cv, f"{k} missing cold pure-CPU unmodified upstream verification")
        cold = cv[k]
        require(cold["tamper_rejected"] is True and cold["proof_bytes"] == pr["proof_bytes"], f"{k} cold verify mismatch")
        gpu_summary[k] = {
            "setup_ms": pr["setup_ms"],
            "prove_median_ms": pr["prove_median_ms"],
            "proof_bytes": pr["proof_bytes"],
            "gpu_mmcs_commits": pr["gpu_mmcs_commits"],
            "gpu_resident_handoff_hits": pr["gpu_resident_handoff_hits"],
            "gpu_peak_vram_mib": pr["gpu_peak_vram_mib"],
            "cold_upstream_verify_ms": cold["verify_ms"],
        }

    # Objective C: 116-bit Quintic vs 128-bit Poseidon12-Octic classical security & separate quantum bound.
    s128 = summary["security_128"]
    require(len(s128) == 12, "expected 12 paired security_128 configs (3 workloads x 4 profiles)")
    for prefix in ("payment_b1", "zeta_n32_crt", "clearing_n16_field"):
        q_j = s128[f"{prefix}_116bit_johnson"]
        q_u = s128[f"{prefix}_116bit_unique"]
        o_j = s128[f"{prefix}_128bit_johnson"]
        o_u = s128[f"{prefix}_128bit_unique"]
        require(q_j["attainable_security_bits"] == 116 and q_j["engine_digest_elems"] == 8, f"{prefix} 116-bit invalid")
        require(q_u["attainable_security_bits"] == 116 and q_u["soundness_assumption"] == "UniqueDecoding", f"{prefix} 116u invalid")
        require(
            o_j["attainable_security_bits"] >= 128
            and o_j["engine_digest_elems"] == 12
            and o_j["extension_degree"] == 8
            and o_j["soundness_assumption"] == "JohnsonBound",
            f"{prefix} 128-bit JohnsonBound invalid",
        )
        require(
            o_u["attainable_security_bits"] >= 128
            and o_u["engine_digest_elems"] == 12
            and o_u["extension_degree"] == 8
            and o_u["soundness_assumption"] == "UniqueDecoding",
            f"{prefix} 128-bit UniqueDecoding invalid",
        )
        # Quantum BHT bound must remain strictly separated (< 128 bits for 12-elem digest = 123.95 bits)
        require(123.0 <= o_j["quantum_bht_collision_bits"] < 125.0, f"{prefix} quantum BHT bound misreported")
        require(o_u["proof_bytes"] > o_j["proof_bytes"] > q_j["proof_bytes"], f"{prefix} proof size monotonicity violated")

    # Objective D: Application arithmetic (batch clearing) crossover & identical commitment linkage.
    bc = summary["batch_clearing"]
    clearing_dims = {}
    for dim in (8, 16, 32, 64):
        d_row = bc[f"clearing_n{dim}_direct_full_zk_cpu_staged"]
        f_row = bc[f"clearing_n{dim}_field_full_zk_cpu_staged"]
        c_row = bc[f"clearing_n{dim}_crt_full_zk_cpu_staged"]
        for r in (d_row, f_row, c_row):
            require(r["zero_wrap_certified"] is True, f"clearing n={dim} wrap violation")
            require(r["max_equation_abs_bound"] < 1_065_353_216, f"clearing n={dim} exceeded P_KB/2")
            require(r["proof_run"]["verified_in_process"] is True, f"clearing n={dim} unverified")
        require(
            d_row["com_pre_hex"] == f_row["com_pre_hex"] == c_row["com_pre_hex"]
            and d_row["com_e_hex"] == f_row["com_e_hex"] == c_row["com_e_hex"]
            and d_row["com_post_hex"] == f_row["com_post_hex"] == c_row["com_post_hex"],
            f"clearing n={dim} commitment mismatch across modes",
        )
        require(c_row["algebraic_soundness_bits"] >= 128.0, f"clearing n={dim} CRT soundness < 128 bits")
        require(f_row["algebraic_soundness_bits"] >= 150.0, f"clearing n={dim} field soundness < 150 bits")
        clearing_dims[str(dim)] = {
            "direct_cons": d_row["num_cons"],
            "field_cons": f_row["num_cons"],
            "crt_cons": c_row["num_cons"],
            "direct_padded": d_row["padded_cons"],
            "field_padded": f_row["padded_cons"],
            "crt_padded": c_row["padded_cons"],
        }
    require(clearing_dims["16"]["field_cons"] < clearing_dims["16"]["direct_cons"], "field crossover at n=16 unmet")
    require(
        clearing_dims["64"]["field_cons"] < clearing_dims["64"]["direct_cons"]
        and clearing_dims["64"]["crt_cons"] < clearing_dims["64"]["direct_cons"],
        "n=64 application crossover unmet for field & crt",
    )
    require(
        clearing_dims["64"]["field_padded"] < clearing_dims["64"]["direct_padded"]
        and clearing_dims["64"]["crt_padded"] < clearing_dims["64"]["direct_padded"],
        "n=64 padded domain drop unmet",
    )

    # Boolean execution layer boundary checks.
    require(boolean_costs["schema"] == "ramzk06.boolean_costs.v1", "boolean_costs schema mismatch")
    require(boolean_costs["execution_layer"] == "evaluated_boolean_circuit", "unexpected boolean execution layer")
    require(boolean_costs["garbling_executed"] is False, "garbling_executed must remain False")
    require(boolean_costs["bitcoin_script_dispute_executed"] is False, "bitcoin_script_dispute_executed must remain False")
    require(len(boolean_costs["kernels"]) == 10, "expected 10 evaluated RAMZK-06 Boolean kernels")
    for kname, kinfo in boolean_costs["kernels"].items():
        require(kinfo["valid_cases_passed"] >= 1 and kinfo["invalid_cases_rejected"] >= 2, f"{kname} test coverage low")

    return {
        "schema": "ramzk06.arena_audit.v1",
        "objective_a_memory_targets_all_proved_live": True,
        "objective_a_targets": obj_a_targets,
        "objective_b_end_to_end_gpu_full_zk_count": len(gpu_summary),
        "objective_b_gpu_full_zk_cases": gpu_summary,
        "objective_c_128bit_classical_profiles_verified": 6,
        "objective_c_quantum_bht_bits_separate": 123.95,
        "objective_d_clearing_crossover": {
            "field_crossover_dim": 16,
            "crt_crossover_dim": 64,
            "dimensions": clearing_dims,
        },
        "boolean_kernels_evaluated": len(boolean_costs["kernels"]),
        "boolean_security_upgrade_ratios": boolean_costs["security_upgrade_ratios"],
        "garbling_executed": False,
        "bitvm_settlement_executed": False,
        "red_team_executed": False,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--upstream", type=Path, help="Path to pinned zk-rusto-no-bitcoino checkout")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", type=Path)
    mode.add_argument("--check", type=Path)
    args = ap.parse_args()

    if args.upstream:
        pin = json.loads((HERE / "UPSTREAM.json").read_text(encoding="utf-8"))
        verify_upstream(args.upstream, pin)

    receipts = {
        name: json.loads((HERE / "upstream" / name).read_text(encoding="utf-8"))
        for name in IMPORTED_RECEIPTS
    }
    bool_costs = json.loads((HERE / "results" / "boolean_costs.json").read_text(encoding="utf-8"))
    require(bool_costs == evaluate_all(), "boolean_costs.json differs from live Circuit IR replay")

    result = audit(receipts, bool_costs)
    rendered = canonical(result)
    if args.write:
        args.write.parent.mkdir(parents=True, exist_ok=True)
        args.write.write_text(rendered, encoding="utf-8", newline="\n")
        print(f"Wrote {args.write}")
    else:
        if args.check.read_text(encoding="utf-8") != rendered:
            raise SystemExit(f"RAMZK-06 audit mismatch against {args.check}")
        print(f"Verified {args.check}")


if __name__ == "__main__":
    main()
