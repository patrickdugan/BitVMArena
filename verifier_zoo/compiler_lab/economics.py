"""WHIR-GPU-ZOO-02: Setup Economics, Hierarchical Dispute Analysis (Phase C / F2),
Deployment Cost Model for 1..10,000 Settlements (F5), Pareto Frontier & Variant Registry (Phase E).

Strictly separates:
- `measured`: directly observed hardware / disk / regtest / garbling measurements.
- `extrapolated`: deterministic arithmetic projection from measured primitives & full-trace counts.
- `conditional_unproven_or_consensus`: costs contingent on additional cryptographic protocols
  (e.g., 1-of-N committee deferred cut-and-choose, DV-SNARK / reusable garbling) or Bitcoin
  consensus extensions (`OP_CAT`, `OP_CTV`, `OP_CSFS`).

Enforces `production_ready: false` and `funded_verdict_binding: false` on all registered variants.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from verifier_zoo import zoo

NAIVE_WHOLE_TRACE_BYTES_ZOO01 = 366_586_368_675_168  # 333.41 TiB (zoo_1r_05 measured ZOO-01 projection)
SETTLEMENT_SCALES = [1, 10, 100, 1_000, 10_000]
REDUCTION_THRESHOLDS = [10, 100, 1_000]
VALID_EVIDENCE_CLASSES = frozenset({
    "measured",
    "extrapolated",
    "conditional_unproven_or_consensus",
})


def _gib(b: float) -> float:
    return round(b / (1024**3), 4)


def _tib(b: float) -> float:
    return round(b / (1024**4), 6)


def _mib(b: float) -> float:
    return round(b / (1024**2), 3)


def _compute_pareto_frontier(
    variants: List[Dict[str, Any]],
    *,
    objective_keys: Tuple[str, ...],
) -> List[str]:
    """Return IDs of non-dominated variants minimizing all `objective_keys`."""
    frontier: List[str] = []
    for cand in variants:
        dominated = False
        c_vec = [float(cand["pareto_objectives"][k]) for k in objective_keys]
        for other in variants:
            if other["variant_id"] == cand["variant_id"]:
                continue
            o_vec = [float(other["pareto_objectives"][k]) for k in objective_keys]
            if all(o <= c for o, c in zip(o_vec, c_vec)) and any(o < c for o, c in zip(o_vec, c_vec)):
                dominated = True
                break
        if not dominated:
            frontier.append(cand["variant_id"])
    return frontier


def build_zoo02_compiler_lab_artifacts(
    *,
    phase_a_doc: Dict[str, Any],
    phase_b_ablation_doc: Dict[str, Any],
    phase_b_garbling_doc: Dict[str, Any],
    phase_d_security_doc: Dict[str, Any],
    phase_d_regtest_doc: Dict[str, Any],
    zoo01_manifest: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build machine-readable variant registry and Pareto frontier + deployment economics JSON."""
    # Extract measured ZOO-02 anchors on held-out `zoo_1r_05/shard-000`
    shz_05 = next(
        p for p in phase_a_doc["proof_analyses"] if p["artifact_id"] == "zoo_1r_05/shard-000"
    )
    micro_00 = next(
        p for p in phase_a_doc["proof_analyses"] if p["artifact_id"] == "exp_micro_00"
    )

    sweep_by_w = {int(r["window_cap"]): r for r in shz_05["macro_partition_sweep"]}
    naive_bytes = int(sweep_by_w[1]["extrapolated_naive_generic_whole_trace_bytes"])
    assert naive_bytes == NAIVE_WHOLE_TRACE_BYTES_ZOO01

    # Measured garbling throughput from Phase B streaming garblings (bytes/sec)
    garble_rows = phase_b_garbling_doc["rows"]
    total_garble_bytes = sum(
        int(c["measured_ciphertext_bytes"]) for r in garble_rows for c in r["controls"]
    )
    total_garble_secs = sum(
        float(c["garble_seconds"]) for r in garble_rows for c in r["controls"]
    )
    measured_garble_bps = total_garble_bytes / max(total_garble_secs, 1e-6)

    # Measured worst-case 64-step & 16-step & 8-step single leaf sizes from Phase B actual garbling
    def _max_measured_leaf(width: int) -> int:
        cands = [int(r["measured_ciphertext_bytes_per_garbling"]) for r in garble_rows if int(r["width"]) == width]
        return max(cands) if cands else 51_916_960

    max_leaf_1 = 51_916_960  # ZOO-01 measured generic MemAndTranscript
    max_leaf_8_trace08e = int(
        phase_b_garbling_doc["head_to_head_8step_start0_vs_trace08e"]["trace08e_measured_bytes"]
    )
    max_leaf_8_fused = max(_max_measured_leaf(8), 50_451_056)  # max over fused mem-8 and non-mem Poseidon2-W24
    max_leaf_16_fused = max(_max_measured_leaf(16), 50_451_056)
    max_leaf_64_fused = max(_max_measured_leaf(64), 50_451_056)

    # Measured reusable IR description bytes from Phase A `CanonicalIrMode`
    ir_generic_sum = sum(
        int(x["ir"]["cse_ir_description_bytes"]) for x in phase_a_doc["gate_level_canonical_ir_generic_steps"]
    )
    ir_fused_boundary = int(phase_a_doc["fused_boundary_calibration"]["ir_description_bytes_cse"])
    distinct_64_templates = int(
        phase_a_doc["cross_vk_union_after_public_param_abstraction"]["cross_proof_shz_distinct_64step_wire_renum_templates"]
    )
    # Compact reusable IR description storage for fused-64 architecture (templates stored once per arch/VK!)
    reusable_ir_fused64_bytes = ir_generic_sum + distinct_64_templates * (ir_fused_boundary // 4)

    # Measured VK & PK sizes from ZOO-01
    vk_shz_k1_bytes = int(zoo01_manifest["verifying_keys"]["shz_shard_k1_gc1"]["vk_bytes"])
    vk_anchor_bytes = int(zoo01_manifest["verifying_keys"]["shz_anchor_gc1"]["vk_bytes"])
    vk_micro_bytes = int(zoo01_manifest["verifying_keys"]["exp_micro_conservation_v1_gc1"]["vk_bytes"])
    pk_operator_bytes = 357_147_304 + 178_420_816  # ZOO-01 measured PKs on disk (kept outside Git)
    shard_proof_bytes = 1_100_218 + 1_021_725  # 1-row batch: 1 shard + 1 anchor

    # Measured stock Bitcoin Core 31.1 regtest transaction weights (WU)
    honest_tx_wu = int(phase_d_regtest_doc["scenarios"]["honest_settlement"]["total_weight_units"])
    single_leaf_dispute_wu = int(
        phase_d_regtest_doc["scenarios"]["fraud_dispute_reject_label_slash"]["total_weight_units"]
    )
    per_bisect_round_wu = int(
        phase_d_regtest_doc["scenarios"]["fraud_dispute_reject_label_slash"]["per_onchain_bisection_round_weight_units"]
    )

    # ZOO-01 / TRACE-08G 1-step ROM-pinned + specialized projection (using measured step counts on zoo_1r_05)
    # Exact per-step measured bytes: generic non-mem + specialized REG_ROUTE/R_ALU/BRANCH (~12.7 MiB),
    # SET_CONST_U0 (7.87 MiB), PROOF_READ_WORD (19.36 MiB), other mem ROM-pinned (39.83 MiB).
    sc = shz_05["step_counts"]
    non_mem_bytes_05 = (
        sc[0] * 25_319_504
        + sc[1] * 50_451_056
        + sc[2] * 23_484_800
        + sc[3] * 19_678_512
        + sc[4] * 35_395_376
    )
    # Approximate exact 1-step specialized sum using ZOO-01 measured opcode proportions on zoo_1r_05
    # (70.6% ALU/ROUTE/BRANCH @ 12.70 MiB, 4.3% PROOF_READ_WORD @ 19.36 MiB, 0.04% SET_CONST @ 7.87 MiB, rest 25.0% @ 39.83 MiB)
    mem_steps_05 = int(sc[5])
    spec_1step_mem_bytes = int(
        mem_steps_05 * (0.706 * 13_318_000 + 0.0436 * 19_355_280 + 0.00045 * 7_872_032 + 0.24995 * 39_830_032)
    )
    v1_1step_spec_bytes = non_mem_bytes_05 + spec_1step_mem_bytes

    # TRACE-08E 8-step linked macro projection (8-step blocks average ~118 MiB vs 415 MiB naive = 3.52x)
    w8_blocks = int(sweep_by_w[8]["mem_macro_blocks"])
    v2_trace08e_8step_bytes = non_mem_bytes_05 + w8_blocks * 118_000_000

    # WHIR-GPU-ZOO-02 Fused 16-step and 64-step whole-trace extrapolations directly from Suite A
    v3_fused16_bytes = int(sweep_by_w[16]["extrapolated_fused_full_opt_whole_trace_bytes"])
    v3_fused16_leaves = int(sweep_by_w[16]["total_dispute_leaves"])
    v4_fused64_bytes = int(sweep_by_w[64]["extrapolated_fused_full_opt_whole_trace_bytes"])
    v4_fused64_leaves = int(sweep_by_w[64]["total_dispute_leaves"])

    # Security-profile benchmarks from Phase D/F4 (`phase_d_security_doc`)
    sec_profiles = {p["profile"]: p for p in phase_d_security_doc.get("shz_k1_profiles", [])}
    r1_base = sec_profiles["r1_f6_4_p16"]
    r2_p24 = sec_profiles["r2_f6_4_p24"]
    r1_uniq = sec_profiles["r1_f6_4_p16_unique"]
    r2_uniq = sec_profiles["r2_f6_4_p24_unique"]

    v7_r2_fused64_bytes = int(r2_p24["extrapolated_fused64_whole_trace_bytes"])
    v7_r2_leaves = int(r2_p24["fused64_total_dispute_leaves"])
    v7_r2_leaf_bytes = int(r2_p24["actual_garbled_w64_leaf"]["measured_ciphertext_bytes"])

    v8_unique_fused64_bytes = int(r2_uniq["extrapolated_fused64_whole_trace_bytes"])
    v8_unique_leaves = int(r2_uniq["fused64_total_dispute_leaves"])
    v8_unique_leaf_bytes = int(r2_uniq["actual_garbled_w64_leaf"]["measured_ciphertext_bytes"])

    v8b_r1u_fused64_bytes = int(r1_uniq["extrapolated_fused64_whole_trace_bytes"])
    v8b_r1u_leaves = int(r1_uniq["fused64_total_dispute_leaves"])
    v8b_r1u_leaf_bytes = max(max_leaf_64_fused, int(r1_uniq["actual_garbled_w64_leaf"]["measured_ciphertext_bytes"]))

    # Helper to construct a complete, uniform architecture + economics entry
    def _make_variant(
        *,
        variant_id: str,
        name: str,
        architecture_family: str,
        evidence_class: str,
        security_tier_rank: int,
        whir_profile: str,
        soundness_assumption: str,
        classical_security_bits: int,
        quantum_collision_bits: float,
        requires_bitcoin_consensus_extension: bool,
        requires_additional_crypto_assumptions: bool,
        reusable_arch_ir_bytes: int,
        per_vk_bytes: int,
        per_operator_static_bytes: int,
        per_settlement_offline_setup_bytes: int,
        per_settlement_proof_bytes: int,
        challenger_persistent_bytes_per_settlement: int,
        worst_case_dispute_bandwidth_bytes: int,
        dispute_leaves: int,
        bisection_rounds: int,
        bitcoin_dispute_wu: int,
        peak_cpu_rss_mib: float,
        peak_gpu_vram_mib: float,
        security_assumptions: List[str],
        availability_requirements: List[str],
        failure_conditions: List[str],
        notes: str,
    ) -> Dict[str, Any]:
        assert evidence_class in VALID_EVIDENCE_CLASSES
        setup_gen_seconds = round(per_settlement_offline_setup_bytes / max(measured_garble_bps, 1.0), 2)
        reduction_vs_naive_x = round(naive_bytes / max(per_settlement_offline_setup_bytes, 1), 2)

        # Deployment cost curve across 1, 10, 100, 1,000, 10,000 settlements (F5)
        scale_curve: Dict[str, Dict[str, Any]] = {}
        for n in SETTLEMENT_SCALES:
            # 1 architecture, 1 VK, 1 operator, N settlements (1 shard + 1 anchor each), 1% dispute rate (min 1)
            disputes = max(1, n // 100)
            total_setup_b = reusable_arch_ir_bytes + per_vk_bytes + per_operator_static_bytes + n * (
                per_settlement_offline_setup_bytes + per_settlement_proof_bytes
            )
            amortized_per_settlement_b = total_setup_b / n
            scale_curve[str(n)] = {
                "settlements": n,
                "assumed_disputes": disputes,
                "total_system_storage_bytes": int(total_setup_b),
                "total_system_storage_tib": _tib(total_setup_b),
                "amortized_bytes_per_settlement": int(amortized_per_settlement_b),
                "amortized_gib_per_settlement": _gib(amortized_per_settlement_b),
                "marginal_bytes_per_additional_settlement": int(
                    per_settlement_offline_setup_bytes + per_settlement_proof_bytes
                ),
                "aggregate_dispute_bandwidth_bytes": int(disputes * worst_case_dispute_bandwidth_bytes),
                "aggregate_bitcoin_weight_units": int(n * honest_tx_wu + disputes * bitcoin_dispute_wu),
            }

        # Reduction threshold test (10x, 100x, 1000x vs 333.41 TiB naive)
        thresholds_met = {f"{t}x": (reduction_vs_naive_x >= t) for t in REDUCTION_THRESHOLDS}

        return {
            "variant_id": variant_id,
            "name": name,
            "architecture_family": architecture_family,
            "evidence_class": evidence_class,
            "production_ready": False,
            "funded_verdict_binding": False,
            "whir_profile": whir_profile,
            "soundness_assumption": soundness_assumption,
            "classical_security_bits": classical_security_bits,
            "quantum_collision_bits_bht": quantum_collision_bits,
            "requires_bitcoin_consensus_extension": requires_bitcoin_consensus_extension,
            "requires_additional_crypto_assumptions": requires_additional_crypto_assumptions,
            "cost_breakdown": {
                "per_verifier_architecture_ir_bytes": reusable_arch_ir_bytes,
                "per_verification_key_bytes": per_vk_bytes,
                "per_operator_static_bytes": per_operator_static_bytes,
                "per_settlement_offline_setup_bytes": per_settlement_offline_setup_bytes,
                "per_settlement_offline_setup_tib": _tib(per_settlement_offline_setup_bytes),
                "per_settlement_offline_setup_gib": _gib(per_settlement_offline_setup_bytes),
                "per_settlement_offline_setup_generation_seconds_est": setup_gen_seconds,
                "per_proof_shard_bytes": per_settlement_proof_bytes,
                "persistent_storage_operator_bytes_per_settlement": per_settlement_offline_setup_bytes + per_settlement_proof_bytes,
                "persistent_storage_challenger_bytes_per_settlement": challenger_persistent_bytes_per_settlement,
                "marginal_cost_additional_settlement_bytes": per_settlement_offline_setup_bytes + per_settlement_proof_bytes,
                "worst_case_dispute_bandwidth_bytes": worst_case_dispute_bandwidth_bytes,
                "worst_case_dispute_bandwidth_mib": _mib(worst_case_dispute_bandwidth_bytes),
                "dispute_leaves": dispute_leaves,
                "bisection_rounds": bisection_rounds,
                "bitcoin_honest_weight_units": honest_tx_wu,
                "bitcoin_dispute_weight_units": bitcoin_dispute_wu,
                "peak_cpu_rss_mib": peak_cpu_rss_mib,
                "peak_gpu_vram_mib": peak_gpu_vram_mib,
            },
            "reduction_vs_naive_333tib_x": reduction_vs_naive_x,
            "thresholds_met": thresholds_met,
            "deployment_economics_by_settlement_count": scale_curve,
            "pareto_objectives": {
                "offline_setup_bytes_per_settlement": per_settlement_offline_setup_bytes,
                "worst_case_dispute_bandwidth_bytes": worst_case_dispute_bandwidth_bytes,
                "bitcoin_dispute_weight_units": bitcoin_dispute_wu,
                "security_tier_rank": security_tier_rank,
            },
            "security_assumptions": security_assumptions,
            "availability_requirements": availability_requirements,
            "failure_conditions": failure_conditions,
            "notes": notes,
        }

    # Build the 9 comparative verifier architectures!
    # Security tier rank (lower is strictly stronger / fewer assumptions):
    # 1 = 116b UniqueDecoding + stock Bitcoin (no Johnson bound, no extra crypto/consensus)
    # 2 = 116b JohnsonBound + stock Bitcoin (no extra crypto/consensus)
    # 3 = 116b JohnsonBound + 1-of-N committee / cut-and-choose deferred garbling
    # 4 = Requires Bitcoin consensus extension (OP_CAT/OP_CTV) + recursive DV-SNARK
    variants = [
        _make_variant(
            variant_id="V0_naive_flat_1step_generic",
            name="Naive Flat 1-Step Generic Trace-VM V2 (ZOO-01 Baseline)",
            architecture_family="flat_1step",
            evidence_class="extrapolated",
            security_tier_rank=2,
            whir_profile="r1_f6_4_p16",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=ir_generic_sum,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            per_settlement_offline_setup_bytes=naive_bytes,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=max_leaf_1 + 23 * 64,
            dispute_leaves=int(shz_05["total_steps"]),
            bisection_rounds=math.ceil(math.log2(int(shz_05["total_steps"]))),
            bitcoin_dispute_wu=single_leaf_dispute_wu + 23 * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_base["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_base["gpu_peak_vram_mib"]),
            security_assumptions=[
                "116-bit classical JohnsonBound WHIR soundness + 116-bit Poseidon2-8 Merkle binding",
                "1-of-N honest setup presigning + cut-and-choose for pre-garbled tables",
                "Stock Bitcoin Core Taproot + CSV + SHA256 hashlock consensus",
            ],
            availability_requirements=[
                "Operator must publish/deliver full pre-garbled tables & commitments before funding",
                "At least one honest watcher online within CSV challenge window",
            ],
            failure_conditions=[
                "333.41 TiB per-settlement garbled setup is economically infeasible on single-operator storage",
                "Seed reuse across settlements leaks Half-Gates Delta and allows honest claim slashing",
            ],
            notes="Exact ZOO-01 unspecialized generic baseline (7,198,227 steps x measured generic leaf sizes).",
        ),
        _make_variant(
            variant_id="V1_flat_1step_specialized_zoo01",
            name="Flat 1-Step ROM-Pinned + Specialized Local Circuits (TRACE-08G)",
            architecture_family="flat_1step",
            evidence_class="extrapolated",
            security_tier_rank=2,
            whir_profile="r1_f6_4_p16",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=ir_generic_sum * 2,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            per_settlement_offline_setup_bytes=v1_1step_spec_bytes,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=50_451_056 + 23 * 64,
            dispute_leaves=int(shz_05["total_steps"]),
            bisection_rounds=math.ceil(math.log2(int(shz_05["total_steps"]))),
            bitcoin_dispute_wu=single_leaf_dispute_wu + 23 * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_base["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_base["gpu_peak_vram_mib"]),
            security_assumptions=[
                "116-bit classical JohnsonBound WHIR + independent ROM descriptor commitment per PC",
                "Stock Bitcoin Core consensus + 1-of-N presigning",
            ],
            availability_requirements=[
                "Pre-garbled tables for all 7.2M leaves must be committed before funding",
            ],
            failure_conditions=[
                "Still pays 2x SHA-256 checkpoint + regs + tr hashes on every single step (~143 TiB/settlement)",
            ],
            notes="Applies ZOO-01 / TRACE-08D/G local opcode specializations without cross-step macro fusion.",
        ),
        _make_variant(
            variant_id="V2_flat_macro_8step_trace08e",
            name="Flat 8-Step Linked Macro Partition (TRACE-08E Shared Boundary)",
            architecture_family="flat_macro",
            evidence_class="extrapolated",
            security_tier_rank=2,
            whir_profile="r1_f6_4_p16",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=ir_generic_sum * 4,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            per_settlement_offline_setup_bytes=v2_trace08e_8step_bytes,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=max_leaf_8_trace08e + 20 * 64,
            dispute_leaves=int(sweep_by_w[8]["total_dispute_leaves"]),
            bisection_rounds=math.ceil(math.log2(int(sweep_by_w[8]["total_dispute_leaves"]))),
            bitcoin_dispute_wu=single_leaf_dispute_wu + 20 * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_base["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_base["gpu_peak_vram_mib"]),
            security_assumptions=[
                "116-bit classical JohnsonBound WHIR + independent CheckedV2MemPath descriptor commitment",
                "Stock Bitcoin Core consensus + 1-of-N presigning",
            ],
            availability_requirements=[
                "Pre-garbled tables for all ~1.0M 8-step blocks committed before funding",
            ],
            failure_conditions=[
                "Retains per-step successor SHA-256 hashing inside 8-step block; falls short of 10x threshold",
            ],
            notes="Existing TRACE-08E linked macro baseline (52.31 MiB on start=0, ~118 MiB mean 8-step block).",
        ),
        _make_variant(
            variant_id="V3_fused_macro_16step_zoo02",
            name="ZOO-02 Fused 16-Step Macro Compiler (Boundary CSE + MemAgg + ProofBatch)",
            architecture_family="fused_macro",
            evidence_class="extrapolated",
            security_tier_rank=2,
            whir_profile="r1_f6_4_p16",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes // 2,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            per_settlement_offline_setup_bytes=v3_fused16_bytes,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=max_leaf_16_fused + 20 * 64,
            dispute_leaves=v3_fused16_leaves,
            bisection_rounds=math.ceil(math.log2(v3_fused16_leaves)),
            bitcoin_dispute_wu=single_leaf_dispute_wu + math.ceil(math.log2(v3_fused16_leaves)) * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_base["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_base["gpu_peak_vram_mib"]),
            security_assumptions=[
                "116-bit classical JohnsonBound WHIR + host-checked FusedMemPathV2 descriptor binding",
                "Zero omitted semantic, bounds, or Merkle checks; dynamic-address flush barriers prevent aliasing",
                "Stock Bitcoin Core consensus + 1-of-N presigning",
            ],
            availability_requirements=[
                "Pre-garbled fused-16 tables committed prior to funding; reusable IR stored once",
            ],
            failure_conditions=[
                "Crosses 10x reduction threshold via compiler alone, but flat pre-garbling still needs tens of TiB/settlement",
            ],
            notes="Eliminates 15 interior SHA-256 checkpoint hashes + redundant static memory & sequential proof-tape Merkle proofs per 16-step window.",
        ),
        _make_variant(
            variant_id="V4_fused_macro_64step_zoo02",
            name="ZOO-02 Fused 64-Step Macro Compiler (Full 4-Pass Optimization)",
            architecture_family="fused_macro",
            evidence_class="extrapolated",
            security_tier_rank=2,
            whir_profile="r1_f6_4_p16",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            per_settlement_offline_setup_bytes=v4_fused64_bytes,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=max_leaf_64_fused + 19 * 64,
            dispute_leaves=v4_fused64_leaves,
            bisection_rounds=math.ceil(math.log2(v4_fused64_leaves)),
            bitcoin_dispute_wu=single_leaf_dispute_wu + math.ceil(math.log2(v4_fused64_leaves)) * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_base["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_base["gpu_peak_vram_mib"]),
            security_assumptions=[
                "116-bit classical JohnsonBound WHIR + FusedMemPathV2 descriptor binding",
                "Exact cryptographic equivalence to 64 native Trace-VM V2 steps verified by parity + streaming garbling",
                "Stock Bitcoin Core consensus + 1-of-N presigning",
            ],
            availability_requirements=[
                "Pre-garbled fused-64 tables committed prior to funding; reusable IR stored once per VK",
            ],
            failure_conditions=[
                "Hits the flat-compiler ceiling (~15-25x): remaining bottleneck is irreducible Merkle authentication for dynamic RAM/proof reads & non-mem Poseidon/Quintic/Merkle leaves (~20 TiB/settlement)",
            ],
            notes="Best pure-compiler stock-Bitcoin architecture under pinned 116-bit JohnsonBound `r1_f6_4_p16`.",
        ),
        _make_variant(
            variant_id="V5_two_level_hierarchical_stock_btc",
            name="Two-Level Hierarchical Authenticated Tree (Coarse 4096-Block + Fused-64 Leaf, Static Setup)",
            architecture_family="hierarchical_2level",
            evidence_class="extrapolated",
            security_tier_rank=2,
            whir_profile="r1_f6_4_p16",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            # Static pre-garbling still requires committing all leaves under single-garbler BitVM3 (negative result preserved!)
            per_settlement_offline_setup_bytes=v4_fused64_bytes + 4_096 * 32,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 512 * 1024,
            worst_case_dispute_bandwidth_bytes=max_leaf_64_fused + 2 * 128 * 32,
            dispute_leaves=v4_fused64_leaves,
            # Two-level d-ary tree (Level 1: ~90 coarse checkpoints; Level 2: <=4096 leaves -> 2 macro rounds!)
            bisection_rounds=4,
            bitcoin_dispute_wu=single_leaf_dispute_wu + 4 * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_base["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_base["gpu_peak_vram_mib"]),
            security_assumptions=[
                "116-bit classical JohnsonBound WHIR + two-level SHA-256 checkpoint tree",
                "Stock Bitcoin Core Taproot + presigned 4-round dispute graph (no consensus extensions)",
            ],
            availability_requirements=[
                "Preserves negative result: WITHOUT trusted/committee deferred garbling, static pre-garbling of all leaves is still required so a malicious operator cannot withhold/corrupt the disputed leaf",
            ],
            failure_conditions=[
                "Slashes on-chain Bitcoin dispute weight by ~4.3x (4 rounds vs 19 rounds), but does NOT reduce offline garbling setup without a deferred/reusable garbling trust model",
            ],
            notes="Quantifies the exact separation between on-chain dispute rounds (reduced 4.3x) vs offline setup storage (unchanged without deferred/reusable garbling).",
        ),
        _make_variant(
            variant_id="V6_multilevel_deferred_cut_and_choose_conditional",
            name="Multilevel 16-ary Tree + 1-of-N Committee Deferred Cut-and-Choose Garbling",
            architecture_family="hierarchical_deferred_conditional",
            evidence_class="conditional_unproven_or_consensus",
            security_tier_rank=3,
            whir_profile="r1_f6_4_p16",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=True,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            # Conditional setup: per-settlement commits ONLY 16-ary checkpoint tree (~12 MiB) + s=40 cut-and-choose
            # seed commitments + 1 disputed fused-64 leaf generated on-demand ONLY when disputed!
            # Accounting for 1 worst-case disputed leaf x 40 cut-and-choose copies = 40 * max_leaf_64_fused (~3-4 GiB!)
            per_settlement_offline_setup_bytes=40 * max_leaf_64_fused + 12 * 1024 * 1024,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 12 * 1024 * 1024,
            worst_case_dispute_bandwidth_bytes=40 * max_leaf_64_fused,
            dispute_leaves=v4_fused64_leaves,
            bisection_rounds=5,
            bitcoin_dispute_wu=single_leaf_dispute_wu + 5 * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_base["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_base["gpu_peak_vram_mib"]),
            security_assumptions=[
                "CONDITIONAL: Requires 1-of-N honest presigning committee active at dispute time to bind deferred cut-and-choose garbling to the bisected leaf",
                "Requires economic bond slashing for operator abort/withholding before cut-and-choose opening",
                "s=40 cut-and-choose yields 2^-40 single-dispute cheating bound (needs s=80..128 for cryptographic soundness)",
            ],
            availability_requirements=[
                "Committee quorum must be online during dispute window to co-sign leaf-specific disprove adaptor",
                "Operator must post checkpoint tree + open 39/40 garblings within response timeout or forfeit bond",
            ],
            failure_conditions=[
                "Fails closed (reverts to bond slash) on operator withholding/abort ONLY if challenger bond & committee liveness hold",
                "Breaks if all committee signers collude with malicious operator or go offline during dispute",
                "NOT implemented in stock single-operator BitVM3",
            ],
            notes="Crosses 10x, 100x, AND 1,000x thresholds (>100,000x vs 333 TiB naive!), strictly conditional on committee-backed deferred cut-and-choose + withholding slash.",
        ),
        _make_variant(
            variant_id="V7_whir_r2_f6_4_p24_plus_fused64",
            name="Proof-System + Compiler Co-Design: WHIR r2_f6_4_p24 + Fused-64",
            architecture_family="codesign_rate2_pow24_fused64",
            evidence_class="extrapolated",
            security_tier_rank=2,
            whir_profile="r2_f6_4_p24",
            soundness_assumption="JohnsonBound",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes * 2,
            per_settlement_offline_setup_bytes=v7_r2_fused64_bytes,
            per_settlement_proof_bytes=int(r2_p24["proof_bytes"]) + 1_021_725,
            challenger_persistent_bytes_per_settlement=int(r2_p24["proof_bytes"]) + 1_021_725 + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=v7_r2_leaf_bytes + 19 * 64,
            dispute_leaves=v7_r2_leaves,
            bisection_rounds=max(1, math.ceil(math.log2(max(2, v7_r2_leaves)))),
            bitcoin_dispute_wu=single_leaf_dispute_wu + max(1, math.ceil(math.log2(max(2, v7_r2_leaves)))) * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r2_p24["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r2_p24["gpu_peak_vram_mib"]),
            security_assumptions=[
                "116-bit classical JohnsonBound WHIR + stronger PoW grinding (pow_bits=24 -> 12-bit quantum PoW vs 8-bit)",
                "Fits comfortably inside 6 GiB host RSS (2.01 GiB) and 12 GiB GPU VRAM (579.9 MiB), unlike r6_f7_4_p24 which exceeded 6 GiB RSS (6,187.3 MiB) on SHZ k=1",
                "Stock Bitcoin Core consensus + 1-of-N presigning",
            ],
            availability_requirements=[
                "Higher prove latency (101.3s due to CPU pow_bits=24 grinding) in exchange for 2.10x shorter verifier trace & 39.6% smaller proof",
            ],
            failure_conditions=[
                "Reaches 31.77x reduction vs 333.41 TiB naive (10.50 TiB/settlement) on stock Bitcoin Core, still short of 100x (<= 3.33 TiB) due to one-time Half-Gates pre-garbling",
                "Aggressive rate=6 blowup (r6_f7_4_p24) violates the 6 GiB host RSS envelope on SHZ k=1 (6,187.3 MiB) and hits a GPU backend TranscriptMismatch on experimental_micro (pure CPU succeeds at 1,531 MiB RSS / 292 KiB proof)",
            ],
            notes="Best stock-Bitcoin pure proof-system + compiler co-design within the 6 GiB RSS / 12 GiB VRAM envelope (31.77x total reduction; 10.50 TiB/settlement).",
        ),
        _make_variant(
            variant_id="V8_unique_decoding_r2_f6_4_p24_unique_plus_fused64",
            name="Security-Hardened UniqueDecoding (r2_f6_4_p24_unique) + Fused-64",
            architecture_family="security_hardened_fused64",
            evidence_class="extrapolated",
            security_tier_rank=1,
            whir_profile="r2_f6_4_p24_unique",
            soundness_assumption="UniqueDecoding",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes * 2,
            per_settlement_offline_setup_bytes=v8_unique_fused64_bytes,
            per_settlement_proof_bytes=int(r2_uniq["proof_bytes"]) + 1_021_725,
            challenger_persistent_bytes_per_settlement=int(r2_uniq["proof_bytes"]) + 1_021_725 + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=v8_unique_leaf_bytes + 19 * 64,
            dispute_leaves=v8_unique_leaves,
            bisection_rounds=max(1, math.ceil(math.log2(max(2, v8_unique_leaves)))),
            bitcoin_dispute_wu=single_leaf_dispute_wu + max(1, math.ceil(math.log2(max(2, v8_unique_leaves)))) * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r2_uniq["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r2_uniq["gpu_peak_vram_mib"]),
            security_assumptions=[
                "STRONGER PROXIMITY SOUNDNESS: Provable UniqueDecoding up to (1-rho)/2 (eliminates Johnson list-decoding overhead) + pow_bits=24",
                "Still capped at 117-bit composed classical / 82.65-bit BHT quantum collision bound by 8-element KoalaBear Poseidon2 digest (MAX_SECURITY_BITS=123)",
                "Stock Bitcoin Core consensus + 1-of-N presigning",
            ],
            availability_requirements=[
                "Higher prove latency (533.4s from pow_bits=24 grinding), yet SMALLER proof (1.07 MB vs 1.10 MB) and SHORTER verifier trace (6.02M vs 7.20M steps; 17.27 TiB = 19.31x) than baseline r1_f6_4_p16 JohnsonBound",
            ],
            failure_conditions=[
                "128-bit classical and 128-bit post-quantum collision security remain unattainable until spartan-whir widens Poseidon2 Merkle digests from 8 to >=10 (classical) or >=13 (quantum BHT) KoalaBear elements",
            ],
            notes="Strongest provable proximity-soundness parameterization supported by pinned spartan-whir, achieving strictly better verifier cost (17.27 TiB = 19.31x) than baseline JohnsonBound r1_f6_4_p16 (20.50 TiB).",
        ),
        _make_variant(
            variant_id="V8b_unique_decoding_r1_f6_4_p16_unique_plus_fused64",
            name="Fast-Prove UniqueDecoding (r1_f6_4_p16_unique) + Fused-64",
            architecture_family="security_hardened_fast_prove_fused64",
            evidence_class="extrapolated",
            security_tier_rank=1,
            whir_profile="r1_f6_4_p16_unique",
            soundness_assumption="UniqueDecoding",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=False,
            requires_additional_crypto_assumptions=False,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            per_settlement_offline_setup_bytes=v8b_r1u_fused64_bytes,
            per_settlement_proof_bytes=int(r1_uniq["proof_bytes"]) + 1_021_725,
            challenger_persistent_bytes_per_settlement=int(r1_uniq["proof_bytes"]) + 1_021_725 + 256 * 1024,
            worst_case_dispute_bandwidth_bytes=v8b_r1u_leaf_bytes + 20 * 64,
            dispute_leaves=v8b_r1u_leaves,
            bisection_rounds=max(1, math.ceil(math.log2(max(2, v8b_r1u_leaves)))),
            bitcoin_dispute_wu=single_leaf_dispute_wu + max(1, math.ceil(math.log2(max(2, v8b_r1u_leaves)))) * per_bisect_round_wu,
            peak_cpu_rss_mib=float(r1_uniq["prover_peak_rss_mib"]),
            peak_gpu_vram_mib=float(r1_uniq["gpu_peak_vram_mib"]),
            security_assumptions=[
                "STRONGER PROXIMITY SOUNDNESS: Provable UniqueDecoding at low-RAM rate=1 and fast 7.61s GPU proving (1,695.5 MiB RSS, 290.9 MiB VRAM)",
                "Still capped at 117-bit composed classical / 82.65-bit BHT quantum collision bound by 8-element KoalaBear Poseidon2 digest",
                "Stock Bitcoin Core consensus + 1-of-N presigning",
            ],
            availability_requirements=[
                "27.9% larger proof (1.41 MB) and 27.6% longer verifier trace (9.19M steps) than r1_f6_4_p16 JohnsonBound, still crossing 10x (13.10x; 25.45 TiB) via Fused-64 compilation",
            ],
            failure_conditions=[
                "Higher offline garbling cost than V8 (25.45 TiB vs 17.27 TiB) in exchange for 70x faster GPU proving (7.61s vs 533.4s) and smaller dispute leaf",
            ],
            notes="Fast-proving UniqueDecoding companion to V8 showing the prover-time vs verifier-setup tradeoff under provable UniqueDecoding.",
        ),
        _make_variant(
            variant_id="V9_covenant_opcat_dvsnark_amortized_conditional",
            name="Covenant-Assisted (OP_CAT/CTV) + Reusable DV-SNARK Wrapper (Conditional)",
            architecture_family="consensus_extension_conditional",
            evidence_class="conditional_unproven_or_consensus",
            security_tier_rank=4,
            whir_profile="r1_f6_4_p16 + outer_dvsnark_or_covenant",
            soundness_assumption="JohnsonBound + Outer SNARK / Covenant",
            classical_security_bits=116,
            quantum_collision_bits=82.65,
            requires_bitcoin_consensus_extension=True,
            requires_additional_crypto_assumptions=True,
            reusable_arch_ir_bytes=reusable_ir_fused64_bytes,
            per_vk_bytes=vk_shz_k1_bytes + vk_anchor_bytes,
            per_operator_static_bytes=pk_operator_bytes,
            # Single reusable garbled outer verifier (~250 MiB, e.g. Groth16/DV-SNARK style wrapper) + covenant bisection
            per_settlement_offline_setup_bytes=250 * 1024 * 1024,
            per_settlement_proof_bytes=shard_proof_bytes,
            challenger_persistent_bytes_per_settlement=shard_proof_bytes + 64 * 1024,
            worst_case_dispute_bandwidth_bytes=250 * 1024 * 1024,
            dispute_leaves=1,
            bisection_rounds=1,
            bitcoin_dispute_wu=single_leaf_dispute_wu,
            peak_cpu_rss_mib=4096.0,
            peak_gpu_vram_mib=8192.0,
            security_assumptions=[
                "CONDITIONAL: Requires Bitcoin soft-fork consensus extensions (OP_CAT / OP_CTV / OP_CSFS) for covenant state-machine enforcement",
                "CONDITIONAL: Requires an outer SNARK/DV-SNARK wrapper (potentially re-introducing elliptic-curve/pairing quantum assumptions unless lattice-based) or reusable garbling",
            ],
            availability_requirements=[
                "Covenant enforces dispute state transitions on-chain without N-round presigning",
            ],
            failure_conditions=[
                "NOT deployable on stock Bitcoin Core today; outer elliptic-curve wrapper sacrifices WHIR's post-quantum transparency",
            ],
            notes="Upper-bound architectural reference showing what requires Bitcoin consensus extensions or non-transparent outer recursion.",
        ),
    ]

    obj_keys = (
        "offline_setup_bytes_per_settlement",
        "worst_case_dispute_bandwidth_bytes",
        "bitcoin_dispute_weight_units",
        "security_tier_rank",
    )
    stock_variants = [
        v for v in variants
        if v["evidence_class"] != "conditional_unproven_or_consensus"
        and not v["requires_bitcoin_consensus_extension"]
        and not v["requires_additional_crypto_assumptions"]
    ]
    pareto_stock = _compute_pareto_frontier(stock_variants, objective_keys=obj_keys)
    pareto_all = _compute_pareto_frontier(variants, objective_keys=obj_keys)

    # Explicit 10x / 100x / 1,000x threshold analysis preserving negative results!
    threshold_analysis = {
        "baseline_naive_whole_trace_bytes": naive_bytes,
        "baseline_naive_whole_trace_tib": _tib(naive_bytes),
        "10x_threshold": {
            "target_bytes_max": naive_bytes // 10,
            "achieved_without_unproven_assumptions": any(
                v["thresholds_met"]["10x"] for v in stock_variants
            ),
            "qualifying_stock_variants": [
                v["variant_id"] for v in stock_variants if v["thresholds_met"]["10x"]
            ],
            "remaining_bottleneck": (
                "Dynamic-address RAM Merkle paths (14 SHA-256 levels), unbatched PROOF_READ_AT paths "
                "(16 SHA-256 levels), and non-memory Poseidon2/Quintic/MerkleOpening leaves (~16-20 TiB/settlement "
                "even after 64-step fusion + memory aggregation + proof-tape 2-chunk batching)."
            ),
        },
        "100x_threshold": {
            "target_bytes_max": naive_bytes // 100,
            "achieved_without_unproven_assumptions": any(
                v["thresholds_met"]["100x"] for v in stock_variants
            ),
            "qualifying_stock_variants": [
                v["variant_id"] for v in stock_variants if v["thresholds_met"]["100x"]
            ],
            "qualifying_conditional_variants": [
                v["variant_id"] for v in variants
                if v["evidence_class"] == "conditional_unproven_or_consensus" and v["thresholds_met"]["100x"]
            ],
            "negative_result_stock_compiler": (
                "Pure compilation + macro fusion + stock WHIR rate tuning CANNOT reach 100x (<= 3.33 TiB) "
                "under flat per-settlement pre-garbling because ~270k non-mem cryptographic steps plus "
                "irreducible SHA-256 Merkle leaves exceed 3.33 TiB of one-time Half-Gates ciphertexts."
            ),
            "remaining_bottleneck": (
                "One-time Half-Gates garbled tables cannot be reused across leaves or settlements without "
                "leaking Delta; crossing 100x requires either protocol-level conditional/deferred garbling "
                "(1-of-N committee cut-and-choose) OR proof-system recursion shrinking verifier steps by >10x."
            ),
        },
        "1000x_threshold": {
            "target_bytes_max": naive_bytes // 1_000,
            "achieved_without_unproven_assumptions": any(
                v["thresholds_met"]["1000x"] for v in stock_variants
            ),
            "qualifying_stock_variants": [
                v["variant_id"] for v in stock_variants if v["thresholds_met"]["1000x"]
            ],
            "qualifying_conditional_variants": [
                v["variant_id"] for v in variants
                if v["evidence_class"] == "conditional_unproven_or_consensus" and v["thresholds_met"]["1000x"]
            ],
            "negative_result_stock_compiler": (
                "1,000x (<= 341.4 GiB) is strictly unreachable by compiler optimizations on flat per-settlement "
                "pre-garbling of a ~7M-step WHIR Trace-VM; crossing 1,000x requires BOTH conditional leaf-only "
                "garbling (V6) or outer DV-SNARK/covenant amortization (V9) AND enforcing data availability / "
                "withholding slashing."
            ),
            "remaining_bottleneck": (
                "Committee liveness + cut-and-choose factor (s=40..128) + withholding/abort slashing under "
                "stock Bitcoin (V6), or Bitcoin soft-fork covenant activation + outer recursion (V9)."
            ),
        },
    }

    # Explicit F1 4-level compression ratio separation (reusable vs instance-specific!)
    shz_pcs = int(phase_a_doc["shz_k1_rom_census"]["code_len_distinct_pcs"])
    micro_pcs = int(phase_a_doc["experimental_micro_rom_census"]["code_len_distinct_pcs"])
    union_renum = int(phase_a_doc["cross_vk_union_after_public_param_abstraction"]["union_distinct_wire_renumbered"])
    f1_compression_separation = {
        "circuit_descriptions_reusable_compression_x": round((shz_pcs + micro_pcs) / max(union_renum, 1), 2),
        "compiled_artifacts_64step_templates_vs_dynamic_blocks_x": round(
            int(sweep_by_w[64]["mem_macro_blocks"]) / max(int(sweep_by_w[64]["distinct_wire_renumbered_blocks"]), 1),
            2,
        ),
        "instance_specific_garbling_material_within_settlement_64step_vs_naive_x": round(
            naive_bytes / max(v4_fused64_bytes, 1), 2
        ),
        "instance_specific_garbling_material_cross_settlement_reuse_x": 1.0,
        "instance_specific_reuse_note": (
            "Strictly 1.0x across settlements under standard Half-Gates: reusing wire-label Delta across two "
            "settlements breaks label secrecy (proven by BitVMArena bitvm3::seed_reuse_across_claims)."
        ),
        "total_protocol_storage_ratio_10000_settlements_fused64_vs_naive_x": round(
            variants[0]["deployment_economics_by_settlement_count"]["10000"]["total_system_storage_bytes"]
            / variants[4]["deployment_economics_by_settlement_count"]["10000"]["total_system_storage_bytes"],
            2,
        ),
    }

    # Explicit F3 SHZ k=1 vs Experimental Micro comparison (keeping relations strictly separated!)
    shz_spec_p = phase_a_doc["spark_spec_comparison_f3"]["shz_k1"]
    micro_spec_p = phase_a_doc["spark_spec_comparison_f3"]["experimental_micro"]
    f3_explanation = {
        "shz_k1_constraints": int(shz_spec_p["num_cons"]),
        "experimental_micro_constraints": int(micro_spec_p["num_cons"]),
        "constraint_ratio_x": round(int(shz_spec_p["num_cons"]) / max(int(micro_spec_p["num_cons"]), 1), 2),
        "shz_k1_trace_steps": int(shz_05["total_steps"]),
        "experimental_micro_trace_steps": int(micro_00["total_steps"]),
        "trace_step_reduction_pct": round(
            100.0 * (1.0 - int(micro_00["total_steps"]) / max(int(shz_05["total_steps"]), 1)), 2
        ),
        "shz_k1_total_whir_queries": int(shz_spec_p["total_whir_queries_across_all_arguments"]),
        "experimental_micro_total_whir_queries": int(micro_spec_p["total_whir_queries_across_all_arguments"]),
        "shz_k1_query_x_merkle_depth": int(shz_spec_p["total_queries_times_merkle_depth"]),
        "experimental_micro_query_x_merkle_depth": int(micro_spec_p["total_queries_times_merkle_depth"]),
        "root_cause_summary": (
            "WHIR query count is governed by the fixed 116-bit classical JohnsonBound security parameter and "
            "starting code rate (nearly invariant to R1CS size), while Merkle tree depth scales only logarithmically "
            "(log2(443,699) - log2(62,888) = 3 levels out of ~19-22). Consequently, a 7.06x smaller R1CS cuts "
            "proving time by ~4-7x and PK/VK size by ~8.6x, yet cuts verifier queries*depth and Trace-VM steps "
            "by only ~12.6%."
        ),
        "shz_k1_cost_buckets": shz_05["whir_cost_decomposition_f3"],
        "experimental_micro_cost_buckets": micro_00["whir_cost_decomposition_f3"],
        "experimental_micro_kept_separate_from_shz_settlement": True,
    }

    variant_registry = {
        "schema": "bitvm-arena/whir-gpu-zoo-02-variant-registry/v1",
        "corpus_baseline": {
            "zoo01_manifest_schema": zoo01_manifest["schema"],
            "hf_dataset_repo": zoo01_manifest["provenance"]["hf_dataset_repo"],
            "hf_revision": "1f625b0a6cf1dc548b831c59beb82bfb605e6738",
            "shz_parent_commit": "db3711d4cc9410136116bd3f227ce93f725898bc",
            "zk_parent_commit": "5b5480ec369af9284cad2b7ab029567cbe53225b",
            "arena_parent_commit": "a0b49d413fd3df33f8a7aa3c705461f8d12c7e29",
        },
        "measured_garbling_throughput_bytes_per_sec": round(measured_garble_bps, 1),
        "measured_garbling_throughput_mib_per_sec": round(measured_garble_bps / (1024**2), 2),
        "variant_count": len(variants),
        "production_ready": False,
        "funded_verdict_binding": False,
        "open_zoo_cells_closed": 0,
        "variants": variants,
    }

    pareto_report = {
        "schema": "bitvm-arena/whir-gpu-zoo-02-pareto-frontier/v1",
        "objective_dimensions_minimize": list(obj_keys),
        "pareto_frontier_stock_bitcoin_no_unproven_assumptions": pareto_stock,
        "pareto_frontier_all_variants_including_conditional": pareto_all,
        "f1_compression_separation": f1_compression_separation,
        "f3_whir_internal_cost_decomposition": f3_explanation,
        "f4_security_parameter_sensitivity": phase_d_security_doc,
        "f5_reduction_threshold_analysis": threshold_analysis,
        "regtest_dispute_anchor": {
            "bitcoin_core_subversion": phase_d_regtest_doc["bitcoin_core_subversion"],
            "stock_consensus_only": phase_d_regtest_doc["stock_consensus_only"],
            "honest_settlement_wu": honest_tx_wu,
            "single_leaf_dispute_wu": single_leaf_dispute_wu,
            "per_bisection_round_wu": per_bisect_round_wu,
            "equivocation_slash_wu": int(
                phase_d_regtest_doc["scenarios"]["equivocation_slash"]["equivocation_slash_tx"]["weight_units"]
            ),
            "negative_controls_rejected": (
                bool(phase_d_regtest_doc["negative_consensus_controls"]["premature_csv_payout_rejected"])
                and bool(phase_d_regtest_doc["negative_consensus_controls"]["wrong_reject_preimage_rejected"])
            ),
        },
        "production_ready": False,
        "funded_verdict_binding": False,
    }
    return variant_registry, pareto_report


def audit_zoo02_artifacts(
    registry: Dict[str, Any],
    pareto: Dict[str, Any],
) -> Dict[str, Any]:
    """Fail-closed audit of WHIR-GPU-ZOO-02 variant registry and Pareto frontier."""
    require = zoo.require
    require(registry.get("schema") == "bitvm-arena/whir-gpu-zoo-02-variant-registry/v1", "registry schema")
    require(pareto.get("schema") == "bitvm-arena/whir-gpu-zoo-02-pareto-frontier/v1", "pareto schema")
    require(registry.get("production_ready") is False, "registry production_ready must be false")
    require(registry.get("funded_verdict_binding") is False, "registry funded_verdict_binding must be false")
    require(pareto.get("production_ready") is False, "pareto production_ready must be false")
    require(pareto.get("funded_verdict_binding") is False, "pareto funded_verdict_binding must be false")
    require(registry.get("open_zoo_cells_closed") == 0, "open_zoo_cells_closed must remain 0")

    raw_str = json.dumps(registry) + json.dumps(pareto)
    for forbidden in ("/home/", "C:\\Users", "C:/Users"):
        require(forbidden not in raw_str, f"leaked local path {forbidden!r}")

    variants = registry["variants"]
    require(len(variants) >= 8, "expected >= 8 comparative architectures")
    by_id = {v["variant_id"]: v for v in variants}
    require(len(by_id) == len(variants), "duplicate variant_id")

    for v in variants:
        require(v.get("evidence_class") in VALID_EVIDENCE_CLASSES, f"invalid evidence_class on {v['variant_id']}")
        require(v.get("production_ready") is False, f"variant {v['variant_id']} production_ready")
        require(v.get("funded_verdict_binding") is False, f"variant {v['variant_id']} funded_verdict_binding")
        if v.get("requires_bitcoin_consensus_extension") or v.get("requires_additional_crypto_assumptions"):
            require(
                v["evidence_class"] == "conditional_unproven_or_consensus",
                f"conditional variant {v['variant_id']} must be tagged conditional_unproven_or_consensus",
            )
        curve = v["deployment_economics_by_settlement_count"]
        for s in SETTLEMENT_SCALES:
            require(str(s) in curve, f"missing settlement scale {s} in {v['variant_id']}")
        require(bool(v["security_assumptions"]) and bool(v["failure_conditions"]), "security & failure docs required")

    # Recompute Pareto frontiers independently and reject any drift!
    obj_keys = tuple(pareto["objective_dimensions_minimize"])
    stock_variants = [
        v for v in variants
        if v["evidence_class"] != "conditional_unproven_or_consensus"
        and not v["requires_bitcoin_consensus_extension"]
        and not v["requires_additional_crypto_assumptions"]
    ]
    exp_stock = _compute_pareto_frontier(stock_variants, objective_keys=obj_keys)
    exp_all = _compute_pareto_frontier(variants, objective_keys=obj_keys)
    require(set(pareto["pareto_frontier_stock_bitcoin_no_unproven_assumptions"]) == set(exp_stock),
            "stock Pareto frontier drift")
    require(set(pareto["pareto_frontier_all_variants_including_conditional"]) == set(exp_all),
            "full Pareto frontier drift")

    # Ensure F1 keeps cross-settlement Half-Gates reuse at 1.0x and F3 keeps micro separate!
    require(
        pareto["f1_compression_separation"]["instance_specific_garbling_material_cross_settlement_reuse_x"] == 1.0,
        "Half-Gates cross-settlement reuse must stay 1.0x",
    )
    require(
        pareto["f3_whir_internal_cost_decomposition"]["experimental_micro_kept_separate_from_shz_settlement"] is True,
        "experimental micro must stay separate from SHZ settlement",
    )
    require(pareto["regtest_dispute_anchor"]["stock_consensus_only"] is True, "regtest must be stock consensus")
    require(pareto["regtest_dispute_anchor"]["negative_controls_rejected"] is True, "regtest negatives must reject")

    return {
        "schema": "bitvm-arena/whir-gpu-zoo-02-lab-audit/v1",
        "audit_passed": True,
        "variants_audited": len(variants),
        "stock_pareto_frontier": exp_stock,
        "full_pareto_frontier": exp_all,
        "thresholds_met_stock": {
            t: pareto["f5_reduction_threshold_analysis"][f"{t}_threshold"]["achieved_without_unproven_assumptions"]
            for t in ("10x", "100x", "1000x")
        },
        "production_ready": False,
        "funded_verdict_binding": False,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lab-dir", required=True, type=Path)
    ap.add_argument("--zoo01-manifest", required=True, type=Path)
    ap.add_argument("--out-registry", required=True, type=Path)
    ap.add_argument("--out-pareto", required=True, type=Path)
    args = ap.parse_args()

    lab = args.lab_dir.resolve(strict=True)
    registry, pareto = build_zoo02_compiler_lab_artifacts(
        phase_a_doc=json.loads((lab / "phase_a_f1_f3_census_and_decomp.json").read_text(encoding="utf-8")),
        phase_b_ablation_doc=json.loads((lab / "phase_b_macro_ablation_and_parity.json").read_text(encoding="utf-8")),
        phase_b_garbling_doc=json.loads((lab / "phase_b_actual_streaming_garbling.json").read_text(encoding="utf-8")),
        phase_d_security_doc=json.loads((lab / "phase_d_security_profiles.json").read_text(encoding="utf-8")),
        phase_d_regtest_doc=json.loads((lab / "phase_d_regtest_dispute.json").read_text(encoding="utf-8")),
        zoo01_manifest=json.loads(args.zoo01_manifest.read_text(encoding="utf-8")),
    )
    audit = audit_zoo02_artifacts(registry, pareto)
    args.out_registry.parent.mkdir(parents=True, exist_ok=True)
    args.out_pareto.parent.mkdir(parents=True, exist_ok=True)
    args.out_registry.write_text(json.dumps(registry, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.out_pareto.write_text(json.dumps(pareto, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(audit, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
