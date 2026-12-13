"""Offline audit consumer for the SHZ-AUCTION-02 versioned public fixture manifest.

Consumes `verifier_zoo/evidence/shz_auction_02_fixture_manifest.json` without rebuilding
the GPU prover or requiring CUDA, enforcing fail-closed integrity across:
- Provenance commits (SatsHedgeZero, zk-rusto-no-bitcoino, BitVMArena) & binary/lockfile SHA-256
- Zero-CUDA linkage on the pure-CPU verifier binary
- Privacy & safety invariants (`production_ready: false`, `funded_verdict_binding: false`,
  no leaked local paths or secret tokens)
- Gate A repaired accounting regressions & adversarial negative-control verification
- Gate B field-native Poseidon2 variants (V1..V5), component breakdowns, failed controls, and
  strict separation from canonical SHZ `lnmarkets/sha256-transcript-accounting/v2`
- Gate C batch-size sweep (8..512 fills/shard), profile comparison (r1, r2 JohnsonBound,
  r2 UniqueDecoding), 1-worker vs 2-worker measurements, and <= 6 GiB aggregate host RSS
- Gate D complete 1,024-fill & 8,192-fill chained epochs (100% pure-CPU cold-verified, bit-exact
  cross-shard account-state continuity) + bounded recursive WHIR verifier feasibility probe
- Gate E 17-session venue economics replay (explicitly distinguishing measured 1-GPU vs extrapolated
  multi-GPU tiers), separate withdrawal vs vault-retained benchmarks, Trace-VM V2 + ZOO-03 bound
  Fused-64 garbling separation, and stock Bitcoin Core regtest controls.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict

from verifier_zoo import zoo

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SECRET_PATTERNS = [
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
]


def audit_auction02_manifest(manifest: Dict[str, Any]) -> Dict[str, Any]:
    require = zoo.require
    require(manifest.get("schema") == "shz-auction-02/public-fixture-manifest/v1", "manifest schema")
    require(manifest.get("campaign_id") == "SHZ-AUCTION-02", "campaign_id")

    # Safety & privacy exclusions
    flags = manifest["safety_and_privacy"]
    require(flags.get("production_ready") is False, "production_ready must be false")
    require(flags.get("funded_verdict_binding") is False, "funded_verdict_binding must be false")
    require(flags.get("synthetic_public_fixtures_only") is True, "synthetic_public_fixtures_only")
    require(flags.get("private_keys_and_witnesses_excluded") is True, "private_keys_and_witnesses_excluded")
    require(flags.get("proving_keys_excluded_from_git") is True, "proving_keys_excluded_from_git")
    require(
        flags.get("zoo03_macro_path_plan_binding_reconciled") is True,
        "ZOO-03 macro path/plan binding must be reconciled before claiming optimized circuit results",
    )

    raw = json.dumps(manifest)
    for forbidden in ("/home/", "C:\\Users", "C:/Users"):
        require(forbidden not in raw, f"leaked local path substring {forbidden!r}")
    for pat in SECRET_PATTERNS:
        require(not pat.search(raw), f"leaked secret token matching {pat.pattern!r}")

    # Provenance & zero-CUDA verifier check
    prov = manifest["provenance"]
    for k in ("shz_parent_commit", "zk_parent_commit", "arena_parent_commit"):
        require(isinstance(prov.get(k), str) and HEX40.match(prov[k]), f"commit {k}")
    bins = prov["binaries_and_lockfiles_sha256"]
    require(bins.get("cpu_verifier_cuda_linkage_detected") is False, "CPU verifier must have zero CUDA linkage")
    for dk in (
        "cpu_verifier_binary_sha256",
        "gpu_prover_binary_sha256",
        "shz_whir_batch_settlement_cargo_lock_sha256",
        "whir_bitvm_cargo_lock_sha256",
    ):
        require(isinstance(bins.get(dk), str) and HEX64.match(bins[dk]), f"digest {dk}")

    # Compute envelope
    env = manifest["compute_envelope"]
    require(int(env["hard_aggregate_host_rss_cap_mib"]) <= 6144, "host RSS cap > 6 GiB")
    require(int(env["hard_vram_cap_mib"]) <= 12288, "VRAM cap > 12 GiB")
    require(int(env["paid_cloud_resources"]) == 0, "zero paid cloud required")

    # Gate A repaired semantic negative controls
    gate_a = manifest["gate_a_repaired_accounting"]
    require(gate_a.get("historical_rel3_missing_linkage_reproduced") is True, "Rel3 regression required")
    require(gate_a.get("historical_rel4_missing_linkage_reproduced") is True, "Rel4 regression required")
    require(int(gate_a.get("adversarial_semantic_attacks_rejected", 0)) >= 10, ">=10 semantic attack regressions")

    # Gate B 5 variants & strict experimental separation
    variants = manifest["gate_b_variants"]
    var_ids = {v["relation_id"] for v in variants}
    require(len(var_ids) >= 5, "expected all 5 distinct Gate B relation IDs")
    for v in variants:
        require(v.get("experimental_relation") is True, f"{v['relation_id']} must be marked experimental")
        require(
            v.get("equivalent_to_shz_v2_600b_transcript") is False,
            f"{v['relation_id']} must not claim SHZ v2 equivalence",
        )
    require(
        len(manifest.get("gate_b_failed_efficiency_controls", [])) >= 2,
        "failed efficiency experiments (V3 O(M*A) scan & dense Poseidon2 nnz blowup) must be preserved",
    )

    # Gate C & D GPU proving runs: cold verified, within envelope, up to 8,192-fill chained epoch
    gpu_runs = manifest["gate_cd_gpu_runs"]
    require(len(gpu_runs) >= 12, "expected >=12 Gate C/D GPU benchmark runs")
    max_fills = 0
    chained_8192_verified = False
    for run in gpu_runs:
        require(run.get("passed") is True, f"run failed: {run['run_name']}")
        require(run.get("all_shards_pure_cpu_cold_verified") is True, f"not cold-verified: {run['run_name']}")
        require(float(run.get("peak_aggregate_rss_mib", 0.0)) <= 6144.0, f"RSS > 6 GiB in {run['run_name']}")
        require(run.get("equivalent_to_shz_v2_600b_transcript") is False, "equivalence flag must stay false")
        fills = int(run["total_fills"])
        max_fills = max(max_fills, fills)
        if fills >= 8192:
            require(
                run.get("all_state_links_chained") is True
                and int(run.get("chained_state_links_verified", 0)) >= 15,
                "8,192-fill epoch must verify >=15 bit-exact chained account-state links",
            )
            chained_8192_verified = True
    require(max_fills >= 8192 and chained_8192_verified, "complete 8,192-fill chained epoch required")

    # Gate D bounded recursive probe
    rec = manifest["gate_d_recursive_feasibility"]
    require(rec.get("bounded_probe_pure_cpu_cold_verified") is True, "bounded recursive probe must be cold-verified")
    require(rec.get("full_recursion_achieved") is False, "full_recursion_achieved must stay false honestly")
    require(rec.get("fits_6gib_rss_envelope_for_full_r2p24_recursion") is False, "6 GiB recursion infeasibility must be explicit")

    # Gate E 17-session venue economics + multi-GPU labeling + withdrawal benchmarks
    econ = manifest["gate_e_venue_economics"]
    require(int(econ.get("sessions_replayed", 0)) == 17, "must replay all 17 Phase A sessions")
    require(len(econ.get("withdrawal_benchmarks", [])) >= 2, "separate withdrawal economics required")
    for prof_rep in econ["proving_profiles"].values():
        for tier_k, tier in prof_rep["gpu_tiers"].items():
            if int(tier["gpu_count"]) == 1:
                require(tier["scaling_basis"] == "measured_single_gpu_rtx5080", "1-GPU must be labeled measured")
            else:
                require(
                    "extrapolation" in str(tier["scaling_basis"]).lower(),
                    f"{tier_k} must explicitly be labeled as multi-GPU extrapolation",
                )

    # Gate E/F Trace-VM V2 + ZOO-03 bound Fused-64 garbling audit
    bitvm_audit = manifest["gate_e_bitvm_audit"]
    require(bitvm_audit.get("zoo03_macro_path_plan_binding_reconciled") is True, "ZOO-03 audit flag required")
    bitvm_entries = bitvm_audit["entries"]
    require(len(bitvm_entries) >= 4, "expected >=4 Trace-VM V2 audited SHZ-AUCTION-02 entries")
    garbled_count = 0
    for e in bitvm_entries:
        require(e.get("trace_vm_accepted") is True, f"Trace-VM V2 rejected {e['label']}")
        require(HEX64.match(e["trace_root"]), f"invalid trace_root in {e['label']}")
        cs = e["cost_separation"]
        for ck in (
            "single_shard_extrapolated_fused64_bytes",
            "epoch_1024_extrapolated_fused64_1copy_tib",
            "epoch_8192_extrapolated_fused64_1copy_tib",
        ):
            require(ck in cs, f"missing cost separation key {ck}")
        if e.get("actual_garbled_w64_leaf") is not None:
            gl = e["actual_garbled_w64_leaf"]
            require(
                gl["honest_verdict"] is True and gl["exit_tamper_verdict"] is False,
                f"garbled leaf parity failed in {e['label']}",
            )
            require(
                gl.get("zoo03_path_plan_binding_verified") is True
                and gl.get("zoo03_mismatched_plan_rejected") is True,
                f"ZOO-03 path/plan binding check missing in {e['label']}",
            )
            garbled_count += 1
    require(garbled_count >= 3, "expected >=3 fresh actual W=64 ZOO-03 bound garbled ciphertext measurements")

    # Gate E/F Stock Bitcoin Core regtest controls
    reg = manifest["gate_e_regtest_controls"]
    require(
        reg["bitvm3_optimistic_dispute_control"]["premature_csv_payout_rejected"] is True,
        "regtest premature CSV negative control must pass",
    )
    require(
        reg["bitvm3_optimistic_dispute_control"]["settled_utxo_double_spend_rejected"] is True,
        "regtest settled UTXO double-spend negative control must pass",
    )
    require(
        reg["bitvm3_optimistic_dispute_control"]["wrong_preimage_disprove_rejected"] is True,
        "regtest wrong preimage negative control must pass",
    )
    require(
        "separate_participant_withdrawals_10pct_1tx" in reg["settlement_weight_controls"],
        "separate participant withdrawal regtest measurement required",
    )
    require(
        reg["production_ready"] is False and reg["funded_verdict_binding"] is False,
        "regtest production/funded flags must stay false",
    )

    require(len(manifest.get("unresolved_obligations", [])) >= 4, "explicit unresolved obligations required")

    return {
        "schema": "bitvm-arena/shz-auction-02-consumer-audit/v1",
        "audit_passed": True,
        "gate_b_variants": len(var_ids),
        "gpu_runs_cold_verified": len(gpu_runs),
        "max_fills_chained_epoch_proved_on_gpu": max_fills,
        "sessions_replayed": int(econ["sessions_replayed"]),
        "trace_vm_v2_entries_accepted": len(bitvm_entries),
        "fresh_w64_zoo03_garbled_measurements": garbled_count,
        "zoo03_macro_path_plan_binding_reconciled": True,
        "gpu_prover_rebuild_required": False,
        "production_ready": False,
        "funded_verdict_binding": False,
    }
