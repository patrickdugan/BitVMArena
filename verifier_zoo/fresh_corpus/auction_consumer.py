"""Offline audit consumer for the SHZ-AUCTION-01 versioned public fixture manifest.

Consumes `verifier_zoo/evidence/shz_auction_01_fixture_manifest.json` without rebuilding
the GPU prover or requiring CUDA, enforcing fail-closed integrity across:
- Provenance commits (SatsHedgeZero, zk-rusto-no-bitcoino, BitVMArena) & binary/lockfile SHA-256
- Zero-CUDA linkage on the pure-CPU verifier binary
- Privacy & safety invariants (`production_ready: false`, `funded_verdict_binding: false`,
  no leaked local paths or secret tokens)
- Strict separation between experimental Phase C relations (`rel2`, `rel3`, `rel4`) and
  canonical SHZ `lnmarkets/sha256-transcript-accounting/v2` (`rel1`)
- Pure-CPU cold verification on every recorded proof and Trace-VM V2 / Fused-64 garbling separation
  between sampled leaf, single shard, and complete settlement setup projections
- Explicit unresolved obligations (non-recursive Tier-2 epoch proofs, external BIP-340/FROST
  signatures, stock Bitcoin Core consensus gap).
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


def audit_auction_manifest(manifest: Dict[str, Any]) -> Dict[str, Any]:
    require = zoo.require
    require(manifest.get("schema") == "shz-auction-01/public-fixture-manifest/v1", "manifest schema")
    require(manifest.get("campaign_id") == "SHZ-AUCTION-01", "campaign_id")

    # Safety & privacy exclusions
    flags = manifest["safety_and_privacy"]
    require(flags.get("production_ready") is False, "production_ready must be false")
    require(flags.get("funded_verdict_binding") is False, "funded_verdict_binding must be false")
    require(flags.get("synthetic_public_fixtures_only") is True, "synthetic_public_fixtures_only")
    require(flags.get("private_keys_and_witnesses_excluded") is True, "private_keys_and_witnesses_excluded")
    require(flags.get("proving_keys_excluded_from_git") is True, "proving_keys_excluded_from_git")

    raw = json.dumps(manifest)
    for forbidden in ("/home/", "C:\\Users", "C:/Users"):
        require(forbidden not in raw, f"leaked local path substring {forbidden!r}")
    for pat in SECRET_PATTERNS:
        require(not pat.search(raw), f"leaked secret token matching {pat.pattern!r}")

    # Provenance & zero-CUDA verifier check
    prov = manifest["provenance"]
    for k in (
        "shz_parent_commit",
        "zk_parent_commit",
        "arena_parent_commit",
    ):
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

    # Phase A & B presence
    require(len(manifest["phase_a_summary"]["sessions"]) >= 12, "expected >=12 Phase A 60s sessions")
    require(len(manifest["phase_b_summary"]["comparisons"]) >= 4, "expected >=4 Phase B netting regimes")

    # Phase C distinct relation IDs & experimental separation
    rels = manifest["phase_c_relations"]
    rel_ids = {r["relation_id"] for r in rels}
    require(len(rel_ids) >= 4, "expected all 4 distinct proof relation IDs")
    require("lnmarkets/sha256-transcript-accounting/v2" in rel_ids, "baseline Relation 1 required")
    for r in rels:
        if r["relation_id"] != "lnmarkets/sha256-transcript-accounting/v2":
            require(r.get("experimental_relation") is True, f"{r['relation_id']} must be marked experimental")
            require(
                r.get("equivalent_to_shz_v2_600b_transcript") is False,
                f"{r['relation_id']} must not claim SHZ v2 equivalence",
            )

    # Phase D GPU runs: cold verified & within envelope
    gpu_runs = manifest["phase_d_gpu_runs"]
    require(len(gpu_runs) >= 10, "expected >=10 GPU benchmark runs")
    max_fills = 0
    for run in gpu_runs:
        require(run.get("passed") is True, f"run failed: {run['run_name']}")
        require(run.get("all_proofs_pure_cpu_cold_verified") is True, f"not cold-verified: {run['run_name']}")
        require(float(run.get("peak_aggregate_rss_mib", 0.0)) <= 6144.0, f"RSS > 6 GiB in {run['run_name']}")
        max_fills = max(max_fills, int(run["total_fills"]))
    require(max_fills >= 128, "expected GPU scaling up to at least 128 trades")

    # Phase E Trace-VM V2 + Fused-64 separation & regtest controls
    bitvm_entries = manifest["phase_e_bitvm_audit"]["entries"]
    require(len(bitvm_entries) >= 4, "expected >=4 Trace-VM V2 audited relation/profile entries")
    garbled_count = 0
    for e in bitvm_entries:
        require(e.get("trace_vm_accepted") is True, f"Trace-VM V2 rejected {e['label']}")
        require(HEX64.match(e["trace_root"]), f"invalid trace_root in {e['label']}")
        cs = e["cost_separation"]
        for ck in (
            "single_shard_extrapolated_fused64_bytes",
            "complete_settlement_extrapolated_fused64_tib",
        ):
            require(ck in cs, f"missing cost separation key {ck}")
        if e.get("actual_garbled_w64_leaf") is not None:
            gl = e["actual_garbled_w64_leaf"]
            require(gl["honest_verdict"] is True and gl["exit_tamper_verdict"] is False,
                    f"garbled leaf parity failed in {e['label']}")
            garbled_count += 1
    require(garbled_count >= 3, "expected >=3 fresh actual W=64 garbled ciphertext measurements")

    reg = manifest["phase_e_regtest_controls"]
    require(reg["bitvm3_optimistic_dispute_control"]["premature_csv_payout_rejected"] is True,
            "regtest premature CSV negative control must pass")
    require(reg["bitvm3_optimistic_dispute_control"]["wrong_preimage_disprove_rejected"] is True,
            "regtest wrong preimage negative control must pass")
    require(reg["production_ready"] is False and reg["funded_verdict_binding"] is False,
            "regtest production/funded flags must stay false")

    require(len(manifest.get("unresolved_obligations", [])) >= 3, "explicit unresolved obligations required")

    return {
        "schema": "bitvm-arena/shz-auction-01-consumer-audit/v1",
        "audit_passed": True,
        "phase_a_sessions": len(manifest["phase_a_summary"]["sessions"]),
        "phase_b_regimes": len(manifest["phase_b_summary"]["comparisons"]),
        "distinct_relations": len(rel_ids),
        "gpu_runs_cold_verified": len(gpu_runs),
        "max_trades_proved_on_gpu": max_fills,
        "trace_vm_v2_entries_accepted": len(bitvm_entries),
        "fresh_w64_garbled_measurements": garbled_count,
        "gpu_prover_rebuild_required": False,
        "production_ready": False,
        "funded_verdict_binding": False,
    }
