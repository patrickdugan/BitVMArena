"""Offline audit consumer for the SHZ-AUCTION-03 Blocker-Resolution public fixture manifest.

Consumes `verifier_zoo/evidence/shz_auction_03_blocker_resolution_manifest.json` without
rebuilding the GPU prover or requiring CUDA, enforcing fail-closed integrity across all five
SHZ-AUCTION-02 blockers:
- Blocker 1: Real in-circuit KoalaBear R1CS BIP-340 / FROST & Oracle verification (official BIP-340
  vectors 0-3 bit-exact, 8 adversarial forgeries rejected, standalone & combined V6 GPU proofs
  cold-verified on pure CPU, plus measured unpinned dynamic-pubkey cost)
- Blocker 2: Higher-rate WHIR recursive profile sensitivity (`r2`, `r3`, `r4`, `r4_p26`, `r6_f7_4_p24`)
  + 3-way balanced `RecProbe v2` GPU frontier (honestly preserving `full_1child_recursive_fits_6gib_rss: false`)
- Blocker 3: 3-way `(A,B,C)` `nnz`-balanced `V5P2SortedBtcShaV3` halving SPARK `value_domain_size`
  at `M=256` (`2^22 -> 2^21`) and `M=512` (`2^23 -> 2^22`, `cons <= 2^20`), complete `4x256`
  state-chained 1,024-fill epoch, and higher-rate Trace-VM V2 + ZOO-03 Fused-64 BitVM3 setup reduction
- Blocker 4: Live cryptographic `garbled-snark-verifier` wire-label dispute controls on stock
  Bitcoin Core `/Satoshi:31.1.0/` regtest (`synthetic_dummy_preimages_used: false`, Free-XOR Delta
  verified, 4/4 negative controls rejected; honestly keeping `full_epoch_funded_verdict_binding: false`)
- Blocker 5: Canonical `276B LNMJNL01` journal header equivalence audit across all 8 ZOO-01 families
  + in-circuit `V5LnmJournalBridge` GPU proof (honestly keeping `equivalent_to_shz_v2_600b_transcript: false`)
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


def audit_auction03_manifest(manifest: Dict[str, Any]) -> Dict[str, Any]:
    require = zoo.require
    require(
        manifest.get("schema") == "shz-auction-03/blocker-resolution-manifest/v1",
        "manifest schema",
    )
    require(manifest.get("campaign_id") == "SHZ-AUCTION-03", "campaign_id")

    # Safety & privacy exclusions
    flags = manifest["safety_and_privacy"]
    require(flags.get("production_ready") is False, "production_ready must be false")
    require(
        flags.get("full_epoch_funded_verdict_binding") is False,
        "full_epoch_funded_verdict_binding must be false",
    )
    require(
        flags.get("sampled_leaf_garbled_label_binding_verified_on_regtest") is True,
        "sampled_leaf_garbled_label_binding_verified_on_regtest must be true",
    )
    require(flags.get("synthetic_public_fixtures_only") is True, "synthetic_public_fixtures_only")
    require(
        flags.get("private_keys_and_witnesses_excluded") is True,
        "private_keys_and_witnesses_excluded",
    )
    require(flags.get("proving_keys_excluded_from_git") is True, "proving_keys_excluded_from_git")
    require(
        flags.get("equivalent_to_shz_v2_600b_transcript") is False,
        "equivalent_to_shz_v2_600b_transcript must remain false",
    )

    raw = json.dumps(manifest)
    for forbidden in ("/home/", "C:\\Users", "C:/Users", "/mnt/c/", "/mnt/d/"):
        require(forbidden not in raw, f"leaked local path substring {forbidden!r}")
    for pat in SECRET_PATTERNS:
        require(not pat.search(raw), f"leaked secret token matching {pat.pattern!r}")

    # Provenance & zero-CUDA CPU verifier
    prov = manifest["provenance"]
    for k in ("shz_parent_commit", "zk_parent_commit", "arena_parent_commit"):
        require(isinstance(prov.get(k), str) and HEX40.match(prov[k]), f"commit {k}")
    bins = prov["binaries_and_lockfiles_sha256"]
    require(
        bins.get("cpu_verifier_cuda_linkage_detected") is False,
        "CPU verifier must have zero CUDA linkage",
    )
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
    require(env.get("gpu_scheduler") == "vramorama", "GPU jobs must be scheduled via vramorama")

    # Blocker 1: In-circuit BIP-340 / FROST & Oracle
    b1 = manifest["blocker_1_in_circuit_bip340"]
    require(b1.get("official_bip340_vectors_0_1_2_3_passed_in_r1cs") is True, "BIP-340 vectors 0-3")
    require(int(b1.get("adversarial_forgeries_rejected", 0)) >= 8, ">=8 BIP-340 forgeries rejected")
    require(b1.get("zero_wrap_koalabear_proof_verified") is True, "zero-wrap proof required")
    require(float(b1.get("worst_case_error_to_koala_p_ratio", 1.0)) < 0.5, "error ratio < 0.5")
    require(
        b1.get("v6_combined_oracle_frost_ledger_gpu_cold_verified") is True,
        "V6 combined BIP-340 GPU proof must be cold-verified",
    )

    # Blocker 2: Recursion frontier & high-rate sensitivity
    b2 = manifest["blocker_2_recursion_frontier"]
    require(
        b2.get("full_1child_transparent_whir_fits_6gib_rss") is False,
        "must not overclaim full transparent WHIR recursion under 6 GiB RSS",
    )
    require(int(b2.get("max_merkle_openings_proved_on_gpu", 0)) >= 32, "RecProbe v2 >= 32 openings")
    require(len(b2.get("profile_recursion_sensitivity", [])) >= 5, "5 WHIR profiles compared")

    # Blocker 3: 3-way nnz balance + M=256/512 + higher-rate BitVM3 setup reduction
    b3 = manifest["blocker_3_batch_scaling_and_bitvm3_setup"]
    require(int(b3["v5_v3_m256_max_nnz"]) <= (1 << 21), "V5v3 M=256 max_nnz must be <= 2^21")
    require(int(b3["v5_v3_m512_max_nnz"]) <= (1 << 22), "V5v3 M=512 max_nnz must be <= 2^22")
    require(b3.get("m256_gpu_cold_verified") is True, "M=256 GPU proof must be cold-verified")
    e4 = b3["epoch_1024_4x256_continuity"]
    require(e4.get("continuity_verified") is True, "4x256 epoch continuity")
    require(int(e4.get("state_root_links_verified", 0)) == 3, "3/3 state root links")
    require(
        float(b3["best_1024_epoch_fused64_1copy_tib"]) < float(b3["baseline_shz02_1024_epoch_fused64_1copy_tib"]),
        "SHZ-03 must strictly reduce complete-epoch BitVM3 setup TiB vs SHZ-02",
    )

    # Blocker 4: Live garbled wire-label regtest disputes (ZERO synthetic dummy preimages!)
    b4 = manifest["blocker_4_live_garbled_regtest"]
    require(
        b4.get("synthetic_dummy_preimages_used") is False,
        "Blocker 4 regtest MUST use real garbled wire labels, not synthetic dummy preimages",
    )
    require(b4.get("free_xor_delta_match_verified") is True, "Free-XOR Delta must match")
    neg = b4["negative_controls"]
    for nk in (
        "premature_csv_rejected",
        "double_spend_rejected",
        "wrong_reject_preimage_rejected",
        "forged_equivocation_rejected",
    ):
        require(neg.get(nk) is True, f"regtest negative control {nk}")
    require(
        b4["capabilities"].get("sampled_leaf_garbled_label_binding_verified_on_regtest") is True,
        "sampled leaf binding must be true",
    )
    require(
        b4["capabilities"].get("full_epoch_funded_verdict_binding") is False,
        "full epoch binding must remain false",
    )

    # Blocker 5: Canonical LNMJNL01 equivalence audit & in-circuit bridge
    b5 = manifest["blocker_5_canonical_lnmjnl01_bridge"]
    require(int(b5.get("zoo01_families_audited", 0)) == 8, "all 8 ZOO-01 families audited")
    require(b5.get("all_8_families_conservation_verified") is True, "8/8 conservation")
    require(b5.get("v5_lnmjnl01_bridge_gpu_cold_verified") is True, "LNMJNL01 bridge GPU proof")
    require(
        b5.get("equivalent_to_shz_v2_600b_transcript") is False,
        "equivalent_to_shz_v2_600b_transcript must remain false",
    )

    # All cold-verified GPU runs must respect <= 6 GiB RSS & cold_verified == True
    gpu_runs = manifest["gpu_campaign_runs"]
    ok_runs = [r for r in gpu_runs if r.get("status") == "ok"]
    require(len(ok_runs) >= 12, "expected >= 12 cold-verified SHZ-03 GPU runs")
    for r in ok_runs:
        require(r.get("cold_verified") is True, f"run {r['name']} must be CPU cold-verified")
        require(
            float(r.get("peak_rss_mib", 99999)) <= 6144.0,
            f"run {r['name']} exceeded 6 GiB host RSS cap",
        )

    return {
        "audit_passed": True,
        "gpu_runs_cold_verified": len(ok_runs),
        "gpu_boundary_receipts_preserved": len(gpu_runs) - len(ok_runs),
        "in_circuit_bip340_vectors_verified": True,
        "v5_v3_m256_vdom_pow2": 21,
        "epoch_1024_bitvm3_1copy_tib": b3["best_1024_epoch_fused64_1copy_tib"],
        "live_garbled_regtest_real_labels": True,
        "zoo01_families_audited": b5["zoo01_families_audited"],
        "gpu_prover_rebuild_required": False,
        "production_ready": False,
        "full_epoch_funded_verdict_binding": False,
    }
