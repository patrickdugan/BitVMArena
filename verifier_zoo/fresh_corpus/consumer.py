"""Consume and strictly audit WHIR-GPU-ZOO-01 versioned public proof corpora
without rebuilding the GPU prover.

Validates:
- Versioned manifest schema, provenance commits, binary & lockfile SHA-256 digests,
  and zero-CUDA linkage on the pure-CPU verifier.
- Complete semantic-family split isolation (calibration vs held-out).
- Strict separation between independent statement roots and repeated proving observations.
- Pinned SHZ VK / relation / profile identity and strict isolation of experimental profiles.
- Real GPU participation on GPU proofs, pure-CPU cold verification on every proof,
  cryptographic continuity & conservation on every settlement batch.
- Trace-VM V2 acceptance, trace roots, transition counts, and valid BitVMArena
  verifier_zoo catalog target mappings.
- Optional on-disk SHA-256 verification of bundled Git public proof artifacts without
  requiring a GPU or rebuilding the prover.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, Optional

from verifier_zoo import zoo

PINNED_ANCHOR_VK = "718d6ab098baf799f4978e296baff501283592cae2b2a9d9fba936eafa8abdce"
PINNED_SHARD_K1_VK = "2c63be2e270271ccb9383ee405a85de095d2f6d381e964d9c54ab24316703271"
PINNED_PROGRAM_ID = "f1a9174352fcebe64bd0cced6a47f05d075e2c8946b7f435609fc703863985d6"
PINNED_CODE_ROOT = "2ac9369ae9defeffdb95e43a0bed9847ffd44bf4bf1740d6ebde557567c7386d"

HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
SECRET_PATTERNS = [
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_corpus_manifest(
    manifest: Dict[str, Any],
    *,
    catalog: Optional[Dict[str, Any]] = None,
    zk_source_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fail-closed content and integrity audit of a WHIR-GPU-ZOO-01 public corpus manifest."""
    require = zoo.require
    cat = catalog if catalog is not None else zoo.load_catalog()
    valid_targets = {t["id"] for t in cat["targets"]}

    require(manifest.get("schema") == "whir-gpu-zoo-01/public-corpus-manifest/v1", "manifest schema")
    require(manifest.get("corpus_id") == "WHIR-GPU-ZOO-01", "corpus_id")

    # Privacy & scope flags
    excl = manifest["exclusions_and_privacy"]
    for flag in (
        "private_keys_excluded",
        "credentials_excluded",
        "real_financial_records_excluded",
        "private_witnesses_excluded",
        "garbling_seeds_and_secret_labels_excluded",
        "proving_keys_and_build_caches_excluded",
        "synthetic_public_fixtures_only",
    ):
        require(excl.get(flag) is True, f"exclusion flag {flag}")
    require(excl.get("production_ready") is False, "production_ready must be false")
    require(excl.get("funded_verdict_binding") is False, "funded_verdict_binding must be false")

    raw_str = json.dumps(manifest)
    for forbidden in ("/home/", "C:\\Users", "C:/Users"):
        require(forbidden not in raw_str, f"leaked local path substring {forbidden!r}")
    for pat in SECRET_PATTERNS:
        require(not pat.search(raw_str), f"leaked secret token matching {pat.pattern!r}")

    # Provenance & lockfiles
    prov = manifest["provenance"]
    for ck in ("prover_parent_commit", "prover_commit", "verifier_parent_commit", "verifier_commit", "arena_parent_commit"):
        require(isinstance(prov.get(ck), str) and HEX40.match(prov[ck]), f"commit hash {ck}")
    require(isinstance(prov.get("generation_manifest_sha256"), str) and HEX64.match(prov["generation_manifest_sha256"]),
            "generation_manifest_sha256")
    bins = prov["binaries_and_lockfiles_sha256"]
    require(bins.get("cpu_verifier_cuda_linkage_detected") is False, "CPU verifier must have zero CUDA linkage")
    for dk in (
        "cpu_verifier_binary_sha256",
        "gpu_prover_binary_sha256",
        "shz_whir_batch_settlement_cargo_lock_sha256",
        "shz_whir_gpu_bench_cargo_lock_sha256",
        "whir_bitvm_cargo_lock_sha256",
    ):
        require(isinstance(bins.get(dk), str) and HEX64.match(bins[dk]), f"digest {dk}")

    # Resource envelope
    env = manifest["compute_envelope"]
    require(env.get("hard_vram_cap_mib") <= 12288, "VRAM cap > 12 GiB")
    require(env.get("hard_aggregate_host_rss_cap_mib") <= 6144, "host RSS cap > 6 GiB")
    require(env.get("paid_cloud_resources") == 0, "zero paid cloud required")
    require(float(env["stage_a_concurrency"]["peak_aggregate_rss_mib"]) <= 6144.0, "Stage A RSS exceeded 6 GiB")

    # Semantic family split isolation
    splits = manifest["semantic_splits"]
    cal_fams = set(splits["calibration_families"])
    ho_fams = set(splits["held_out_families"])
    require(bool(cal_fams) and bool(ho_fams), "non-empty splits")
    require(cal_fams.isdisjoint(ho_fams), "held-out families must be disjoint from calibration families")
    require(splits.get("complete_families_reserved_for_held_out") is True, "complete held-out families flag")

    # Verifying keys deduplication & pins
    vks = manifest["verifying_keys"]
    require(vks["shz_anchor_gc1"]["vk_sha256"] == PINNED_ANCHOR_VK, "anchor VK pin")
    require(vks["shz_shard_k1_gc1"]["vk_sha256"] == PINNED_SHARD_K1_VK, "shard_k1 VK pin")
    micro_vk = vks["exp_micro_conservation_v1_gc1"]["vk_sha256"]
    require(HEX64.match(micro_vk) and micro_vk not in (PINNED_ANCHOR_VK, PINNED_SHARD_K1_VK),
            "experimental micro VK must remain distinct from SHZ VKs")

    # Batches: independent statements vs repeated observations & conservation/continuity
    indep_journals = set()
    indep_chains = set()
    indep_1r = 0
    indep_8r = 0
    cpu_parity_batches = 0
    rep_batches = 0
    for b in manifest["shz_batches"]:
        fam = b["semantic_family"]
        sp = b["split"]
        require((fam in cal_fams and sp == "calibration") or (fam in ho_fams and sp == "held_out"),
                f"family/split mismatch for {b['run_name']}")
        ft = b["final_totals"]
        require(len(ft) == 3 and ft[0] == ft[1] + ft[2] and b["conservation_verified"] is True,
                f"conservation mismatch in {b['run_name']}")
        require(b["continuity_verified"] is True, f"continuity unverified in {b['run_name']}")
        for hk in ("journal_sha256_hex", "initial_chain_hex", "final_chain_hex", "batch_commitment_root_hex"):
            require(HEX64.match(b[hk]), f"hash {hk} in {b['run_name']}")
        if b["actual_proving_backend"] == "cpu":
            cpu_parity_batches += 1
        elif b["observation_kind"] == "repeated_proving_observation":
            rep_batches += 1
        elif b["observation_kind"] == "independent_statement":
            indep_journals.add(b["journal_sha256_hex"])
            indep_chains.add(b["final_chain_hex"])
            if b["rows"] == 1:
                indep_1r += 1
            elif b["rows"] == 8:
                indep_8r += 1
        else:
            raise zoo.ZooError(f"unknown observation_kind {b['observation_kind']!r}")

    counts = manifest["counts"]
    require(indep_1r == 32 and indep_8r == 4, f"expected 32x1-row + 4x8-row batches, got {indep_1r}, {indep_8r}")
    require(len(indep_journals) == 36 and len(indep_chains) == 36, "36 distinct independent statement roots")
    require(cpu_parity_batches >= 2, "at least 2 CPU parity control batches")
    require(counts["independent_statement_batches"] == 36, "independent batch count drift")
    require(counts["repeated_proving_observation_batches"] == rep_batches, "repeated observation count drift")

    # Proofs: cold verification, GPU participation, Trace-VM V2, target mappings, optional disk check
    k1_trace_roots = set()
    bundled_verified = 0
    k1_count = 0
    for p in manifest["shz_proofs"]:
        require(p["cold_verification"]["verified"] is True, f"cold verify failed: {p['artifact_id']}")
        require(p["cold_verification"]["verifier_backend"] == "cpu-strictly-isolated", "verifier backend")
        require(HEX64.match(p["proof_sha256"]) and HEX64.match(p["public_inputs_sha256"]), "proof/pi sha256")
        require(type(p["proof_bytes"]) is int and p["proof_bytes"] > 0, "proof_bytes")
        if p["actual_proving_backend"] == "gpu":
            require(p["gpu_participation_verified"] is True, f"GPU participation missing: {p['artifact_id']}")
            require(p["resource_measurements"]["gpu_dft_calls"] > 0 and p["resource_measurements"]["gpu_mmcs_calls"] > 0,
                    f"zero GPU calls in {p['artifact_id']}")
        if p["artifact_kind"] == "row_shard_k1":
            k1_count += 1
            require(p["vk_sha256"] == PINNED_SHARD_K1_VK, "k1 VK pin")
            require(p["program_id"] == PINNED_PROGRAM_ID and p["code_root"] == PINNED_CODE_ROOT, "V2 program pin")
            require(p["trace_vm_v2_accepted"] is True, f"Trace-VM V2 not accepted: {p['artifact_id']}")
            require(HEX64.match(p["trace_root"]) and type(p["transition_count"]) is int and p["transition_count"] > 0,
                    f"invalid trace metadata: {p['artifact_id']}")
            k1_trace_roots.add(p["trace_root"])
            targets = p["applicable_verifier_zoo_targets"]
            require(bool(targets) and set(targets) <= valid_targets, f"invalid catalog targets on {p['artifact_id']}")
        elif p["artifact_kind"] == "journal_anchor":
            require(p["vk_sha256"] == PINNED_ANCHOR_VK, "anchor VK pin")
        else:
            raise zoo.ZooError(f"unknown artifact_kind {p['artifact_kind']!r}")

        if zk_source_dir is not None and p.get("git_bundle_paths"):
            gp = p["git_bundle_paths"]
            proof_f = (zk_source_dir / gp["proof_bin"]).resolve(strict=True)
            pi_f = (zk_source_dir / gp["public_inputs_bin"]).resolve(strict=True)
            vk_f = (zk_source_dir / gp["compact_vk_json"]).resolve(strict=True)
            require(_sha256_file(proof_f) == p["proof_sha256"], f"disk proof sha mismatch: {p['artifact_id']}")
            require(_sha256_file(pi_f) == p["public_inputs_sha256"], f"disk pi sha mismatch: {p['artifact_id']}")
            require(_sha256_file(vk_f) == vks[p["vk_id"]]["compact_vk_sha256"], f"disk vk sha mismatch: {p['artifact_id']}")
            bundled_verified += 1

    # Experimental micro profile isolation check
    micro = manifest["experimental_micro_profile"]
    require(micro["shz_settlement_relation"] is False, "experimental micro must not claim SHZ settlement")
    require(micro["vk_sha256"] == micro_vk and micro["constraints"] < 100_000, "experimental micro profile")
    for mp in micro["proofs"]:
        require(mp["cold_verification"]["verified"] is True, f"micro cold verify failed: {mp['fixture_id']}")
        require(mp["vk_sha256"] == micro_vk, "micro VK consistency")
        if zk_source_dir is not None and mp.get("git_bundle_paths"):
            gp = mp["git_bundle_paths"]
            require(_sha256_file((zk_source_dir / gp["proof_bin"]).resolve(strict=True)) == mp["proof_sha256"],
                    f"disk micro proof sha mismatch: {mp['fixture_id']}")
            require(_sha256_file((zk_source_dir / gp["public_inputs_bin"]).resolve(strict=True)) == mp["public_inputs_sha256"],
                    f"disk micro pi sha mismatch: {mp['fixture_id']}")
            bundled_verified += 1

    # Parity & garbling summary sanity
    for pc in manifest["backend_parity_controls"]:
        require(pc["all_parity_checks_passed"] is True, f"parity failed: {pc['fixture_id']}")
    tg = manifest["trace_vm_v2_and_garbling_summary"]
    require(tg["total_shz_k1_proofs_accepted"] == k1_count, "Trace-VM V2 accepted count mismatch")
    require(tg["actual_garbling_fresh_runs"] >= 70, "expected >=70 fresh actual garblings")
    require("total_setup_projections_separate" in tg, "setup projections must be kept separate")

    return {
        "schema": "bitvm-arena/whir-gpu-zoo-01-consumer-audit/v1",
        "audit_passed": True,
        "independent_statement_batches": len(indep_journals),
        "independent_1row_batches": indep_1r,
        "independent_8row_batches": indep_8r,
        "cpu_parity_control_batches": cpu_parity_batches,
        "repeated_proving_observations": rep_batches,
        "calibration_families": sorted(cal_fams),
        "held_out_families": sorted(ho_fams),
        "total_shz_proofs_audited": len(manifest["shz_proofs"]),
        "total_shz_k1_trace_vm_v2_accepted": k1_count,
        "distinct_shz_k1_trace_roots": len(k1_trace_roots),
        "experimental_micro_proofs_audited": len(micro["proofs"]),
        "git_bundled_artifacts_hash_verified": bundled_verified,
        "gpu_prover_rebuild_required": False,
        "open_cells_closed": 0,
        "production_ready": False,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", required=True, type=Path)
    ap.add_argument("--zk-source", default=None, type=Path)
    args = ap.parse_args()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    summary = audit_corpus_manifest(manifest, zk_source_dir=args.zk_source)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
