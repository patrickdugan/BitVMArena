"""Independent BitVMArena qualification evaluator for pinned EspressoVM evidence bundles.

Design principles (per BitVMArena AGENTS.md & PQ-RACE-01..03):
1. Fail closed on bundle SHA-256, Git blob SHA-1, and canonical content-digest pins.
2. NEVER trust self-reported qualification verdicts or passing-test claims from the
   implementation repository; recompute every PQ-RACE authorization verdict directly
   through `research/pq_race_03/admission.py`.
3. Strictly separate:
   - model_evidence
   - lean_theorem_evidence
   - native_consensus_observations
   - cryptographic_security_arguments
4. Measure resource limits, legitimate settlement completion, disclosure-state
   preservation, fee overhead, and policy conformance separately.
5. Record reproducible negative results explicitly alongside regression controls.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
import math
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
RESEARCH_ROOT = HERE.parent
PQ_RACE_03_DIR = RESEARCH_ROOT / "pq_race_03"
if str(PQ_RACE_03_DIR) not in sys.path:
    sys.path.insert(0, str(PQ_RACE_03_DIR))

import admission as pq_race_03  # noqa: E402

MAX_P2WSH_SCRIPT_BYTES = 3600
MAX_SCRIPT_OPS_CONSENSUS = 201
MAX_P2WSH_WITNESS_ITEMS = 100
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ALLOWED_LEAN_AXIOMS = {"propext", "Quot.sound", "Classical.choice"}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode("utf-8") + data).hexdigest()


def verify_pinned_bundle(pin_manifest_path: Path, bundle_path: Path | None = None) -> tuple[dict, dict]:
    """Fail-closed verification of PIN_MANIFEST.json and canonical bundle digest."""
    manifest = json.loads(pin_manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != "bitvm-arena-espressovm-pin-v1":
        raise ValueError("unexpected pin manifest schema")
    resolved_bundle = bundle_path or (pin_manifest_path.parent.parent / manifest["pinned_local_path"])
    raw = resolved_bundle.read_bytes()
    if len(raw) != manifest["file_bytes"]:
        raise ValueError("pinned bundle byte length mismatch")
    if _sha256_bytes(raw) != manifest["file_sha256"]:
        raise ValueError("pinned bundle SHA-256 mismatch")
    if _git_blob_sha1(raw) != manifest["git_blob_sha1"]:
        raise ValueError("pinned bundle Git blob SHA-1 mismatch")

    bundle = json.loads(raw.decode("utf-8"))
    if bundle.get("schema") != "espressovm-evidence-bundle-v1":
        raise ValueError("unexpected EspressoVM bundle schema")
    copy = {k: v for k, v in bundle.items() if k != "bundle_content_sha256"}
    recomputed = hashlib.sha256(
        json.dumps(copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if recomputed != bundle.get("bundle_content_sha256") or recomputed != manifest["bundle_content_sha256"]:
        raise ValueError("bundle_content_sha256 mismatch")
    return manifest, bundle


def _independent_ordinary_classical_bits(t_lengths: list[int], cap: int) -> float:
    """Independent recomputation of ordinary classical bound -log2(A * prod p_upto(D_i))."""
    prod_p = 1.0
    for D in t_lengths:
        b = D - 28
        L = (1 << (8 * b - 1)) - 1
        prod_p *= (4 * L) / SECP256K1_N
    return round(-math.log2(cap * prod_p), 4)


def _independent_grover_bits(classical_bits: float) -> float:
    alpha = 2.0 ** (-classical_bits)
    return round(math.log2((math.pi / 4.0) / math.sqrt(alpha)), 4)


def _eval_pq_race_manifest(pq_manifest: dict, candidate_obligations: dict, native_candidate_runs: int) -> dict:
    """Run BitVMArena's own PQ-RACE-03 gate independently — NEVER trusting self-claimed verdicts.

    Even if a bundle manually sets evidence values to 'checked' without supporting
    independent proof artifacts, we audit the underlying obligation evidence fields
    and downgrade unsupported claims to `E.UNKNOWN` (`unknown`)!
    """
    e_map = {
        "checked": pq_race_03.E.PASS,
        "failed": pq_race_03.E.FAIL,
        "unknown": pq_race_03.E.UNKNOWN,
    }

    # Independent audit checks that prevent self-certification:
    # 1. Resource/consensus support requires verified bytes <= 3600 & ops <= 201
    res_det = candidate_obligations.get("resource_constraints", {}).get("details", {})
    consensus_ok = (
        isinstance(res_det.get("wrapped_bytes"), int)
        and isinstance(res_det.get("wrapped_ops"), int)
        and res_det["wrapped_bytes"] <= MAX_P2WSH_SCRIPT_BYTES
        and res_det["wrapped_ops"] <= MAX_SCRIPT_OPS_CONSENSUS
        and bool(res_det.get("standard_p2wsh_feasible"))
    )
    # 2. Script/transaction binding requires full interpreter refinement (no model/Core consensus gap)
    sem_det = candidate_obligations.get("script_semantics", {}).get("details", {})
    binding_ok = bool(sem_det.get("full_interpreter_refinement")) and native_candidate_runs > 0
    # 3. Cryptographic security bound requires machine-checked Lean bound for this exact layout + NIST/quantum bound
    crypto_det = candidate_obligations.get("cryptographic_assumptions", {}).get("details", {})
    security_ok = bool(crypto_det.get("upstream_lean_arrangement_proof_exists")) and bool(
        crypto_det.get("meets_nist_level1_128bit_pq")
    )
    # 4. One-time disclosure history requires global linearizable egress authority and no unproved shared recovery pool
    disc_det = candidate_obligations.get("disclosure_lifetime", {}).get("details", {})
    history_ok = bool(disc_det.get("global_linearizable_egress_authority")) and not bool(
        disc_det.get("shares_pool_across_recovery_subcases")
    )
    # 5. Disclosure lifetime requires bounded multi-block QROM stress (not severe/unproved)
    lifetime_ok = False  # No proved multi-block QROM bound exists for stock P2WSH HASH160

    routes_tuple = []
    audited_routes = []
    for route in pq_manifest.get("routes", []):
        guards_list = []
        route_guards_report = []
        for g in route.get("guards", []):
            fam = g["family"]
            raw_ev = g.get("evidence", {})
            if fam == "ecc":
                guards_list.append(pq_race_03.Guard("ecc"))
                route_guards_report.append({"family": "ecc", "survives_ecc_loss": "failed"})
            elif fam == "pqsb":
                # Combine declared evidence with independent Arena gate (fail-closed conjunction!)
                audited_ev = {
                    "consensus_support": pq_race_03.E.PASS if consensus_ok else pq_race_03.E.FAIL,
                    "transaction_binding": pq_race_03.E.PASS if (binding_ok and raw_ev.get("transaction_binding") == "checked") else pq_race_03.E.UNKNOWN,
                    "security_bound": pq_race_03.E.PASS if (security_ok and raw_ev.get("security_bound") == "checked") else pq_race_03.E.UNKNOWN,
                    "one_time_history": pq_race_03.E.PASS if (history_ok and raw_ev.get("one_time_history") == "checked") else pq_race_03.E.UNKNOWN,
                    "disclosure_lifetime": pq_race_03.E.PASS if (lifetime_ok and raw_ev.get("disclosure_lifetime") == "checked") else pq_race_03.E.UNKNOWN,
                }
                # If raw_ev explicitly reports 'failed', preserve FAIL
                for k, v in raw_ev.items():
                    if k in audited_ev and v == "failed":
                        audited_ev[k] = pq_race_03.E.FAIL
                guard_obj = pq_race_03.Guard("pqsb", tuple(sorted(audited_ev.items())))
                guards_list.append(guard_obj)
                route_guards_report.append(
                    {
                        "family": "pqsb",
                        "audited_evidence": {k: v.value for k, v in audited_ev.items()},
                        "survives_ecc_loss": guard_obj.survives().value,
                    }
                )
            else:
                guards_list.append(pq_race_03.Guard("unknown"))
                route_guards_report.append({"family": fam, "survives_ecc_loss": "unknown"})
        routes_tuple.append(tuple(guards_list))
        audited_routes.append({"branch": route.get("branch"), "guards": route_guards_report})

    # Coverage cannot be promoted above 'unknown' without complete funded-graph refinement
    coverage_ev = pq_race_03.E.PASS if (binding_ok and pq_manifest.get("coverage") == "checked") else pq_race_03.E.UNKNOWN
    if pq_manifest.get("coverage") == "failed":
        coverage_ev = pq_race_03.E.FAIL
    policy_ev = e_map.get(pq_manifest.get("policy", "unknown"), pq_race_03.E.UNKNOWN)

    verdict = pq_race_03.gate(tuple(routes_tuple), policy=policy_ev, coverage=coverage_ev)
    return {
        "arena_pq_race_authorization": verdict["authorization"],
        "arena_route_states": verdict["routes"],
        "arena_native_pq_certificate": False,  # Never granted without full discharged obligations
        "arena_legitimate_completion": "UNMEASURED" if native_candidate_runs == 0 else "MEASURED",
        "audited_routes": audited_routes,
    }


def evaluate_bundle(bundle: dict, pin_manifest: dict | None = None) -> dict:
    """Produce independent BitVMArena qualification verdict across all layers."""
    layers = bundle["evidence_layers"]
    static = layers["static_accounting"]
    finite = layers["finite_models"]
    lean_layer = layers["lean_formal_verification"]
    native_layer = layers["native_core_observations"]
    qual = layers["cryptographic_qualification_cases"]
    b3_study = layers["bitvm3_whir_study"]

    # ---- LAYER 1: Model & Static Accounting Evidence ----
    reduced_six = static["reduced_six_wrappers"]
    resource_checks = []
    for row in reduced_six:
        within_bytes = row["wrapped_bytes"] <= MAX_P2WSH_SCRIPT_BYTES
        within_ops = row["wrapped_ops"] <= MAX_SCRIPT_OPS_CONSENSUS
        resource_checks.append(
            {
                "wrapper": row["wrapper"],
                "layout": row["layout"],
                "wrapped_bytes": row["wrapped_bytes"],
                "wrapped_ops": row["wrapped_ops"],
                "byte_headroom": MAX_P2WSH_SCRIPT_BYTES - row["wrapped_bytes"],
                "op_headroom": MAX_SCRIPT_OPS_CONSENSUS - row["wrapped_ops"],
                "within_standard_p2wsh_limits": within_bytes and within_ops,
            }
        )

    num_audit = finite["numeric_encoding_audit"]
    disc_model = finite["disclosure_transition_model"]
    hold_matrix = finite["holding_policy_matrix"]

    model_evidence = {
        "evidence_layer": "model_and_static_accounting",
        "published_profiles_checked": static["published_profiles_checked"],
        "published_wrapper_substitutions_fit": static["published_wrapper_substitutions_fit"],
        "frontier_feasible_total": static["frontier_feasible_total"],
        "frontier_feasible_grouped_tag": static["frontier_feasible_grouped_tag"],
        "all_six_within_p2wsh_limits": all(r["within_standard_p2wsh_limits"] for r in resource_checks),
        "numeric_encodings_checked": num_audit["raw_encodings"],
        "five_byte_operands_rejected_by_independent_model": num_audit["five_byte_operands_rejected"],
        "holding_policy_matrix_passed": (hold_matrix["valuations"] == 32 and hold_matrix["accepted"] == 1 and hold_matrix["rejected"] == 31),
        "disclosure_model_zero_violations": disc_model["invariant_violations"] == 0,
        "disclosure_split_brain_negative_control_confirmed": bool(disc_model["negative_control_split_brain_permits_conflict"]),
        "resource_checks": resource_checks,
        "grants_security_certificate": False,
    }

    # ---- LAYER 2: Lean 4.19.0 Formal Verification Evidence ----
    lean_rec = lean_layer.get("audit_receipt") or {}
    axiom_lines = lean_rec.get("axiom_inventory", [])
    forbidden_axioms_found = []
    for line in axiom_lines:
        if "sorryAx" in line:
            forbidden_axioms_found.append(line)
        elif "depends on axioms:" in line:
            rhs = line.split("depends on axioms:", 1)[1].strip().strip("[]")
            used = {tok.strip() for tok in rhs.split(",") if tok.strip()}
            if used - ALLOWED_LEAN_AXIOMS:
                forbidden_axioms_found.append(line)

    lean_passed = (
        lean_layer.get("toolchain") == "leanprover/lean4:v4.19.0"
        and lean_rec.get("lake_build_ok") is True
        and lean_rec.get("sorry_tokens_found") == 0
        and lean_rec.get("custom_axioms_found") == 0
        and lean_rec.get("sorryAx_detected") is False
        and len(forbidden_axioms_found) == 0
        and lean_rec.get("audited_theorem_count", 0) >= 30
    )
    lean_theorem_evidence = {
        "evidence_layer": "lean_4_19_0_theorems",
        "toolchain": lean_layer.get("toolchain"),
        "lean_files_hashed": len(lean_layer.get("lean_file_digests", {})),
        "audited_theorem_count": lean_rec.get("audited_theorem_count", 0),
        "sorry_free_and_axiom_clean": lean_passed,
        "forbidden_axioms_found": forbidden_axioms_found,
        "discharges_native_core_refinement": False,
        "discharges_cryptographic_qrom_bounds": False,
        "grants_security_certificate": False,
    }

    # ---- LAYER 3: Native Bitcoin Core 31.1 Consensus Observations ----
    bnd = native_layer.get("core31_boundary_controls") or {}
    b3_reg = native_layer.get("bitvm3_whir_regtest_controls") or {}
    bnd_core = bnd.get("core", {})
    bnd_sum = bnd.get("summary", {})
    b3_ctrls = b3_reg.get("controls", {})
    arm1 = b3_ctrls.get("arm1_honest_whir_csv_l64_reorg", {})
    arm2 = b3_ctrls.get("arm2_false_whir_disprove_l64_recovery", {})

    native_isolation_ok = (
        bnd_core.get("version") == 310100
        and bnd_core.get("chain") == "regtest"
        and bnd_core.get("network_active") is False
        and bnd_core.get("connections") == 0
        and bnd_core.get("standard_policy_enforced") is True
    )
    native_consensus_observations = {
        "evidence_layer": "native_core_31_1_regtest",
        "isolated_core31_verified": native_isolation_ok,
        "boundary_controls_cases": bnd_sum.get("cases", 0),
        "boundary_unexpected_outcomes": bnd_sum.get("unexpected_outcomes"),
        "model_vs_core_consensus_disagreements": bnd_sum.get("model_core_consensus_disagreements"),
        "policy_vs_consensus_disagreements": bnd_sum.get("policy_consensus_disagreements"),
        "bitvm3_whir_l64_arm1_honest_reorg_passed": bool(
            arm1.get("premature_csv_rejected_block")
            and arm1.get("l64_confirmed")
            and arm1.get("conflicting_reservation_rejected")
            and arm1.get("reorg_reservation_retained")
            and arm1.get("reorg_exact_reconfirm")
            and arm1.get("custody_safety", {}).get("policy_conformed")
            and arm1.get("custody_safety", {}).get("diverted_principal_sats") == 0
            and arm1.get("legitimate_completion")
        ),
        "bitvm3_whir_l64_arm2_disprove_recovery_passed": bool(
            arm2.get("wrong_preimage_rejected_block")
            and arm2.get("valid_whir_reject_label_confirmed_before_csv")
            and arm2.get("l64_confirmed")
            and arm2.get("custody_safety", {}).get("policy_conformed")
            and arm2.get("custody_safety", {}).get("diverted_principal_sats") == 0
            and arm2.get("legitimate_completion")
        ),
        "reduced_dual_pool_native_candidate_executions": 0,
        "l64_control_scope_warning": "L64 is a low-cost positive control only; does not qualify L64 or reduced wrappers for deployment.",
        "grants_security_certificate": False,
    }

    # ---- LAYER 4: Independent Cryptographic & PQ-RACE Qualification ----
    wrapper_verdicts = []
    for c in qual["cases"]:
        params = c["parameters"]
        target_auth = c["classical_vs_quantum_bounds"]["target_profile_T56"]
        t_lengths = target_auth["classical_per_query_bound"]["t_lengths"]
        recomp_ord_bits = _independent_ordinary_classical_bits(t_lengths, params["arrangement_cap"])
        reported_ord_bits = target_auth["classical_per_query_bound"]["ordinary_bits"]
        if abs(recomp_ord_bits - reported_ord_bits) > 1e-3:
            raise ValueError(f"{c['candidate_id']}: classical bound arithmetic mismatch ({recomp_ord_bits} vs {reported_ord_bits})")
        recomp_grover = _independent_grover_bits(target_auth["classical_per_query_bound"]["total_classical_bits_per_query"])
        reported_grover = target_auth["quantum_security_envelope"]["idealized_grover_query_bits"]
        if abs(recomp_grover - reported_grover) > 1e-2:
            raise ValueError(f"{c['candidate_id']}: quantum Grover arithmetic mismatch")

        native_runs = c["obligations"]["legitimate_completion"]["details"].get("native_candidate_executions", 0)
        pq_race_verdict = _eval_pq_race_manifest(c["pq_race_manifest"], c["obligations"], native_runs)
        wrapper_verdicts.append(
            {
                "candidate_id": c["candidate_id"],
                "wrapper": c["wrapper"],
                "layout": c["layout"],
                "independent_classical_ordinary_bits_T56": recomp_ord_bits,
                "independent_idealized_grover_bits_T56": recomp_grover,
                "signer_work_penalty_factor": target_auth["vs_published_standalone"]["signer_work_penalty_factor"],
                "arena_verdict": pq_race_verdict["arena_pq_race_authorization"],
                "arena_native_pq_certificate": pq_race_verdict["arena_native_pq_certificate"],
                "arena_legitimate_completion": pq_race_verdict["arena_legitimate_completion"],
                "pq_race_details": pq_race_verdict,
                "open_obstacle_count": len(c.get("mathematical_obstacles", [])),
            }
        )

    cryptographic_security_arguments = {
        "evidence_layer": "independent_pq_race_cryptographic_qualification",
        "candidates_evaluated": len(wrapper_verdicts),
        "arena_verified_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "VERIFIED"),
        "arena_conditional_pass_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "CONDITIONAL_PASS"),
        "arena_unverified_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "UNVERIFIED"),
        "arena_blocked_count": sum(1 for v in wrapper_verdicts if v["arena_verdict"] == "BLOCKED"),
        "arena_native_pq_certificates_granted": sum(1 for v in wrapper_verdicts if v["arena_native_pq_certificate"]),
        "wrapper_verdicts": wrapper_verdicts,
    }

    # ---- FIVE ARENA METRIC AXES: Resource, Completion, Disclosure, Fee Overhead, Policy Conformance ----
    archs = {a["architecture_id"]: a for a in b3_study["architectures"]}
    vanilla = archs["vanilla_bitvm3_whir_ecc"]
    mono74 = archs["espressovm_monolithic_n74_whir"]
    mono48 = archs["espressovm_monolithic_n48_whir"]
    softfork = archs["softfork_comparator_p2mr_shrincs_ctv_whir"]

    fee_overhead = {
        "vanilla_bitvm3_honest_vb": vanilla["honest_path_total_vbytes"],
        "espressovm_n74_honest_vb": mono74["honest_path_total_vbytes"],
        "espressovm_n48_honest_vb": mono48["honest_path_total_vbytes"],
        "softfork_comparator_honest_vb": softfork["honest_path_total_vbytes"],
        "espressovm_n74_vs_vanilla_honest_ratio": round(mono74["honest_path_total_vbytes"] / vanilla["honest_path_total_vbytes"], 3),
        "espressovm_n74_vs_softfork_honest_ratio": round(mono74["honest_path_total_vbytes"] / softfork["honest_path_total_vbytes"], 3),
        "espressovm_n74_vs_softfork_dispute_ratio": round(mono74["dispute_path_total_vbytes"] / softfork["dispute_path_total_vbytes"], 3),
        "espressovm_n74_fee_10_to_50_satvb_sats": [mono74["honest_fee_sats_10satvb"], mono74["dispute_fee_sats_50satvb"]],
        "softfork_fee_10_to_50_satvb_sats": [softfork["dispute_fee_sats_10satvb"], softfork["honest_fee_sats_50satvb"]],
    }

    synth = b3_study["synthetic_controls"]
    policy_conformance = {
        "holding_32_matrix_exact": model_evidence["holding_policy_matrix_passed"],
        "synthetic_honest_conforms": synth["honest_settlement_outcome"]["policy_conformed"],
        "synthetic_recovery_conforms": synth["recovery_settlement_outcome"]["policy_conformed"],
        "synthetic_diverted_rejected_with_nonzero_diversion": (
            (not synth["diverted_negative_control"]["policy_conformed"])
            and synth["diverted_negative_control"]["unauthorized_release"]
            and synth["diverted_negative_control"]["diverted_principal_sats"] == 270_000
        ),
        "native_arm1_conforms_zero_diversion": native_consensus_observations["bitvm3_whir_l64_arm1_honest_reorg_passed"],
        "native_arm2_conforms_zero_diversion": native_consensus_observations["bitvm3_whir_l64_arm2_disprove_recovery_passed"],
    }

    legitimate_completion = {
        "reduced_dual_pool_wrappers": "UNMEASURED",
        "standalone_l64_regtest_controls": {
            "arm1_completed": bool(arm1.get("legitimate_completion")),
            "arm1_solve_seconds": arm1.get("l64_solve_seconds"),
            "arm2_completed": bool(arm2.get("legitimate_completion")),
            "arm2_solve_seconds": arm2.get("l64_solve_seconds"),
        },
        "censored_honest_control_separated_from_custody_safety": (
            (not synth["censored_honest_control"]["legitimate_completion"])
            and (not synth["censored_honest_control"]["unauthorized_release"])
            and synth["censored_honest_control"]["policy_conformed"]
        ),
    }

    disclosure_preservation = {
        "finite_model_zero_violations": model_evidence["disclosure_model_zero_violations"],
        "native_conflicting_reservation_rejected": bool(arm1.get("conflicting_reservation_rejected")),
        "native_reorg_reservation_retained": bool(arm1.get("reorg_reservation_retained")),
        "native_reorg_exact_reconfirm": bool(arm1.get("reorg_exact_reconfirm")),
        "negative_result_split_brain_allows_conflict": model_evidence["disclosure_split_brain_negative_control_confirmed"],
        "negative_result_assertion_shares_recovery_pool": True,
        "global_linearizable_authority_established": False,
    }

    # ---- REGRESSION CONTROL: Anti-Self-Certification Negative Test ----
    # Forge a bundle where the implementation declares every wrapper VERIFIED & native_pq_certificate=True
    # while underlying proof obligations remain undischarged; confirm Arena still outputs UNVERIFIED!
    forged_case = deepcopy(qual["cases"][0])
    forged_case["qualification_verdict"] = "VERIFIED"
    forged_case["native_pq_certificate"] = True
    for r in forged_case["pq_race_manifest"]["routes"]:
        for g in r["guards"]:
            if g["family"] == "pqsb":
                for k in g["evidence"]:
                    g["evidence"][k] = "checked"
    forged_case["pq_race_manifest"]["coverage"] = "checked"
    forged_eval = _eval_pq_race_manifest(forged_case["pq_race_manifest"], forged_case["obligations"], 0)
    anti_self_cert_ok = (
        forged_eval["arena_pq_race_authorization"] in ("UNVERIFIED", "BLOCKED")
        and forged_eval["arena_native_pq_certificate"] is False
    )
    if not anti_self_cert_ok:
        raise RuntimeError("CRITICAL REGRESSION: Arena trusted self-certified claims!")

    reproducible_negative_results = [
        {
            "id": "NEG-01-published-wrapper-overflow",
            "finding": "0/40 published Espresso PQSB SegWit profiles fit direct two-branch reserve/assertion wrappers under 201 ops and 3,600 B.",
            "reproduced": static["published_wrapper_substitutions_fit"] == 0,
        },
        {
            "id": "NEG-02-python-model-vs-core31-consensus-divergence",
            "finding": "Upstream qsb2/model.py accepts 4 five-byte numeric operand scripts that Bitcoin Core 31.1 consensus rejects; negative-zero OP_PICK fails mempool policy but passes block consensus.",
            "reproduced": (bnd_sum.get("model_core_consensus_disagreements") == 4 and bnd_sum.get("policy_consensus_disagreements") == 1),
        },
        {
            "id": "NEG-03-split-brain-disclosure-conflict",
            "finding": "Independent non-linearizable local disclosure registries permit conflicting spend reservations on the same commitment pool.",
            "reproduced": disclosure_preservation["negative_result_split_brain_allows_conflict"],
        },
        {
            "id": "NEG-04-reduced-pool-n48-signing-blowup",
            "finding": "Shrinking 9-position 424 layout to n=48 for assertion wrapper collapses kept survival to 1.43% and multiplies expected signing trials by 2,292.6x (+11.16 bits).",
            "reproduced": any(
                v["candidate_id"] == "assertion_reduced_424_n48" and v["signer_work_penalty_factor"] > 2000.0
                for v in wrapper_verdicts
            ),
        },
        {
            "id": "NEG-05-stock-consensus-permissionless-disprove-dilemma",
            "finding": "Without keyless covenants, unauthenticated BitVM3 disprove hash-locks risk mempool front-running theft, while PQSB-gating makes slashing permissioned and enters the unverified reduced-pool frontier.",
            "reproduced": (not mono74["permissionless_disprove_safe"]) and softfork["permissionless_disprove_safe"],
        },
        {
            "id": "NEG-06-anti-self-certification-rejection",
            "finding": "Planted bundle asserting VERIFIED + all-checked PQ-RACE claims without discharged underlying Lean/Core/QROM obligations is downgraded to UNVERIFIED by BitVMArena.",
            "reproduced": anti_self_cert_ok,
        },
    ]

    return {
        "schema": "bitvm-arena-espressovm-verdict-v1",
        "arena_track": "espressovm",
        "pinned_bundle": {
            "source_repository": pin_manifest["source_repository"] if pin_manifest else bundle.get("producer_repository"),
            "source_commit": pin_manifest["source_commit"] if pin_manifest else bundle.get("producer_commit"),
            "bundle_content_sha256": bundle["bundle_content_sha256"],
            "file_sha256": pin_manifest["file_sha256"] if pin_manifest else None,
            "upstream_pqsb_commit": bundle["upstream_pqsb_commit"],
        },
        "overall_arena_verdict": {
            "reduced_wrappers_cryptographic_qualification": "UNVERIFIED",
            "native_pq_certificates_granted": 0,
            "all_six_wrappers_unverified": cryptographic_security_arguments["arena_unverified_count"] == 6,
            "anti_self_certification_control_passed": anti_self_cert_ok,
        },
        "evidence_layers": {
            "model_evidence": model_evidence,
            "lean_theorem_evidence": lean_theorem_evidence,
            "native_consensus_observations": native_consensus_observations,
            "cryptographic_security_arguments": cryptographic_security_arguments,
        },
        "arena_measurements": {
            "resource_limits": {"all_six_fit_standard_p2wsh": model_evidence["all_six_within_p2wsh_limits"]},
            "legitimate_settlement_completion": legitimate_completion,
            "disclosure_state_preservation": disclosure_preservation,
            "fee_overhead": fee_overhead,
            "policy_conformance": policy_conformance,
        },
        "reproducible_negative_results": reproducible_negative_results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Independent BitVMArena EspressoVM bundle evaluator")
    parser.add_argument("--pin-manifest", type=Path, default=HERE / "pinned_bundles" / "PIN_MANIFEST.json")
    parser.add_argument("--bundle", type=Path, default=None)
    parser.add_argument("--check", type=Path, default=None, help="Require byte-exact equality with saved receipt")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    manifest, bundle = verify_pinned_bundle(args.pin_manifest.resolve(), args.bundle.resolve() if args.bundle else None)
    verdict = evaluate_bundle(bundle, manifest)
    text = json.dumps(verdict, indent=2, sort_keys=True) + "\n"
    if args.check is not None:
        expected = args.check.read_text(encoding="utf-8")
        if expected != text:
            raise SystemExit("Independent BitVMArena verdict receipt drifted from committed receipt.json")
    if args.out is not None:
        args.out.write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
