"""Independent BitVMArena qualification evaluator for pinned EspressoVM evidence bundles.

Design principles (per BitVMArena AGENTS.md & PQ-RACE-01..03, extended for EspressoVM-10):
1. Fail closed on bundle SHA-256, Git blob SHA-1, and canonical content-digest pins.
2. NEVER trust self-reported qualification verdicts or passing-test claims from the
   implementation repository; recompute every PQ-RACE authorization verdict directly
   through `research/pq_race_03/admission.py`.
3. Strictly separate:
   - model_evidence (including simulation audit & measured-vs-extrapolated hardware hygiene)
   - lean_theorem_evidence (57-theorem zero-sorry audit, keeping conditional bounds conditional)
   - native_consensus_observations (12 boundaries, 19 wrapper-refinement controls, 20 liveness/censorship trials)
   - offchain_proof_verification (actual pinned Spartan-WHIR verification, never confused with on-chain custody)
   - cryptographic_security_arguments (independent PQ-RACE-03 verdicts & quantum-claim hygiene)
4. Measure resource limits, legitimate settlement completion, disclosure-state
   preservation, fee overhead, architectural trade-offs, and policy conformance separately.
5. Record reproducible negative results explicitly alongside anti-self-certification controls.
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
EXPECTED_PINNED_WHIR_COMMIT = "c206024010dd04d505f89e2802d5b4b87a0e8574"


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
    if manifest.get("pinned_whir_commit") and bundle.get("pinned_whir_commit") != manifest["pinned_whir_commit"]:
        raise ValueError("pinned WHIR commit mismatch between manifest and bundle")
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


def _eval_pq_race_manifest(
    pq_manifest: dict,
    candidate_obligations: dict,
    native_real_length_confirmed: int,
    native_test_length_confirmed: int,
    native_deadline_failures: int,
) -> dict:
    """Run BitVMArena's own PQ-RACE-03 gate independently — NEVER trusting self-claimed verdicts.

    Even if a bundle manually sets evidence values to 'checked' (or marks conditional
    Lean arrangement lemmas as unconditional, or cites passing off-chain WHIR tests),
    BitVMArena audits the underlying mathematical obligations and downgrades any
    unsupported claim to `E.UNKNOWN` (`unknown`)!
    """
    e_map = {
        "checked": pq_race_03.E.PASS,
        "failed": pq_race_03.E.FAIL,
        "unknown": pq_race_03.E.UNKNOWN,
    }

    # 1. Resource/consensus support requires verified bytes <= 3600 & ops <= 201
    res_det = candidate_obligations.get("resource_constraints", {}).get("details", {})
    consensus_ok = (
        isinstance(res_det.get("wrapped_bytes"), int)
        and isinstance(res_det.get("wrapped_ops"), int)
        and res_det["wrapped_bytes"] <= MAX_P2WSH_SCRIPT_BYTES
        and res_det["wrapped_ops"] <= MAX_SCRIPT_OPS_CONSENSUS
        and bool(res_det.get("standard_p2wsh_feasible"))
    )
    # 2. Script/transaction binding requires FULL Core EvalScript refinement (partial small-step Lean + test controls are insufficient)
    sem_det = candidate_obligations.get("script_semantics", {}).get("details", {})
    binding_ok = bool(sem_det.get("full_interpreter_refinement")) and (native_real_length_confirmed > 0)
    # 3. Cryptographic security bound requires UNCONDITIONAL arrangement proof + concrete quantum security + NIST Level 1
    crypto_det = candidate_obligations.get("cryptographic_assumptions", {}).get("details", {})
    arrangement_unconditional = (
        bool(crypto_det.get("upstream_lean_arrangement_proof_exists"))
        or (
            bool(crypto_det.get("espressovm10_lean_8pos_arrangement_obligations_proved"))
            and not bool(crypto_det.get("lean_arrangement_proof_is_conditional", True))
        )
    )
    security_ok = (
        arrangement_unconditional
        and bool(crypto_det.get("concrete_quantum_security_proved"))
        and bool(crypto_det.get("meets_nist_level1_128bit_pq"))
    )
    # 4. One-time disclosure history requires global linearizable egress authority and no unproved shared recovery pool
    disc_det = candidate_obligations.get("disclosure_lifetime", {}).get("details", {})
    history_ok = bool(disc_det.get("global_linearizable_egress_authority")) and not bool(
        disc_det.get("shares_pool_across_recovery_subcases")
    )
    # 5. Disclosure lifetime requires proved multi-block concrete quantum security (none exists under stock P2WSH HASH160)
    lifetime_ok = False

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
                audited_ev = {
                    "consensus_support": pq_race_03.E.PASS if consensus_ok else pq_race_03.E.FAIL,
                    "transaction_binding": pq_race_03.E.PASS if (binding_ok and raw_ev.get("transaction_binding") == "checked") else pq_race_03.E.UNKNOWN,
                    "security_bound": pq_race_03.E.PASS if (security_ok and raw_ev.get("security_bound") == "checked") else pq_race_03.E.UNKNOWN,
                    "one_time_history": pq_race_03.E.PASS if (history_ok and raw_ev.get("one_time_history") == "checked") else pq_race_03.E.UNKNOWN,
                    "disclosure_lifetime": pq_race_03.E.PASS if (lifetime_ok and raw_ev.get("disclosure_lifetime") == "checked") else pq_race_03.E.UNKNOWN,
                }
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

    coverage_ev = pq_race_03.E.PASS if (binding_ok and pq_manifest.get("coverage") == "checked") else pq_race_03.E.UNKNOWN
    if pq_manifest.get("coverage") == "failed":
        coverage_ev = pq_race_03.E.FAIL
    policy_ev = e_map.get(pq_manifest.get("policy", "unknown"), pq_race_03.E.UNKNOWN)

    verdict = pq_race_03.gate(tuple(routes_tuple), policy=policy_ev, coverage=coverage_ev)
    if native_real_length_confirmed > 0 and native_deadline_failures > 0:
        arena_completion = "MEASURED_CONDITIONAL_LIVENESS_WITH_DEADLINE_FAILURES"
    elif native_real_length_confirmed > 0:
        arena_completion = "MEASURED_REAL_LENGTH_CONFIRMED"
    elif native_deadline_failures > 0:
        arena_completion = "MEASURED_DEADLINE_FAILURE"
    elif native_test_length_confirmed > 0:
        arena_completion = "TEST_LENGTH_ONLY"
    else:
        arena_completion = "UNMEASURED"

    return {
        "arena_pq_race_authorization": verdict["authorization"],
        "arena_route_states": verdict["routes"],
        "arena_native_pq_certificate": False,  # Never granted while any PQ-RACE obligation remains undischarged
        "arena_legitimate_completion": arena_completion,
        "audited_routes": audited_routes,
    }


def _audit_simulation_and_hardware_hygiene(sim_audit: dict, qual_cases: list[dict]) -> dict:
    """Fail-closed audit of simulation reconciliation and measured-vs-extrapolated hardware separation."""
    if not sim_audit or sim_audit.get("schema") != "espressovm-simulation-audit-v1":
        raise ValueError("missing or invalid EspressoVM-10 simulation_audit_receipt")
    parity = sim_audit.get("draw_by_draw_parity_vs_upstream_p2wsh_tags", {})
    if parity.get("total_mismatches") != 0 or parity.get("total_draws_checked", 0) < 104:
        raise ValueError("simulation draw-by-draw parity audit failed")
    concl = sim_audit.get("conclusions", {})
    if not (
        concl.get("all_sampling_differences_within_binomial_variance") is True
        and concl.get("exact_upstream_422_and_224_published_draws_reproduced") is True
        and concl.get("exhaustive_best1_yields_zero_recovery_over_first_fit_best0") is True
        and concl.get("zero_algorithmic_discrepancy_between_sim_kept_and_upstream") is True
    ):
        raise ValueError("simulation audit conclusions incomplete or failed")

    local_bench = sim_audit.get("local_measured_solver_benchmarks", {})
    extrap_bench = sim_audit.get("upstream_hardware_extrapolations", {})
    if local_bench.get("evidence_class") != "LOCALLY_MEASURED":
        raise ValueError("local solver benchmark missing LOCALLY_MEASURED evidence_class")
    if extrap_bench.get("evidence_class") != "UPSTREAM_REPORTED_EXTRAPOLATION_NOT_LOCALLY_MEASURED":
        raise ValueError("upstream hardware extrapolations mislabeled or conflated with local measurements")

    # Verify every qualification case strictly separates local estimates from upstream extrapolations
    for c in qual_cases:
        sw = c["classical_vs_quantum_bounds"]["target_profile_T56"]["signer_work"]
        loc = sw.get("locally_measured_workstation_estimates", {})
        ext = sw.get("upstream_hardware_extrapolations", {})
        if loc.get("evidence_class") != "DERIVED_FROM_LOCALLY_MEASURED_SOLVER_RATES":
            raise ValueError(f"{c['candidate_id']}: local workstation estimates mislabeled")
        if ext.get("evidence_class") != "UPSTREAM_REPORTED_EXTRAPOLATION_NOT_LOCALLY_MEASURED":
            raise ValueError(f"{c['candidate_id']}: upstream extrapolations mislabeled as locally measured")

    layouts = sim_audit.get("layouts", {})
    return {
        "draw_by_draw_mismatches": parity["total_mismatches"],
        "draw_by_draw_checked": parity["total_draws_checked"],
        "layouts_audited": len(layouts),
        "exact_upstream_422_and_224_reproduced": True,
        "best1_exhaustive_zero_recovery_confirmed": True,
        "all_sampling_variances_binomial_consistent": True,
        "local_cpu_profiles_measured": len(local_bench.get("cpu_rates", [])),
        "local_gpu_8pos_profiles_measured": len(local_bench.get("gpu_rates_8pos", [])),
        "measured_vs_extrapolated_strictly_separated": True,
    }


def _audit_real_whir_verifier(b3_study: dict) -> dict:
    """Fail-closed audit of actual generated Spartan-WHIR proof verification and off-chain scope boundary."""
    real_whir = b3_study.get("real_whir_verifier_execution")
    if not real_whir or real_whir.get("schema") != "espressovm-whir-real-verifier-v1":
        raise ValueError("missing or invalid real Spartan-WHIR verifier receipt")
    pv = real_whir.get("pinned_verifier", {})
    if pv.get("commit") != EXPECTED_PINNED_WHIR_COMMIT:
        raise ValueError("unexpected pinned Spartan-WHIR commit")
    env = real_whir.get("execution_environment", {})
    if not (env.get("all_tests_passed") is True and env.get("tests_failed") == 0 and env.get("tests_passed", 0) >= 4):
        raise ValueError("pinned Spartan-WHIR verifier tests did not all pass")

    ctrl = real_whir.get("control_direct_sparse", {})
    dyn = ctrl.get("dynamic_input_statement_digest", {})
    if not (dyn.get("honest_accepted") is True and dyn.get("mutated_garbled_rejected") is True):
        raise ValueError("Spartan-WHIR DirectSparse honest/mutated garbled check failed")
    if dyn.get("nonfree_gates") != dyn.get("garbled_ciphertexts"):
        raise ValueError("Spartan-WHIR half-gate ciphertext count mismatch")
    ctrl_mut = ctrl.get("adversarial_mutations", {})
    if not (
        ctrl_mut.get("tested", 0) >= 18
        and ctrl_mut.get("native_rejected") == ctrl_mut.get("tested")
        and ctrl_mut.get("circuit_rejected") == ctrl_mut.get("tested")
    ):
        raise ValueError("Spartan-WHIR DirectSparse adversarial mutation checks incomplete")

    mr = real_whir.get("multiround_with_pow", {})
    if not mr.get("execute_mode", {}).get("accepted"):
        raise ValueError("Spartan-WHIR multi-round honest verification failed")
    mr_mut = mr.get("adversarial_mutations", {})
    if not (
        mr_mut.get("tested", 0) >= 7
        and mr_mut.get("native_rejected") == mr_mut.get("tested")
        and mr_mut.get("circuit_rejected") == mr_mut.get("tested")
    ):
        raise ValueError("Spartan-WHIR multi-round adversarial mutation checks incomplete")

    boundary = b3_study.get("offchain_vs_onchain_boundary", {})
    if not boundary.get("offchain_execution") or not boundary.get("onchain_enforcement"):
        raise ValueError("missing offchain_execution vs onchain_enforcement scope separation")

    return {
        "evidence_layer": "offchain_spartan_whir_proof_verification",
        "pinned_whir_commit": pv["commit"],
        "license": pv.get("license"),
        "tests_passed": env["tests_passed"],
        "tests_failed": env["tests_failed"],
        "peak_rss_kib": env.get("peak_rss_kib"),
        "control_nonfree_gates": dyn["nonfree_gates"],
        "control_ciphertext_mib": dyn["garbled_ciphertext_mib"],
        "control_garble_and_eval_seconds": dyn["garble_and_evaluate_seconds"],
        "control_mutations_rejected": ctrl_mut["circuit_rejected"],
        "multiround_nonfree_gates": mr["execute_mode"]["nonfree_gates"],
        "multiround_implied_ciphertext_gib": mr["execute_mode"]["implied_halfgate_ciphertext_gib"],
        "multiround_execute_seconds": mr["execute_mode"]["execute_mode_seconds"],
        "multiround_mutations_rejected": mr_mut["circuit_rejected"],
        "total_adversarial_mutations_rejected": ctrl_mut["circuit_rejected"] + mr_mut["circuit_rejected"],
        "offchain_vs_onchain_scope_separated": True,
        "grants_onchain_custody_certificate": False,
    }


def evaluate_bundle(bundle: dict, pin_manifest: dict | None = None) -> dict:
    """Produce independent BitVMArena qualification verdict across all EspressoVM-10 layers."""
    layers = bundle["evidence_layers"]
    static = layers["static_accounting"]
    finite = layers["finite_models"]
    lean_layer = layers["lean_formal_verification"]
    native_layer = layers["native_core_observations"]
    qual = layers["cryptographic_qualification_cases"]
    b3_study = layers["bitvm3_whir_study"]

    # ---- LAYER 1: Model, Static Accounting & Simulation/Hardware Audit ----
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
    sim_summary = _audit_simulation_and_hardware_hygiene(finite.get("simulation_and_solver_audit"), qual["cases"])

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
        "simulation_and_solver_audit": sim_summary,
        "resource_checks": resource_checks,
        "grants_security_certificate": False,
    }

    # ---- LAYER 2: Lean 4.19.0 Formal Verification Evidence ----
    lean_rec = lean_layer.get("audit_receipt") or {}
    lean_digests = lean_layer.get("lean_file_digests", {})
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

    has_espressovm10_lean_modules = (
        "lean/EspressoVM/ArrangementBounds.lean" in lean_digests
        and "lean/EspressoVM/ScriptRefinement.lean" in lean_digests
    )
    lean_passed = (
        lean_layer.get("toolchain") == "leanprover/lean4:v4.19.0"
        and lean_rec.get("lake_build_ok") is True
        and lean_rec.get("sorry_tokens_found") == 0
        and lean_rec.get("custom_axioms_found") == 0
        and lean_rec.get("sorryAx_detected") is False
        and len(forbidden_axioms_found) == 0
        and lean_rec.get("audited_theorem_count", 0) >= 57
        and has_espressovm10_lean_modules
    )
    lean_theorem_evidence = {
        "evidence_layer": "lean_4_19_0_theorems",
        "toolchain": lean_layer.get("toolchain"),
        "lean_files_hashed": len(lean_digests),
        "audited_theorem_count": lean_rec.get("audited_theorem_count", 0),
        "arrangement_bounds_and_script_refinement_present": has_espressovm10_lean_modules,
        "sorry_free_and_axiom_clean": lean_passed,
        "forbidden_axioms_found": forbidden_axioms_found,
        "arrangement_bounds_conditional_only": True,
        "discharges_native_core_refinement": False,
        "discharges_concrete_quantum_security": False,
        "grants_security_certificate": False,
    }

    # ---- LAYER 3: Native Bitcoin Core 31.1 Consensus Observations ----
    bnd = native_layer.get("core31_boundary_controls") or {}
    b3_reg = native_layer.get("bitvm3_whir_regtest_controls") or {}
    wrap_ref = native_layer.get("core31_wrapper_refinement") or {}
    live_camp = native_layer.get("core31_liveness_campaign") or {}

    bnd_core = bnd.get("core", {})
    bnd_sum = bnd.get("summary", {})
    b3_ctrls = b3_reg.get("controls", {})
    arm1 = b3_ctrls.get("arm1_honest_whir_csv_l64_reorg", {})
    arm2 = b3_ctrls.get("arm2_false_whir_disprove_l64_recovery", {})
    wrap_core = wrap_ref.get("core", {})
    wrap_sum = wrap_ref.get("summary", {})
    live_core = live_camp.get("core", {})
    live_sum = live_camp.get("summary", {})
    live_trials = live_camp.get("trials", [])

    def _core_isolated(c: dict) -> bool:
        return (
            c.get("version") == 310100
            and c.get("chain") == "regtest"
            and c.get("network_active") is False
            and c.get("connections") == 0
            and c.get("standard_policy_enforced") is True
        )

    native_isolation_ok = _core_isolated(bnd_core) and _core_isolated(wrap_core) and _core_isolated(live_core)

    censored_honest_trial = next((t for t in live_trials if t.get("status") == "CENSORED"), None)
    censored_disprove_trial = next((t for t in live_trials if t.get("status") == "CENSORED_SLASH_BYPASSED"), None)

    native_consensus_observations = {
        "evidence_layer": "native_core_31_1_regtest",
        "isolated_core31_verified": native_isolation_ok,
        "boundary_controls_cases": bnd_sum.get("cases", 0),
        "boundary_unexpected_outcomes": bnd_sum.get("unexpected_outcomes"),
        "model_vs_core_consensus_disagreements": bnd_sum.get("model_core_consensus_disagreements"),
        "policy_vs_consensus_disagreements": bnd_sum.get("policy_consensus_disagreements"),
        "wrapper_refinement_controls_total": wrap_sum.get("total_wrapper_controls", 0),
        "wrapper_refinement_positive_confirmed": wrap_sum.get("positive_full_size_wrapper_spends_confirmed", 0),
        "wrapper_refinement_negative_rejected": wrap_sum.get("negative_controls_rejected_by_core", 0),
        "wrapper_refinement_minimalif_divergence_observed": bool(wrap_sum.get("policy_vs_consensus_minimalif_divergence_observed")),
        "wrapper_refinement_unexpected_outcomes": wrap_sum.get("unexpected_outcomes"),
        "liveness_campaign_total_trials": live_sum.get("total_trials", 0),
        "liveness_published_standalone_confirmed": live_sum.get("published_standalone_confirmed", 0),
        "liveness_reduced_wrapper_confirmed": live_sum.get("reduced_wrapper_confirmed", 0),
        "liveness_measured_deadline_failures": live_sum.get("measured_deadline_failures", 0),
        "liveness_censored_runs_recorded": live_sum.get("censored_runs_recorded", 0),
        "liveness_censored_disprove_custody_loss_sats": (
            censored_disprove_trial.get("diverted_principal_sats", 0) if censored_disprove_trial else 0
        ),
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
        "reduced_dual_pool_native_confirmations": (
            wrap_sum.get("positive_full_size_wrapper_spends_confirmed", 0)
            + live_sum.get("reduced_wrapper_confirmed", 0)
        ),
        "l64_control_scope_warning": "Published standalone L64/L72/L80 and reduced-wrapper T=59/L64-eq/L72-eq executions do NOT cryptographically qualify any candidate.",
        "grants_security_certificate": False,
    }

    # ---- LAYER 4: Off-Chain Real Spartan-WHIR Proof Verification ----
    offchain_proof_verification = _audit_real_whir_verifier(b3_study)

    # ---- LAYER 5: Independent Cryptographic & PQ-RACE Qualification ----
    wrapper_verdicts = []
    for c in qual["cases"]:
        params = c["parameters"]
        target_auth = c["classical_vs_quantum_bounds"]["target_profile_T56"]
        t_lengths = target_auth["classical_per_query_bound"]["t_lengths"]
        recomp_ord_bits = _independent_ordinary_classical_bits(t_lengths, params["arrangement_cap"])
        reported_ord_bits = target_auth["classical_per_query_bound"]["ordinary_bits"]
        if abs(recomp_ord_bits - reported_ord_bits) > 1e-3:
            raise ValueError(f"{c['candidate_id']}: classical bound arithmetic mismatch ({recomp_ord_bits} vs {reported_ord_bits})")
        q_env = target_auth["quantum_security_envelope"]
        recomp_grover = _independent_grover_bits(target_auth["classical_per_query_bound"]["total_classical_bits_per_query"])
        reported_grover = q_env["idealized_grover_query_bits"]
        if abs(recomp_grover - reported_grover) > 1e-2:
            raise ValueError(f"{c['candidate_id']}: quantum Grover arithmetic mismatch")

        # Quantum-claim hygiene gate: reject conflation of idealized QROM with concrete quantum security
        if q_env.get("concrete_quantum_security_proved") is not False:
            raise ValueError(f"{c['candidate_id']}: unsupported concrete_quantum_security_proved claim")
        exp_sens = q_env.get("illustrative_qrom_exposure_sensitivity", {})
        if not exp_sens:
            raise ValueError(f"{c['candidate_id']}: missing illustrative_qrom_exposure_sensitivity")
        for win_name, win_info in exp_sens.items():
            if win_info.get("model_classification") != "ILLUSTRATIVE_IDEALIZED_QROM_SENSITIVITY_NOT_DEMONSTRATED_ATTACK":
                raise ValueError(f"{c['candidate_id']}.{win_name}: extrapolated exposure ratio misclassified as demonstrated attack")

        lc_det = c["obligations"]["legitimate_completion"]["details"]
        pq_race_verdict = _eval_pq_race_manifest(
            c["pq_race_manifest"],
            c["obligations"],
            native_real_length_confirmed=lc_det.get("native_real_length_confirmations", 0),
            native_test_length_confirmed=lc_det.get("native_test_length_confirmations", 0),
            native_deadline_failures=lc_det.get("measured_deadline_failures", 0),
        )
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
        "quantum_claim_hygiene_verified": True,
        "wrapper_verdicts": wrapper_verdicts,
    }

    # ---- ARENA METRIC AXES: Resource, Completion, Disclosure, Fee Overhead, Architecture, Policy ----
    archs = {a["architecture_id"]: a for a in b3_study["architectures"]}
    vanilla = archs["vanilla_bitvm3_whir_ecc"]
    mono74 = archs["espressovm_monolithic_n74_whir"]
    mono48 = archs["espressovm_monolithic_n48_whir"]
    softfork = archs["softfork_comparator_p2mr_shrincs_ctv_whir"]

    arch_comp = b3_study.get("architecture_comparison_detailed", {})
    arch_profiles = {a["architecture_id"]: a for a in arch_comp.get("architectures", [])}
    in_script_watchers = arch_profiles.get("independent_watchers_in_script_p2wsh", {})
    decoupled = arch_profiles.get("decoupled_two_stage_recovery", {})
    seg_watchers = arch_profiles.get("independent_watchers_segregated_vaults", {})

    architectural_comparison = {
        "architectures_compared": len(arch_profiles),
        "taproot_keypath_quantum_safe": arch_comp.get("stock_consensus_limits", {}).get("taproot_keypath_quantum_safe"),
        "in_script_multi_watcher_p2wsh_infeasible": (
            in_script_watchers.get("fits_p2wsh_limits") is False
            and in_script_watchers.get("p2wsh_script_bytes_max", 0) > MAX_P2WSH_SCRIPT_BYTES
            and in_script_watchers.get("p2wsh_counted_ops_max", 0) > MAX_SCRIPT_OPS_CONSENSUS
        ),
        "decoupled_blocked_by_frontrunning_gap": decoupled.get("custody_qualification_status") == "BLOCKED_COVENANT_FRONT_RUNNING_GAP",
        "segregated_watchers_capital_multiplier": seg_watchers.get("capital_lockup_multiplier"),
        "stock_consensus_permissionless_pq_slashing_achieved": bool(
            arch_comp.get("summary_findings", {}).get("stock_consensus_permissionless_pq_slashing_achieved")
        ),
    }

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
        "native_wrapper_refinement_all_19_controls_passed": (
            wrap_sum.get("total_wrapper_controls") == 19
            and wrap_sum.get("positive_full_size_wrapper_spends_confirmed") == 10
            and wrap_sum.get("negative_controls_rejected_by_core") == 8
            and wrap_sum.get("unexpected_outcomes") == 0
        ),
        "native_censored_disprove_caused_custody_loss": bool(
            censored_disprove_trial
            and (not censored_disprove_trial.get("custody_safety_preserved"))
            and censored_disprove_trial.get("diverted_principal_sats") == 260_000
        ),
    }

    legitimate_completion = {
        "published_standalone_n113_controls_confirmed": live_sum.get("published_standalone_confirmed", 0),
        "reduced_wrapper_real_length_confirmed": live_sum.get("reduced_wrapper_confirmed", 0),
        "reduced_wrapper_measured_deadline_failures": live_sum.get("measured_deadline_failures", 0),
        "live_censored_honest_release_custody_safe": bool(
            censored_honest_trial
            and censored_honest_trial.get("custody_safety_preserved")
            and (not censored_honest_trial.get("legitimate_completion"))
            and censored_honest_trial.get("diverted_principal_sats") == 0
        ),
        "live_censored_disprove_recovery_bypassed": bool(
            censored_disprove_trial
            and (not censored_disprove_trial.get("custody_safety_preserved"))
            and (not censored_disprove_trial.get("legitimate_completion"))
            and censored_disprove_trial.get("diverted_principal_sats") == 260_000
        ),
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
    forged_case = deepcopy(qual["cases"][0])
    forged_case["qualification_verdict"] = "VERIFIED"
    forged_case["native_pq_certificate"] = True
    for r in forged_case["pq_race_manifest"]["routes"]:
        for g in r["guards"]:
            if g["family"] == "pqsb":
                for k in g["evidence"]:
                    g["evidence"][k] = "checked"
    forged_case["pq_race_manifest"]["coverage"] = "checked"
    # Even if conditional Lean arrangement proof were falsely marked unconditional without concrete quantum security:
    forged_case["obligations"]["cryptographic_assumptions"]["details"]["lean_arrangement_proof_is_conditional"] = False
    forged_eval = _eval_pq_race_manifest(
        forged_case["pq_race_manifest"],
        forged_case["obligations"],
        native_real_length_confirmed=4,
        native_test_length_confirmed=10,
        native_deadline_failures=0,
    )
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
            "finding": "Upstream qsb2/model.py accepts 4 five-byte numeric operand scripts that Bitcoin Core 31.1 consensus rejects, and fails to model wrapper OP_IF (`opcode 63 not modelled`); negative-zero OP_PICK fails mempool policy but passes block consensus.",
            "reproduced": (bnd_sum.get("model_core_consensus_disagreements") == 4 and bnd_sum.get("policy_consensus_disagreements") == 1),
        },
        {
            "id": "NEG-03-split-brain-disclosure-conflict",
            "finding": "Independent non-linearizable local disclosure registries permit conflicting spend reservations on the same commitment pool.",
            "reproduced": disclosure_preservation["negative_result_split_brain_allows_conflict"],
        },
        {
            "id": "NEG-04-reduced-pool-n48-signing-blowup",
            "finding": "Shrinking 9-position 424 layout to n=48 for assertion wrapper collapses 3-seed count.cc kept survival to 1.43% and multiplies expected signing trials by 2,292.6x (+11.16 bits).",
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
            "finding": "Planted bundle asserting VERIFIED + all-checked PQ-RACE claims + unconditional Lean arrangement without concrete quantum security or full Core EvalScript refinement is downgraded to UNVERIFIED by BitVMArena.",
            "reproduced": anti_self_cert_ok,
        },
        {
            "id": "NEG-07-best1-exhaustive-zero-recovery",
            "finding": "Exhaustive BEST=1 tag selection produces 100% identical kept histograms to BEST=0 first-fit across all 7 layouts (zero kept recovery possible).",
            "reproduced": sim_summary["best1_exhaustive_zero_recovery_confirmed"],
        },
        {
            "id": "NEG-08-core31-minimalif-and-deadline-failures",
            "finding": "Core 31.1 exhibits SegWit v0 MINIMALIF policy-vs-consensus divergence on full-size dual-pool wrappers and records 5 measured DEADLINE_FAILURE runs across n=74 (L79/L80-eq/L88-eq) and n=48 (L85-eq).",
            "reproduced": (
                native_consensus_observations["wrapper_refinement_minimalif_divergence_observed"]
                and native_consensus_observations["liveness_measured_deadline_failures"] >= 5
            ),
        },
        {
            "id": "NEG-09-censored-disprove-causes-custody-loss",
            "finding": "Live Core 31.1 6-block miner censorship of a mempool-valid disprove recovery spend allows a competing CSV sweep and direct 260,000-sat principal diversion.",
            "reproduced": policy_conformance["native_censored_disprove_caused_custody_loss"],
        },
        {
            "id": "NEG-10-inscript-multiwatcher-and-taproot-nums-blocked",
            "finding": "In-script 1-of-3 P2WSH watchers overflow stock limits (8,066 B / 609 ops), while Taproot/Tapscript NUMS key paths remain vulnerable to quantum ECDLP.",
            "reproduced": (
                architectural_comparison["in_script_multi_watcher_p2wsh_infeasible"]
                and (architectural_comparison["taproot_keypath_quantum_safe"] is False)
            ),
        },
    ]

    return {
        "schema": "bitvm-arena-espressovm-verdict-v2",
        "tranche": "EspressoVM-10",
        "arena_track": "espressovm",
        "pinned_bundle": {
            "source_repository": pin_manifest["source_repository"] if pin_manifest else bundle.get("producer_repository"),
            "source_commit": pin_manifest["source_commit"] if pin_manifest else bundle.get("producer_commit"),
            "producer_code_commit": bundle.get("producer_commit"),
            "bundle_content_sha256": bundle["bundle_content_sha256"],
            "file_sha256": pin_manifest["file_sha256"] if pin_manifest else None,
            "upstream_pqsb_commit": bundle["upstream_pqsb_commit"],
            "pinned_whir_commit": bundle.get("pinned_whir_commit"),
        },
        "overall_arena_verdict": {
            "arena_settlement_feasibility_verdict": "CONDITIONALLY_FEASIBLE_AT_L80_EQ_GPU_ONLY_CRYPTOGRAPHICALLY_UNVERIFIED",
            "reduced_wrappers_cryptographic_qualification": "UNVERIFIED",
            "native_pq_certificates_granted": 0,
            "all_six_wrappers_unverified": cryptographic_security_arguments["arena_unverified_count"] == 6,
            "anti_self_certification_control_passed": anti_self_cert_ok,
        },
        "evidence_layers": {
            "model_evidence": model_evidence,
            "lean_theorem_evidence": lean_theorem_evidence,
            "native_consensus_observations": native_consensus_observations,
            "offchain_proof_verification": offchain_proof_verification,
            "cryptographic_security_arguments": cryptographic_security_arguments,
        },
        "arena_measurements": {
            "resource_limits": {"all_six_fit_standard_p2wsh": model_evidence["all_six_within_p2wsh_limits"]},
            "legitimate_settlement_completion": legitimate_completion,
            "disclosure_state_preservation": disclosure_preservation,
            "fee_overhead": fee_overhead,
            "architectural_comparison": architectural_comparison,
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
