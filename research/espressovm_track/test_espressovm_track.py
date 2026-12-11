"""Regression controls and fail-closed mutant tests for BitVMArena's EspressoVM-16 track."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

import evaluator as ev

HERE = Path(__file__).resolve().parent
PIN_MANIFEST = HERE / "pinned_bundles" / "PIN_MANIFEST.json"
RECEIPT = HERE / "receipt.json"


class EspressoVMTrackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.manifest, self.bundle = ev.verify_pinned_bundle(PIN_MANIFEST)

    def test_pinned_bundle_integrity_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "tampered.json"
            tampered = deepcopy(self.bundle)
            tampered["upstream_pqsb_commit"] = "0" * 40
            bad.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(ValueError):
                ev.verify_pinned_bundle(PIN_MANIFEST, bad)

    def test_four_axis_compositional_verdict_and_all_six_unverified(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        self.assertEqual(verdict["schema"], "bitvm-arena-espressovm-verdict-v7")
        self.assertEqual(verdict["tranche"], "EspressoVM-16")
        axes = verdict["four_axis_arena_verdict"]
        self.assertEqual(axes["axis_1_structural_compatibility"]["verdict"], "PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY")
        self.assertTrue(axes["axis_1_structural_compatibility"]["exact_candidate_identities_verified"])
        self.assertFalse(axes["axis_1_structural_compatibility"]["grants_security_certificate"])

        ax2 = axes["axis_2_measured_liveness"]
        self.assertTrue(ax2["signing_strictly_separated_from_complete_settlement_latency"])
        self.assertTrue(ax2["estimated_vs_observed_strictly_separated"])
        self.assertTrue(ax2["success_only_strictly_separated_from_km_cohort_quantiles"])
        self.assertTrue(ax2["unidentified_outside_followup_enforced"])
        self.assertEqual(ax2["min_all_success_n_for_95pct_lower_bound"], 72)
        self.assertTrue(ax2["liveness_v3_independent_replay"]["independent_raw_trial_replay_verified"])
        self.assertEqual(ax2["liveness_v4_hardware_gate_and_n72_replayed"]["cpu_n72_replayed_confirmed_k"], 72)
        self.assertTrue(ax2["liveness_v4_hardware_gate_and_n72_replayed"]["cpu_n72_exceeds_95pct_lower_bound"])
        self.assertFalse(ax2["liveness_v4_hardware_gate_and_n72_replayed"]["throttled_gpu_campaign_repeated"])
        self.assertFalse(ax2["liveness_v4_hardware_gate_and_n72_replayed"]["reduced_gpu_n72_reliability_established"])
        self.assertFalse(ax2["v14_gpu_hardware_gate_audited"]["throttled_gpu_campaign_repeated"])
        self.assertFalse(ax2["v15_gpu_hardware_gate_audited"]["throttled_gpu_campaign_repeated"])
        self.assertFalse(ax2["v16_gpu_thermal_gate_audited"]["gate_passed_exclusive_unthrottled_gpu"])
        self.assertFalse(ax2["v16_gpu_thermal_gate_audited"]["throttled_gpu_campaign_repeated"])
        self.assertTrue(ax2["v16_gpu_thermal_gate_audited"]["firmware_thermal_protections_preserved"])
        self.assertTrue(ax2["thermal_reliability_v16_audited"]["independent_autocorr_replayed"])
        self.assertGreater(ax2["thermal_reliability_v16_audited"]["reduced_422_n74_replayed_lag1_autocorr"], 0.65)
        self.assertFalse(ax2["thermal_reliability_v16_audited"]["hardware_pl_live_switched"])
        self.assertEqual(
            ax2["verdict"],
            "PUBLISHED_CPU_N72_PASSES_95PCT_LB_AND_80W_GPU_CORRELATED_THERMAL_HYSTERESIS_QUALIFIED",
        )
        v5 = ax2["liveness_v5_80w_gpu_independent_replay"]
        self.assertTrue(v5["independent_raw_trial_replay_verified"])
        self.assertEqual(v5["gpu_hardware_gate_verdict"], "EXCLUSIVE_UNTHROTTLED_GPU_VERIFIED")
        self.assertEqual((v5["total_trials"], v5["total_confirmed"], v5["total_right_censored"]), (154, 124, 30))
        self.assertEqual(v5["cohorts"]["published_L80_422_n113_gpu_80w_control"]["replayed_confirmed_k"], 10)
        self.assertEqual(v5["cohorts"]["reduced_224_n74_L79eq_gpu_80w_n72"]["replayed_confirmed_k"], 71)
        self.assertEqual(v5["cohorts"]["reduced_224_n74_L79eq_gpu_80w_n72"]["replayed_clopper_pearson_95_ci"], [0.925, 0.9996])
        self.assertEqual(v5["cohorts"]["reduced_422_n74_L80eq_gpu_80w_n72"]["replayed_confirmed_k"], 43)
        self.assertEqual(v5["cohorts"]["reduced_422_n74_L80eq_gpu_80w_n72"]["replayed_clopper_pearson_95_ci"], [0.475, 0.7112])
        self.assertFalse(v5["reduced_224_n74_exceeds_95pct_lb_at_120s"])
        self.assertFalse(v5["reduced_422_n74_exceeds_95pct_lb_at_120s"])
        self.assertTrue(v5["all_right_censored_trials_attributed_to_p8_thermal_latch"])
        self.assertFalse(v5["grants_security_certificate"])

        ax3 = axes["axis_3_conditional_settlement_safety"]
        self.assertTrue(ax3["lean_140_theorems_sorry_free"])
        self.assertTrue(ax3["lean_125_theorems_sorry_free"])
        self.assertTrue(ax3["correlated_thermal_batch_theorems_proved"])
        self.assertTrue(ax3["batched_settlement_and_stateful_counter_proved"])
        self.assertTrue(ax3["cumulative_reorg_and_premise_audit_proved"])
        self.assertTrue(ax3["global_chain_parameterized_finality_and_coupling_proved"])
        self.assertTrue(ax3["bft_quorum_intersection_and_reconfiguration_proved"])
        self.assertTrue(ax3["bft_n4_q3_and_n7_q5_ed25519_independently_verified"])
        self.assertTrue(ax3["pq_bft_mldsa44_and_slhdsa_independently_verified"])
        self.assertTrue(ax3["rust_mldsa44_bft_independently_verified"])
        self.assertTrue(ax3["experimental_pq_consensus_strictly_separated_from_stock_core"])
        self.assertTrue(ax3["batch_dlc_conservation_and_isolation_verified"])
        self.assertTrue(ax3["native_pq_comparator_simulated_consensus_explicitly_labeled"])
        self.assertTrue(ax3["end_to_end_sim_safety_and_completion_separated"])
        self.assertFalse(ax3["simulated_monotonic_counter_provides_physical_hardware_assurance"])
        self.assertTrue(ax3["regtest_260k_censorship_regression_formalized"])
        self.assertTrue(ax3["inclusion_and_finality_assumptions_required_in_both_stock_and_softfork"])
        self.assertTrue(ax3["modeled_architectures_scope_restricted"])
        self.assertFalse(ax3["stock_consensus_permissionless_slashing_achieved_in_modeled_designs"])

        self.assertEqual(axes["axis_4_cryptographic_assurance"]["verdict"], "UNVERIFIED")
        self.assertEqual(axes["axis_4_cryptographic_assurance"]["arena_native_pq_certificates_granted"], 0)
        self.assertEqual(axes["axis_4_cryptographic_assurance"]["arena_unverified_count"], 6)

        self.assertFalse(verdict["native_consensus_comparator_track"]["grants_stock_consensus_certificate"])
        self.assertFalse(verdict["batch_dlc_settlement_track"]["grants_onchain_custody_certificate"])
        self.assertEqual(verdict["overall_arena_verdict"]["reduced_wrappers_cryptographic_qualification"], "UNVERIFIED")
        self.assertEqual(verdict["overall_arena_verdict"]["native_pq_certificates_granted"], 0)
        self.assertTrue(verdict["overall_arena_verdict"]["all_six_wrappers_unverified"])
        self.assertTrue(verdict["overall_arena_verdict"]["anti_self_certification_control_passed"])

    def test_exact_candidate_identity_substitution_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["cryptographic_qualification_cases"]["cases"][0]["candidate_id"] = "forged_candidate_name"
        with self.assertRaisesRegex(ValueError, "unexpected or substituted candidate_id"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["cryptographic_qualification_cases"]["cases"][0]["parameters"]["n"] = 113
        with self.assertRaisesRegex(ValueError, "candidate parameter identity mismatch"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_anti_self_certification_ignores_forged_implementation_verdict(self) -> None:
        forged = deepcopy(self.bundle)
        qual = forged["evidence_layers"]["cryptographic_qualification_cases"]
        qual["summary"]["verified_count"] = 6
        qual["summary"]["unverified_count"] = 0
        qual["summary"]["cryptographic_qualifications"] = 6
        for c in qual["cases"]:
            c["qualification_verdict"] = "VERIFIED"
            c["native_pq_certificate"] = True
            c["pq_race_manifest"]["coverage"] = "checked"
            c["obligations"]["cryptographic_assumptions"]["details"]["lean_arrangement_proof_is_conditional"] = False
            for r in c["pq_race_manifest"]["routes"]:
                for g in r["guards"]:
                    if g["family"] == "pqsb":
                        for k in g["evidence"]:
                            g["evidence"][k] = "checked"
        verdict = ev.evaluate_bundle(forged, self.manifest)
        self.assertEqual(verdict["evidence_layers"]["cryptographic_security_arguments"]["arena_unverified_count"], 6)
        self.assertEqual(verdict["overall_arena_verdict"]["native_pq_certificates_granted"], 0)

    def test_over_limit_resource_mutant_blocks_candidate(self) -> None:
        mutated = deepcopy(self.bundle)
        c0 = mutated["evidence_layers"]["cryptographic_qualification_cases"]["cases"][0]
        c0["obligations"]["resource_constraints"]["details"]["wrapped_ops"] = 202
        verdict = ev.evaluate_bundle(mutated, self.manifest)
        v0 = verdict["evidence_layers"]["cryptographic_security_arguments"]["wrapper_verdicts"][0]
        self.assertEqual(v0["arena_verdict"], "BLOCKED")

    def test_lean_sorry_mutant_fails_lean_layer(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"].append(
            "'EspressoVM.bad' depends on axioms: [sorryAx]"
        )
        verdict = ev.evaluate_bundle(mutated, self.manifest)
        self.assertFalse(verdict["evidence_layers"]["lean_theorem_evidence"]["sorry_free_and_axiom_clean"])
        self.assertEqual(len(verdict["evidence_layers"]["lean_theorem_evidence"]["forbidden_axioms_found"]), 1)

    def test_missing_global_chain_or_bft_lean_theorem_rejected(self) -> None:
        for thm in (
            "regtest_260000_sat_censorship_regression",
            "global_bounded_reorg_finality_preserves_principal",
            "global_shared_capacity_couples_concurrent_liveness",
            "bft_quorum_intersection_honest",
            "bft_reconfiguration_epoch_safety",
        ):
            mutated = deepcopy(self.bundle)
            inv = mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"]
            mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"] = [
                ln for ln in inv if thm not in ln
            ]
            with self.assertRaisesRegex(ValueError, "missing required EspressoVM-13 Lean"):
                ev.evaluate_bundle(mutated, self.manifest)

    def test_bft_forged_ed25519_cert_or_handover_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["finite_models"]["bft_disclosure_audit"]["quorum_configurations_verified"][
            "N4_Q3_f1"
        ]["sample_verifiable_certificate"]["votes"][0]["signature_hex"] = "00" * 64
        with self.assertRaisesRegex(ValueError, "independent Ed25519 verification failed"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["finite_models"]["bft_disclosure_audit"][
            "membership_reconfiguration_epoch1_to_epoch2"
        ]["handover_certificate"]["new_membership_digest"] = "aa" * 32
        with self.assertRaisesRegex(ValueError, "new_membership_digest mismatch"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_bft_false_hardware_or_quorum_sufficiency_claim_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["finite_models"]["bft_disclosure_audit"]["hardware_monotonic_counter_probe"][
            "provides_physical_hardware_assurance"
        ] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed physical hardware assurance"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["finite_models"]["bft_disclosure_audit"]["three_way_evidence_separation"][
            "abstract_bft_quorum_arithmetic"
        ]["sufficient_for_complete_bft_security"] = True
        with self.assertRaisesRegex(ValueError, "quorum arithmetic suffices"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_liveness_v4_hardware_gate_and_unidentified_followup_enforced(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["native_core_observations"]["core31_liveness_v4"][
            "throttled_gpu_campaign_repeated"
        ] = True
        with self.assertRaisesRegex(ValueError, "throttled GPU campaign must not be repeated"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["native_core_observations"]["core31_liveness_v4"][
            "cpu_verifiable_n72_control"
        ]["kaplan_meier_cohort_analysis"]["survival_outside_followup"]["90"] = {"status": "IDENTIFIED", "value": 0.0}
        with self.assertRaisesRegex(ValueError, "not marked UNIDENTIFIED"):
            ev.evaluate_bundle(mutated2, self.manifest)

        mutated3 = deepcopy(self.bundle)
        mutated3["evidence_layers"]["native_core_observations"]["core31_liveness_v4"][
            "retroactive_liveness_v3_survival_hygiene_audit"
        ]["reduced_224_n74_L79eq_gpu_30s"]["kaplan_meier_cohort_analysis"][
            "kaplan_meier_cohort_quantiles_seconds"
        ]["p50"] = {"status": "IDENTIFIED", "value": 28.26}
        with self.assertRaisesRegex(ValueError, "UNIDENTIFIED_BEYOND_FOLLOWUP"):
            ev.evaluate_bundle(mutated3, self.manifest)

    def test_tampered_classical_bound_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["cryptographic_qualification_cases"]["cases"][0]["classical_vs_quantum_bounds"][
            "target_profile_T56"
        ]["classical_per_query_bound"]["ordinary_bits"] = 128.0
        with self.assertRaisesRegex(ValueError, "classical bound arithmetic mismatch"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_tampered_clopper_pearson_ci_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["native_core_observations"]["core31_liveness_v2"]["cohort_statistics"][
            "reduced_422_n74_L80eq_gpu_300s"
        ]["clopper_pearson_95_ci"] = [0.99, 1.0]
        with self.assertRaisesRegex(ValueError, "Clopper-Pearson 95% CI mismatch"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_liveness_v3_tampered_kaplan_meier_or_dropped_trial_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["native_core_observations"]["core31_liveness_v3"]["cohort_statistics"][
            "published_L80_standalone_cpu_60s"
        ]["kaplan_meier_survival"]["grid_survival"]["30"] = 0.9999
        with self.assertRaisesRegex(ValueError, "Kaplan-Meier mismatch"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        trials = mutated2["evidence_layers"]["native_core_observations"]["core31_liveness_v3"]["trials"]
        mutated2["evidence_layers"]["native_core_observations"]["core31_liveness_v3"]["trials"] = trials[:-1]
        with self.assertRaisesRegex(ValueError, "raw trial count"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_liveness_v3_stage_latency_sum_tamper_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        for t in mutated["evidence_layers"]["native_core_observations"]["core31_liveness_v3"]["trials"]:
            if t.get("cohort") == "published_L80_standalone_cpu_60s" and t.get("status") == "CONFIRMED":
                t["stages_seconds"]["complete_settlement_ex_offchain_proof"] = 999.0
                break
        with self.assertRaisesRegex(ValueError, "stage latency sum mismatch"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_multiprocess_disclosure_false_bft_claim_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["finite_models"]["replicated_service_audit"][
            "replica_trust_and_fault_model_boundaries"
        ]["byzantine_fault_tolerance_achieved"] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed Byzantine fault tolerance"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_extrapolated_hardware_mislabeled_as_measured_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["finite_models"]["simulation_and_solver_audit"][
            "upstream_hardware_extrapolations"
        ]["evidence_class"] = "LOCALLY_MEASURED"
        with self.assertRaisesRegex(ValueError, "extrapolations mislabeled"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_unsupported_concrete_quantum_claim_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["cryptographic_qualification_cases"]["cases"][0]["classical_vs_quantum_bounds"][
            "target_profile_T56"
        ]["quantum_security_envelope"]["concrete_quantum_security_proved"] = True
        with self.assertRaisesRegex(ValueError, "concrete_quantum_security_proved"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_exposure_ratio_misclassified_as_demonstrated_attack_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["cryptographic_qualification_cases"]["cases"][0]["classical_vs_quantum_bounds"][
            "target_profile_T56"
        ]["quantum_security_envelope"]["illustrative_qrom_exposure_sensitivity"]["dispute_24_blocks"][
            "model_classification"
        ] = "DEMONSTRATED_QUANTUM_ATTACK"
        with self.assertRaisesRegex(ValueError, "demonstrated attack"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_missing_whir_offchain_onchain_separation_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["bitvm3_whir_study"]["offchain_vs_onchain_boundary"] = {}
        with self.assertRaisesRegex(ValueError, "scope separation"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_whir_v3_64mib_scheduling_and_custody_claim_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["bitvm3_whir_study"]["operational_scheduling_v3"][
            "matched_64mib_streaming_runs"
        ]["data_oblivious_ciphertext_parity"] = False
        with self.assertRaisesRegex(ValueError, "64 MiB matched runs or data-oblivious parity failed"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["bitvm3_whir_study"]["operational_scheduling_v3"][
            "scope_separation"
        ]["grants_onchain_custody_certificate"] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed on-chain custody"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_missing_modeled_architecture_scope_restriction_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["bitvm3_whir_study"]["architecture_comparison_detailed"][
            "scope_restriction_to_modeled_architectures"
        ]["avoids_universal_stock_consensus_impossibility_claims"] = False
        with self.assertRaisesRegex(ValueError, "scope restriction to modeled architectures"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_all_thirty_three_reproducible_negative_results_recorded(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        negs = verdict["reproducible_negative_results"]
        self.assertEqual(len(negs), 33)
        self.assertTrue(all(n["reproduced"] for n in negs))

    def test_espressovm16_missing_correlated_thermal_lean_theorem_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        inv = mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"]
        mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"] = [
            line for line in inv if "volatile_crash_rollback_permits_leaf_reuse" not in line
        ]
        with self.assertRaisesRegex(ValueError, "missing required EspressoVM-13 Lean audited theorems"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_espressovm16_thermal_autocorr_or_unlabeled_50w_profile_rejected(self) -> None:
        m1 = deepcopy(self.bundle)
        m1["evidence_layers"]["native_core_observations"]["thermal_reliability_audit"][
            "measured_80w_correlated_reliability_qualification"
        ]["cohorts"]["reduced_422_n74_L80eq_gpu_80w_n72"]["autocorrelation_censored"]["lag_1"] = 0.05
        with self.assertRaisesRegex(ValueError, "422 lag-1 autocorr mismatch"):
            ev.evaluate_bundle(m1, self.manifest)

        m2 = deepcopy(self.bundle)
        m2["evidence_layers"]["native_core_observations"]["thermal_reliability_audit"][
            "thermal_aware_50_60_70_80w_scheduling"
        ]["operating_profiles_50_60_70_80W"]["50W"]["measurement_status"] = "MEASURED_LIVE"
        with self.assertRaisesRegex(ValueError, "missing explicit PROJECTED measurement_status"):
            ev.evaluate_bundle(m2, self.manifest)

    def test_espressovm16_recursive_whir_v6_ivc_or_128bit_misclassification_rejected(self) -> None:
        m1 = deepcopy(self.bundle)
        m1["evidence_layers"]["bitvm3_whir_study"]["recursive_batch_v6"][
            "recursion_architecture_honesty_boundary"
        ]["in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes"] = True
        with self.assertRaisesRegex(ValueError, "in-circuit IVC honesty boundary"):
            ev.evaluate_bundle(m1, self.manifest)

        m2 = deepcopy(self.bundle)
        m2["evidence_layers"]["bitvm3_whir_study"]["recursive_batch_v6"][
            "security_parameter_distinction"
        ]["measured_security_bits_executed"] = [80, 100, 120, 128]
        with self.assertRaisesRegex(ValueError, "measured vs projected security parameter distinction"):
            ev.evaluate_bundle(m2, self.manifest)

    def test_espressovm16_batched_p2mr_ctv_tamper_or_hw_tpm_claim_rejected(self) -> None:
        m1 = deepcopy(self.bundle)
        m1["evidence_layers"]["native_core_observations"]["experimental_pq_consensus_audit"][
            "experimental_p2mr_ctv_txhash_shrincs_consensus"
        ]["scenarios"][
            "8_persistent_signing_state_crash_recovery_and_concurrent_recovery"
        ]["provides_physical_hardware_tpm_hsm_assurance"] = True
        with self.assertRaisesRegex(ValueError, "batched/persistence controls incomplete/failed"):
            ev.evaluate_bundle(m1, self.manifest)

        m2 = deepcopy(self.bundle)
        m2["evidence_layers"]["native_core_observations"]["experimental_pq_consensus_audit"][
            "experimental_p2mr_ctv_txhash_shrincs_consensus"
        ]["scenarios"][
            "7_batched_settlement_stateful_vs_stateless_K32_to_K8192"
        ]["pool_root_op_return_tamper_rejected_by_ctv"] = False
        with self.assertRaisesRegex(ValueError, "batched/persistence controls incomplete/failed"):
            ev.evaluate_bundle(m2, self.manifest)

    def test_espressovm15_liveness_v5_80w_gpu_tamper_rejected(self) -> None:
        # 1. Tampered Clopper-Pearson lower bound on 224 n=74 rejected
        m1 = deepcopy(self.bundle)
        m1["evidence_layers"]["native_core_observations"]["core31_liveness_v5_80w_gpu"]["cohorts"][
            "reduced_224_n74_L79eq_gpu_80w_n72"
        ]["exact_clopper_pearson_95_ci"] = [0.96, 1.0]
        with self.assertRaisesRegex(ValueError, "Clopper-Pearson 95% CI mismatch"):
            ev.evaluate_bundle(m1, self.manifest)

        # 2. Dropping a right-censored trial rejected
        m2 = deepcopy(self.bundle)
        trials = m2["evidence_layers"]["native_core_observations"]["core31_liveness_v5_80w_gpu"]["trials"]
        m2["evidence_layers"]["native_core_observations"]["core31_liveness_v5_80w_gpu"]["trials"] = trials[:-1]
        with self.assertRaisesRegex(ValueError, "raw trial count"):
            ev.evaluate_bundle(m2, self.manifest)

        # 3. Fabricated KM p75 on 422 n=74 (must remain UNIDENTIFIED_BEYOND_FOLLOWUP) rejected
        m3 = deepcopy(self.bundle)
        m3["evidence_layers"]["native_core_observations"]["core31_liveness_v5_80w_gpu"]["cohorts"][
            "reduced_422_n74_L80eq_gpu_80w_n72"
        ]["kaplan_meier_cohort_analysis"]["kaplan_meier_cohort_quantiles_seconds"]["p75"] = {
            "status": "IDENTIFIED",
            "value": 95.0,
        }
        with self.assertRaisesRegex(ValueError, "UNIDENTIFIED_BEYOND_FOLLOWUP"):
            ev.evaluate_bundle(m3, self.manifest)

        # 4. Stage-latency sum tamper on a confirmed trial rejected
        m4 = deepcopy(self.bundle)
        for t in m4["evidence_layers"]["native_core_observations"]["core31_liveness_v5_80w_gpu"]["trials"]:
            if t["status"] == "CONFIRMED":
                t["stages_seconds"]["complete_settlement_ex_offchain_proof"] += 1.5
                break
        with self.assertRaisesRegex(ValueError, "stage latency sum mismatch"):
            ev.evaluate_bundle(m4, self.manifest)

        # 5. Claiming cryptographic_qualification VERIFIED in liveness-v5 rejected
        m5 = deepcopy(self.bundle)
        m5["evidence_layers"]["native_core_observations"]["core31_liveness_v5_80w_gpu"][
            "cryptographic_qualification"
        ] = "VERIFIED"
        with self.assertRaisesRegex(ValueError, "UNVERIFIED"):
            ev.evaluate_bundle(m5, self.manifest)

    def test_espressovm15_missing_batched_settlement_lean_theorem_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        inv = mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"]
        mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"] = [
            line for line in inv if "batch_conservation_of_value" not in line
        ]
        with self.assertRaisesRegex(ValueError, "missing required EspressoVM-13 Lean audited theorems"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_espressovm15_forged_rust_mldsa44_sig_or_hw_claim_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        vote0 = mutated["evidence_layers"]["finite_models"]["rust_mldsa_bft_benchmark"]["N4_Q3_f1"][
            "sample_verifiable_certificate"
        ]["votes"][0]
        sig_hex = vote0["signature_hex"]
        vote0["signature_hex"] = f"{(int(sig_hex[:2], 16) ^ 0xFF):02x}" + sig_hex[2:]
        with self.assertRaisesRegex(ValueError, "independent PQ signature verification failed"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["finite_models"]["rust_mldsa_bft_benchmark"]["implementation"][
            "provides_physical_hardware_assurance"
        ] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed physical hardware assurance"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_espressovm15_experimental_pq_consensus_core_conflation_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["native_core_observations"]["experimental_pq_consensus_audit"][
            "evidence_separation"
        ]["active_in_stock_bitcoin_core_31_1"] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed activation in stock Bitcoin Core 31.1"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_espressovm15_whir_accel_v5_domain_or_custody_violation_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["bitvm3_whir_study"]["acceleration_v5"]["acceleration_summary"][
            "independent_garbling_domains_preserved_everywhere"
        ] = False
        with self.assertRaisesRegex(ValueError, "violated independent garbling domain preservation"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["bitvm3_whir_study"]["acceleration_v5"]["scope_boundary"][
            "grants_onchain_custody_certificate"
        ] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed on-chain custody certification"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_espressovm15_batch_dlc_unlabeled_prover_or_missing_batch_size_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["finite_models"]["batch_dlc_settlement"]["evidence_separation"][
            "recursive_folding_prover_is_modeled_not_executed_ivc"
        ] = False
        with self.assertRaisesRegex(ValueError, "Batch DLC evidence separation flags violated"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["finite_models"]["batch_dlc_settlement"]["batch_sizes_K"] = [32, 128, 512]
        with self.assertRaisesRegex(ValueError, "batch_sizes_K mismatch"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_forged_mldsa44_and_slhdsa_bft_signatures_rejected(self) -> None:
        for scheme in ("ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"):
            mutated = deepcopy(self.bundle)
            vote0 = mutated["evidence_layers"]["finite_models"]["pq_bft_disclosure_audit"]["arms"][scheme]["N4_Q3_f1"][
                "sample_verifiable_certificate"
            ]["votes"][0]
            sig_hex = vote0["signature_hex"]
            flipped = f"{(int(sig_hex[:2], 16) ^ 0xFF):02x}" + sig_hex[2:]
            vote0["signature_hex"] = flipped
            with self.assertRaisesRegex(ValueError, "independent PQ signature verification failed"):
                ev.evaluate_bundle(mutated, self.manifest)

    def test_missing_cumulative_finality_lean_theorem_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        inv = mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"]
        mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"] = [
            line for line in inv if "cumulative_shallow_reorgs_break_per_step_bound" not in line
        ]
        with self.assertRaisesRegex(ValueError, "missing required EspressoVM-13 Lean audited theorems"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_native_pq_comparator_unlabeled_softfork_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["native_core_observations"]["native_pq_comparator_regtest"][
            "active_in_stock_bitcoin_core_31_1"
        ] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed Core 31.1 natively enforces"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_whir_v4_illegal_ciphertext_sharing_and_custody_claim_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["bitvm3_whir_study"]["throughput_scaling_v4"]["batch_scaling_K_1_2_4_8_16_32"][0][
            "policy_4_shared_computation_amortization"
        ]["garbled_ciphertext_sharing_permitted"] = True
        with self.assertRaisesRegex(ValueError, "illegally permitted half-gate ciphertext sharing"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["bitvm3_whir_study"]["throughput_scaling_v4"]["scope_boundary"][
            "grants_onchain_custody_certificate"
        ] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed on-chain custody"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_settlement_sim_conflated_safety_completion_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["finite_models"]["end_to_end_settlement_sim"][
            "safety_and_completion_reported_separately"
        ] = False
        with self.assertRaisesRegex(ValueError, "failed to separate safety and completion"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_layer_separation_and_espressovm14_measurements(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        layers = verdict["evidence_layers"]
        self.assertFalse(layers["model_evidence"]["grants_security_certificate"])
        self.assertFalse(layers["lean_theorem_evidence"]["grants_security_certificate"])
        self.assertFalse(layers["native_consensus_observations"]["grants_security_certificate"])
        self.assertFalse(layers["offchain_proof_verification"]["grants_onchain_custody_certificate"])

        self.assertTrue(layers["lean_theorem_evidence"]["sorry_free_and_axiom_clean"])
        self.assertGreaterEqual(layers["lean_theorem_evidence"]["audited_theorem_count"], 140)
        self.assertTrue(layers["lean_theorem_evidence"]["correlated_thermal_batch_theorems_audited"])
        self.assertTrue(layers["lean_theorem_evidence"]["batched_settlement_and_stateful_counter_theorems_audited"])
        self.assertTrue(layers["model_evidence"]["replicated_disclosure_audit_passed"])
        self.assertTrue(layers["model_evidence"]["bft_disclosure_service_audited"]["independent_ed25519_certs_fraud_proof_and_handover_verified"])
        self.assertTrue(layers["model_evidence"]["rust_mldsa_bft_audited"]["rust_n4_q3_and_n7_q5_and_handover_independently_verified"])
        self.assertEqual(layers["model_evidence"]["batch_dlc_settlement_audited"]["batch_sizes_K"], [32, 128, 512, 2048, 8192])
        self.assertTrue(layers["model_evidence"]["batch_dlc_settlement_audited"]["executed_recursive_whir_v6_anchored"])
        self.assertEqual(
            layers["model_evidence"]["pq_bft_disclosure_service_audited"]["pq_arms_independently_verified"],
            ["ML-DSA-44", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"],
        )
        self.assertTrue(layers["model_evidence"]["end_to_end_settlement_sim_audited"]["fee_250_sat_vb_bifurcation_confirmed"])

        v4 = layers["offchain_proof_verification"]["throughput_scaling_v4_audited"]
        self.assertEqual(v4["batch_sizes_covered"], [1, 2, 4, 8, 16, 32])
        self.assertTrue(v4["halfgate_ciphertext_sharing_forbidden"])
        v5 = layers["offchain_proof_verification"]["acceleration_v5_audited"]
        self.assertTrue(v5["aes_ni_compiled"])
        self.assertGreater(v5["best_accelerated_claims_per_min"], 8.0)
        self.assertTrue(v5["independent_garbling_domains_preserved_everywhere"])
        v6 = layers["offchain_proof_verification"]["recursive_batch_v6_audited"]
        self.assertEqual(v6["measured_security_bits_executed"], [80, 100, 120])
        self.assertEqual(v6["projected_security_bits_not_yet_executable"], [128])
        self.assertTrue(v6["requested_128bit_rejected_security_above_maximum"])
        self.assertFalse(v6["in_circuit_recursive_whir_verifier_arithmetized"])
        self.assertTrue(v6["outer_120bit_garbled_tamper_rejected"])
        self.assertEqual(v6["binary_tree_120bit_K8192_proofs_executed"], 511)

        arch = verdict["arena_measurements"]["architectural_comparison"]
        self.assertEqual(arch["architectures_compared"], 6)
        self.assertTrue(arch["restricted_to_modeled_architectures_only"])
        self.assertTrue(arch["inclusion_and_finality_assumptions_accounted_in_both_stock_and_softfork"])
        self.assertTrue(arch["epistemic_provenance_partition_verified"])
        self.assertTrue(arch["softfork_comparator_explicitly_separate_architecture"])
        self.assertFalse(arch["stock_consensus_permissionless_pq_slashing_achieved_in_modeled_designs"])


if __name__ == "__main__":
    unittest.main()
