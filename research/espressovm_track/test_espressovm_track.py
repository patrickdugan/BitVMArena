"""Regression controls and fail-closed mutant tests for BitVMArena's EspressoVM-12 track."""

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
        self.assertEqual(verdict["schema"], "bitvm-arena-espressovm-verdict-v4")
        self.assertEqual(verdict["tranche"], "EspressoVM-12")
        axes = verdict["four_axis_arena_verdict"]
        self.assertEqual(axes["axis_1_structural_compatibility"]["verdict"], "PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY")
        self.assertTrue(axes["axis_1_structural_compatibility"]["exact_candidate_identities_verified"])
        self.assertFalse(axes["axis_1_structural_compatibility"]["grants_security_certificate"])

        self.assertTrue(axes["axis_2_measured_liveness"]["signing_strictly_separated_from_complete_settlement_latency"])
        self.assertTrue(axes["axis_2_measured_liveness"]["estimated_vs_observed_strictly_separated"])
        self.assertEqual(axes["axis_2_measured_liveness"]["min_all_success_n_for_95pct_lower_bound"], 72)
        self.assertTrue(axes["axis_2_measured_liveness"]["liveness_v3_independent_replay"]["independent_raw_trial_replay_verified"])

        self.assertTrue(axes["axis_3_conditional_settlement_safety"]["lean_82_theorems_sorry_free"])
        self.assertTrue(axes["axis_3_conditional_settlement_safety"]["smallstep_and_multiclaim_isolation_proved"])
        self.assertTrue(axes["axis_3_conditional_settlement_safety"]["regtest_260k_censorship_regression_formalized"])
        self.assertTrue(axes["axis_3_conditional_settlement_safety"]["multiprocess_cft_disclosure_service_verified"])
        self.assertTrue(axes["axis_3_conditional_settlement_safety"]["inclusion_assumptions_required_in_both_stock_and_softfork"])
        self.assertFalse(axes["axis_3_conditional_settlement_safety"]["stock_consensus_permissionless_slashing_achieved"])

        self.assertEqual(axes["axis_4_cryptographic_assurance"]["verdict"], "UNVERIFIED")
        self.assertEqual(axes["axis_4_cryptographic_assurance"]["arena_native_pq_certificates_granted"], 0)
        self.assertEqual(axes["axis_4_cryptographic_assurance"]["arena_unverified_count"], 6)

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

    def test_missing_smallstep_or_multiclaim_lean_theorem_rejected(self) -> None:
        for thm in ("regtest_260000_sat_censorship_regression", "smallstep_conditional_settlement_safety", "multi_claim_isolation_censored_a_safe_b"):
            mutated = deepcopy(self.bundle)
            inv = mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"]
            mutated["evidence_layers"]["lean_formal_verification"]["audit_receipt"]["axiom_inventory"] = [
                ln for ln in inv if thm not in ln
            ]
            with self.assertRaisesRegex(ValueError, "missing required EspressoVM-12 Lean"):
                ev.evaluate_bundle(mutated, self.manifest)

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

    def test_unverified_whir_v2_data_oblivious_or_custody_claim_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["bitvm3_whir_study"]["streaming_perf_v2_backpressure_and_stages"][
            "matched_honest_vs_rejected_runs"
        ]["data_oblivious_ciphertext_parity"] = False
        with self.assertRaisesRegex(ValueError, "data-oblivious parity"):
            ev.evaluate_bundle(mutated, self.manifest)

        mutated2 = deepcopy(self.bundle)
        mutated2["evidence_layers"]["bitvm3_whir_study"]["streaming_perf_v2_backpressure_and_stages"][
            "scope_separation"
        ]["grants_onchain_custody_certificate"] = True
        with self.assertRaisesRegex(ValueError, "illegally claimed on-chain custody"):
            ev.evaluate_bundle(mutated2, self.manifest)

    def test_missing_consensus_comparator_inclusion_assumptions_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["bitvm3_whir_study"]["architecture_comparison_detailed"][
            "conditional_safety_envelope_comparison"
        ]["transaction_inclusion_assumptions_accounted_in_both_architectures"] = False
        with self.assertRaisesRegex(ValueError, "consensus-inclusion or epistemic provenance"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_all_sixteen_reproducible_negative_results_recorded(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        negs = verdict["reproducible_negative_results"]
        self.assertEqual(len(negs), 16)
        self.assertTrue(all(n["reproduced"] for n in negs))

    def test_layer_separation_and_espressovm12_measurements(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        layers = verdict["evidence_layers"]
        self.assertFalse(layers["model_evidence"]["grants_security_certificate"])
        self.assertFalse(layers["lean_theorem_evidence"]["grants_security_certificate"])
        self.assertFalse(layers["native_consensus_observations"]["grants_security_certificate"])
        self.assertFalse(layers["offchain_proof_verification"]["grants_onchain_custody_certificate"])

        self.assertTrue(layers["lean_theorem_evidence"]["sorry_free_and_axiom_clean"])
        self.assertGreaterEqual(layers["lean_theorem_evidence"]["audited_theorem_count"], 82)
        self.assertTrue(layers["model_evidence"]["replicated_disclosure_audit_passed"])
        self.assertTrue(layers["model_evidence"]["multiprocess_disclosure_service_audited"]["cft_only_bft_not_claimed"])

        v2 = layers["offchain_proof_verification"]["streaming_perf_v2_audited"]
        self.assertTrue(v2["data_oblivious_ciphertext_parity"])
        self.assertGreater(v2["streaming_vs_materialized_ram_reduction_factor"], 2.0)

        arch = verdict["arena_measurements"]["architectural_comparison"]
        self.assertEqual(arch["architectures_compared"], 6)
        self.assertTrue(arch["inclusion_assumptions_accounted_in_both_stock_and_softfork"])
        self.assertTrue(arch["epistemic_provenance_partition_verified"])
        self.assertTrue(arch["softfork_comparator_explicitly_separate_architecture"])
        self.assertFalse(arch["stock_consensus_permissionless_pq_slashing_achieved"])


if __name__ == "__main__":
    unittest.main()
