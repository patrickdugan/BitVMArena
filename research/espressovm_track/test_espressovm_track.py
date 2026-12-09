"""Regression controls and negative tests for BitVMArena's independent EspressoVM track."""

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

    def test_independent_verdict_keeps_all_six_unverified(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        self.assertEqual(verdict["overall_arena_verdict"]["reduced_wrappers_cryptographic_qualification"], "UNVERIFIED")
        self.assertEqual(verdict["overall_arena_verdict"]["native_pq_certificates_granted"], 0)
        self.assertTrue(verdict["overall_arena_verdict"]["all_six_wrappers_unverified"])
        self.assertTrue(verdict["overall_arena_verdict"]["anti_self_certification_control_passed"])

        crypto = verdict["evidence_layers"]["cryptographic_security_arguments"]
        self.assertEqual(crypto["candidates_evaluated"], 6)
        self.assertEqual(crypto["arena_unverified_count"], 6)
        self.assertEqual(crypto["arena_verified_count"], 0)
        self.assertEqual(crypto["arena_conditional_pass_count"], 0)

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
            for r in c["pq_race_manifest"]["routes"]:
                for g in r["guards"]:
                    if g["family"] == "pqsb":
                        for k in g["evidence"]:
                            g["evidence"][k] = "checked"
        verdict = ev.evaluate_bundle(forged, self.manifest)
        # Arena MUST still refuse every single forged self-certification!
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

    def test_tampered_classical_bound_rejected(self) -> None:
        mutated = deepcopy(self.bundle)
        mutated["evidence_layers"]["cryptographic_qualification_cases"]["cases"][0]["classical_vs_quantum_bounds"][
            "target_profile_T56"
        ]["classical_per_query_bound"]["ordinary_bits"] = 128.0
        with self.assertRaisesRegex(ValueError, "classical bound arithmetic mismatch"):
            ev.evaluate_bundle(mutated, self.manifest)

    def test_all_six_reproducible_negative_results_recorded(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        negs = verdict["reproducible_negative_results"]
        self.assertEqual(len(negs), 6)
        self.assertTrue(all(n["reproduced"] for n in negs))

    def test_layer_separation_and_measurements(self) -> None:
        verdict = ev.evaluate_bundle(self.bundle, self.manifest)
        layers = verdict["evidence_layers"]
        self.assertFalse(layers["model_evidence"]["grants_security_certificate"])
        self.assertFalse(layers["lean_theorem_evidence"]["grants_security_certificate"])
        self.assertFalse(layers["native_consensus_observations"]["grants_security_certificate"])
        self.assertTrue(layers["lean_theorem_evidence"]["sorry_free_and_axiom_clean"])
        self.assertEqual(layers["native_consensus_observations"]["model_vs_core_consensus_disagreements"], 4)
        self.assertEqual(layers["native_consensus_observations"]["policy_vs_consensus_disagreements"], 1)
        self.assertTrue(verdict["arena_measurements"]["policy_conformance"]["synthetic_diverted_rejected_with_nonzero_diversion"])
        self.assertTrue(verdict["arena_measurements"]["legitimate_settlement_completion"]["censored_honest_control_separated_from_custody_safety"])
        self.assertGreater(verdict["arena_measurements"]["fee_overhead"]["espressovm_n74_vs_vanilla_honest_ratio"], 8.0)
        self.assertGreater(verdict["arena_measurements"]["fee_overhead"]["espressovm_n74_vs_softfork_honest_ratio"], 6.0)


if __name__ == "__main__":
    unittest.main()
