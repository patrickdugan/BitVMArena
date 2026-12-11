import copy
import json
from pathlib import Path
import unittest

from audit import audit

HERE = Path(__file__).resolve().parent


class EvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.ramfri = json.loads((HERE / "upstream/ramfri_soundness.json").read_text())
        self.private = json.loads((HERE / "upstream/private_matrix.json").read_text())

    def test_pinned_native_evidence_passes(self):
        result = audit(self.ramfri, self.private)
        self.assertEqual(result["private_matrix"]["honest_native_executions"], 6)
        self.assertFalse(result["bitvm_script_executed"])

    def test_security_scope_escalations_rejected(self):
        for flag in ("post_quantum", "fiat_shamir", "malicious_verifier_zero_knowledge_proved"):
            with self.subTest(flag=flag):
                changed = copy.deepcopy(self.private)
                changed[flag] = True
                with self.assertRaises(ValueError):
                    audit(self.ramfri, changed)

    def test_missing_native_execution_rejected(self):
        self.private["rows"].pop()
        with self.assertRaises(ValueError):
            audit(self.ramfri, self.private)

    def test_omitted_private_range_cost_rejected(self):
        row = next(r for r in self.private["rows"] if r["mode"] == "crt")
        row["component_counts"]["auxiliary_bit_or_proofs"] = 0
        with self.assertRaises(ValueError):
            audit(self.ramfri, self.private)

    def test_too_few_query_rounds_rejected(self):
        self.ramfri["query_and_authentication"]["iid_queries_needed"] -= 1
        with self.assertRaises(ValueError):
            audit(self.ramfri, self.private)

    def test_local_theorem_upgrade_rejected(self):
        self.ramfri["security_scope"]["asymptotic_locally_testable_family_proved"] = True
        with self.assertRaises(ValueError):
            audit(self.ramfri, self.private)

    def test_failed_honest_execution_rejected(self):
        self.private["rows"][0]["accepted"] = False
        with self.assertRaises(ValueError):
            audit(self.ramfri, self.private)

    def test_changed_arithmetic_error_rejected(self):
        for mode in ("field", "crt"):
            changed = copy.deepcopy(self.private)
            row = next(r for r in changed["rows"] if r["mode"] == mode)
            row["algebraic_error"]["denominator"] = str(2**200)
            with self.assertRaises(ValueError):
                audit(self.ramfri, changed)

    def test_unmatched_input_comparison_rejected(self):
        for key, value in (("input_commitment_digest", "0" * 64), ("integer_residual_bound", 1)):
            changed = copy.deepcopy(self.private)
            changed["rows"][0][key] = value
            with self.assertRaises(ValueError):
                audit(self.ramfri, changed)

    def test_zeroed_native_operation_counters_rejected(self):
        self.private["rows"][0]["verifier_native_calls"] = {"anything": 0}
        with self.assertRaises(ValueError):
            audit(self.ramfri, self.private)

    def test_failed_adversarial_control_rejected(self):
        self.private["adversarial_checks"]["false_C_rejected_crt"] = False
        with self.assertRaises(ValueError):
            audit(self.ramfri, self.private)


if __name__ == "__main__":
    unittest.main()
