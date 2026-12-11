import copy
import json
from pathlib import Path
import unittest

from audit import IMPORTED_RECEIPTS, audit
from boolean_costs import run_boolean_costs

HERE = Path(__file__).resolve().parent


class Ramzk05EvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.receipts = {
            name: json.loads((HERE / "upstream" / name).read_text("utf-8"))
            for name in IMPORTED_RECEIPTS
        }
        self.bool_costs = json.loads((HERE / "results" / "boolean_costs.json").read_text("utf-8"))

    def test_pinned_evidence_and_boolean_replay_pass(self):
        self.assertEqual(self.bool_costs, run_boolean_costs())
        result = audit(self.receipts, self.bool_costs)
        self.assertTrue(result["batched_whir_payments"]["primary_success_criterion_met"])
        self.assertFalse(result["batched_whir_payments"]["zk_proof_executed_by_core"])
        self.assertFalse(result["batched_whir_payments"]["recursive_aggregation_supported_by_existing_backend"])
        self.assertTrue(result["gpu_full_zk_investigation"]["hybrid_pcs_gpu_hiding_supported"])
        self.assertFalse(result["gpu_full_zk_investigation"]["end_to_end_spartan_full_zk_gpu_supported_zero_fork"])
        self.assertEqual(result["zetaproofs_koalabear"]["full_crossover_dimension"], 32)
        self.assertFalse(result["ramfri_research_arm"]["replaces_whir"])
        self.assertEqual(result["boolean_kernels_evaluated"], 14)
        self.assertFalse(result["bitvm_settlement_executed"])
        self.assertFalse(result["red_team_executed"])

    def test_core_claiming_zk_proof_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["summary.json"]["bitcoin_core_regtest_workload"]["zk_proof_executed_by_core"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_recursive_aggregation_overclaim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["summary.json"]["batched_whir_payments"]["recursive_aggregation_supported_by_existing_backend"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_cold_cpu_gpu_vk_mismatch_rejected(self):
        mut = copy.deepcopy(self.receipts)
        first_key = next(iter(mut["summary.json"]["batched_whir_payments"]["cold_pure_cpu_gpu_verifications"]))
        mut["summary.json"]["batched_whir_payments"]["cold_pure_cpu_gpu_verifications"][first_key]["vk_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_cold_cpu_gpu_unverified_rejected(self):
        mut = copy.deepcopy(self.receipts)
        first_key = next(iter(mut["summary.json"]["batched_whir_payments"]["cold_pure_cpu_gpu_verifications"]))
        mut["summary.json"]["batched_whir_payments"]["cold_pure_cpu_gpu_verifications"][first_key]["verified"] = False
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_end_to_end_gpu_full_zk_overclaim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["gpu_hiding_probe.json"]["end_to_end_spartan_full_zk_gpu_supported_zero_fork"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_gpu_hiding_commitment_divergence_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["gpu_hiding_probe.json"]["rows"][0]["commitment_bit_exact_with_cpu_same_seed"] = False
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_zeta_coupled_to_payment_circuit_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["summary.json"]["zetaproofs_koalabear"]["separate_from_payment_circuit"] = False
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_zeta_field_wrap_violation_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["summary.json"]["zetaproofs_koalabear"]["rows"][0]["max_equation_abs_bound"] = 2_000_000_000
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_zeta_insufficient_crt_soundness_rejected(self):
        mut = copy.deepcopy(self.receipts)
        crt_row = next(r for r in mut["summary.json"]["zetaproofs_koalabear"]["rows"] if r["mode"] == "crt")
        crt_row["algebraic_soundness_bits"] = 100.0
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_ramfri_replacing_whir_overclaim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["ramfri_study.json"]["replaces_whir"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_ramfri_sublinear_opening_overclaim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["ramfri_study.json"]["larger_graphs_and_local_codes"]["instances"][0]["testers"][0][
            "sublinear_opening_achieved"
        ] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_boolean_garbling_overclaim_rejected(self):
        mut_bool = copy.deepcopy(self.bool_costs)
        mut_bool["garbling_executed"] = True
        with self.assertRaises(ValueError):
            audit(self.receipts, mut_bool)

    def test_boolean_bitvm_settlement_overclaim_rejected(self):
        mut_bool = copy.deepcopy(self.bool_costs)
        mut_bool["bitcoin_script_dispute_executed"] = True
        with self.assertRaises(ValueError):
            audit(self.receipts, mut_bool)


if __name__ == "__main__":
    unittest.main()
