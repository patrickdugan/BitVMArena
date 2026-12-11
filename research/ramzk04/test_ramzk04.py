import copy
import json
from pathlib import Path
import unittest

from audit import IMPORTED_RECEIPTS, audit
from boolean_costs import run_boolean_costs

HERE = Path(__file__).resolve().parent


class Ramzk04EvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.receipts = {
            name: json.loads((HERE / "upstream" / name).read_text("utf-8"))
            for name in IMPORTED_RECEIPTS
        }
        self.bool_costs = json.loads((HERE / "results" / "boolean_costs.json").read_text("utf-8"))

    def test_pinned_evidence_and_boolean_replay_pass(self):
        self.assertEqual(self.bool_costs, run_boolean_costs())
        result = audit(self.receipts, self.bool_costs)
        self.assertTrue(result["whir_payment_proof"]["full_zk_cpu_verified"])
        self.assertTrue(result["whir_payment_proof"]["spark_gpu_rtx5080_pure_cpu_verified"])
        self.assertFalse(result["bitvm_settlement_executed"])
        self.assertFalse(result["red_team_executed"])

    def test_core_claiming_zk_proof_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["summary.json"]["bitcoin_core_regtest_receipt"]["zk_proof_executed_by_core"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_vk_mismatch_between_cpu_and_gpu_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["whir_spark_gpu.json"]["vk_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_unverified_cold_cpu_gpu_proof_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["whir_cold_cpu_verify_of_gpu_proof.json"]["verified"] = False
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_failed_whir_tamper_check_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["whir_full_zk_cpu.json"]["tamper_checks"][0]["rejected"] = False
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_gpu_full_zk_overclaim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["summary.json"]["whir_payment_proofs"]["transparent_spark_gpu_rtx5080"][
            "gpu_full_zk_supported"
        ] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_zetaproofs_omitted_crt_auxiliary_bits_rejected(self):
        mut = copy.deepcopy(self.receipts)
        crt_row = next(r for r in mut["zetaproofs_payment.json"]["rows"] if r["mode"] == "crt")
        crt_row["component_counts"]["auxiliary_bit_or_proofs"] = 0
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_zetaproofs_pq_overclaim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["zetaproofs_payment.json"]["post_quantum"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_ramfri_replacing_whir_claim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["ramfri_arm.json"]["replaces_whir"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_ramfri_non_minimal_star_queries_rejected(self):
        mut = copy.deepcopy(self.receipts)
        star = next(
            t
            for t in mut["ramfri_arm.json"]["tester_redesign"]["testers"]
            if t["tester"] == "closed_star_5vertex"
        )
        star["min_queries_128bit_with_replacement"] -= 1
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_boolean_garbling_overclaim_rejected(self):
        mut_bool = copy.deepcopy(self.bool_costs)
        mut_bool["garbling_executed"] = True
        with self.assertRaises(ValueError):
            audit(self.receipts, mut_bool)


if __name__ == "__main__":
    unittest.main()
