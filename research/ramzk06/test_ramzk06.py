import copy
import json
from pathlib import Path
import unittest

from audit import IMPORTED_RECEIPTS, audit
from boolean_costs import evaluate_all

HERE = Path(__file__).resolve().parent


class Ramzk06EvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.receipts = {
            name: json.loads((HERE / "upstream" / name).read_text("utf-8"))
            for name in IMPORTED_RECEIPTS
        }
        self.bool_costs = json.loads((HERE / "results" / "boolean_costs.json").read_text("utf-8"))

    def test_pinned_evidence_and_boolean_replay_pass(self):
        self.assertEqual(self.bool_costs, evaluate_all())
        res = audit(self.receipts, self.bool_costs)
        self.assertTrue(res["objective_a_memory_targets_all_proved_live"])
        self.assertGreaterEqual(res["objective_b_end_to_end_gpu_full_zk_count"], 1)
        self.assertEqual(res["objective_c_128bit_classical_profiles_verified"], 6)
        self.assertEqual(res["objective_c_quantum_bht_bits_separate"], 123.95)
        self.assertEqual(res["objective_d_clearing_crossover"]["field_crossover_dim"], 16)
        self.assertEqual(res["objective_d_clearing_crossover"]["crt_crossover_dim"], 64)
        self.assertEqual(res["boolean_kernels_evaluated"], 10)
        self.assertFalse(res["garbling_executed"])
        self.assertFalse(res["bitvm_settlement_executed"])
        self.assertFalse(res["red_team_executed"])

    def test_scope_settlement_overclaim_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["scope_exclusions"]["settlement_execution_executed"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_root_crate_modified_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["scope_exclusions"]["default_root_rust_crate_modified"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_a_accounting_only_target_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["memory_profile"]["multi_block_b32_compact_staged_cpu"]["accounting_only"] = True
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_a_cold_verify_proof_bytes_mismatch_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["cold_verify"]["zeta_n128_crt_cpu"]["proof_bytes"] += 1
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_a_non_upstream_verifier_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["cold_verify"]["same_block_b32_cpu"]["upstream_crate"] = "forked-local"
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_b_gpu_zero_mmcs_commits_rejected(self):
        mut = copy.deepcopy(self.receipts)
        gz = mut["benchmark_summary.json"]["gpu_full_zk"]
        k = next(k for k, v in gz.items() if v.get("proof_run", {}).get("mode") == "full_zk_gpu_staged")
        gz[k]["proof_run"]["gpu_mmcs_commits"] = 0
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_b_gpu_missing_witness_hiding_rejected(self):
        mut = copy.deepcopy(self.receipts)
        gz = mut["benchmark_summary.json"]["gpu_full_zk"]
        k = next(k for k, v in gz.items() if v.get("proof_run", {}).get("mode") == "full_zk_gpu_staged")
        gz[k]["proof_run"]["witness_hiding"] = False
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_b_gpu_missing_cold_verify_rejected(self):
        mut = copy.deepcopy(self.receipts)
        gz = mut["benchmark_summary.json"]["gpu_full_zk"]
        k = next(k for k, v in gz.items() if v.get("proof_run", {}).get("mode") == "full_zk_gpu_staged")
        del mut["benchmark_summary.json"]["cold_verify"][k]
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_c_128bit_on_8elem_digest_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["security_128"]["payment_b1_128bit_johnson"]["engine_digest_elems"] = 8
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_c_quantum_conflation_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["security_128"]["payment_b1_128bit_johnson"]["quantum_bht_collision_bits"] = 128.0
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_d_clearing_wrap_violation_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["batch_clearing"]["clearing_n64_crt_full_zk_cpu_staged"]["max_equation_abs_bound"] = 2_000_000_000
        with self.assertRaises(ValueError):
            audit(mut, self.bool_costs)

    def test_objective_d_clearing_commitment_mismatch_rejected(self):
        mut = copy.deepcopy(self.receipts)
        mut["benchmark_summary.json"]["batch_clearing"]["clearing_n64_crt_full_zk_cpu_staged"]["com_e_hex"] = "0" * 64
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
