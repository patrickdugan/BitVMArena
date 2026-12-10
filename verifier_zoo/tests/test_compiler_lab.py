"""Unit & fail-closed audit tests for the WHIR-GPU-ZOO-02 BitVMArena compiler laboratory."""

from __future__ import annotations

import copy
import io
import json
import unittest
from contextlib import redirect_stdout

from verifier_zoo import zoo
from verifier_zoo.compiler_lab import cli, economics

REGISTRY_PATH = zoo.ROOT / "evidence" / "whir_gpu_zoo_02_variant_registry.json"
PARETO_PATH = zoo.ROOT / "evidence" / "whir_gpu_zoo_02_pareto_frontier.json"
REGTEST_PATH = zoo.ROOT / "evidence" / "whir_gpu_zoo_02_regtest_dispute.json"


class CompilerLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
        cls.pareto = json.loads(PARETO_PATH.read_text(encoding="utf-8"))
        cls.regtest = json.loads(REGTEST_PATH.read_text(encoding="utf-8"))

    def test_archived_zoo02_registry_and_pareto_audit_cleanly(self):
        summary = economics.audit_zoo02_artifacts(self.registry, self.pareto)
        self.assertTrue(summary["audit_passed"])
        self.assertGreaterEqual(summary["variants_audited"], 9)
        self.assertFalse(summary["production_ready"])
        self.assertFalse(summary["funded_verdict_binding"])
        self.assertTrue(summary["thresholds_met_stock"]["10x"])
        self.assertFalse(summary["thresholds_met_stock"]["100x"])
        self.assertFalse(summary["thresholds_met_stock"]["1000x"])

    def test_regtest_dispute_receipt_verified_on_stock_core(self):
        self.assertEqual(self.regtest["schema"], "whir-gpu-zoo-02/stock-bitcoin-core-regtest-dispute/v1")
        self.assertTrue(self.regtest["stock_consensus_only"])
        self.assertEqual(self.regtest["hypothetical_opcodes_used"], [])
        self.assertFalse(self.regtest["production_ready"])
        self.assertFalse(self.regtest["funded_verdict_binding"])
        neg = self.regtest["negative_consensus_controls"]
        self.assertTrue(neg["premature_csv_payout_rejected"])
        self.assertTrue(neg["wrong_reject_preimage_rejected"])
        self.assertGreater(self.regtest["scenarios"]["honest_settlement"]["total_weight_units"], 0)
        self.assertGreater(self.regtest["scenarios"]["fraud_dispute_reject_label_slash"]["total_weight_units"], 0)

    def test_fail_closed_rejections_on_tampered_lab_artifacts(self):
        mutations = [
            "production_ready_true",
            "funded_verdict_true",
            "open_cells_nonzero",
            "leaked_home_path",
            "conditional_mislabeled_as_extrapolated",
            "pareto_frontier_drift",
            "half_gates_cross_settlement_reuse_inflated",
            "micro_merged_into_shz",
            "missing_10000_settlement_scale",
        ]
        for mut in mutations:
            with self.subTest(mutation=mut):
                reg = copy.deepcopy(self.registry)
                par = copy.deepcopy(self.pareto)
                if mut == "production_ready_true":
                    reg["production_ready"] = True
                elif mut == "funded_verdict_true":
                    par["funded_verdict_binding"] = True
                elif mut == "open_cells_nonzero":
                    reg["open_zoo_cells_closed"] = 1
                elif mut == "leaked_home_path":
                    reg["variants"][0]["notes"] = "/home/alice/secret"
                elif mut == "conditional_mislabeled_as_extrapolated":
                    cond = next(v for v in reg["variants"] if v["requires_bitcoin_consensus_extension"])
                    cond["evidence_class"] = "extrapolated"
                elif mut == "pareto_frontier_drift":
                    par["pareto_frontier_stock_bitcoin_no_unproven_assumptions"] = ["V0_naive_flat_1step_generic"]
                elif mut == "half_gates_cross_settlement_reuse_inflated":
                    par["f1_compression_separation"]["instance_specific_garbling_material_cross_settlement_reuse_x"] = 10.0
                elif mut == "micro_merged_into_shz":
                    par["f3_whir_internal_cost_decomposition"]["experimental_micro_kept_separate_from_shz_settlement"] = False
                elif mut == "missing_10000_settlement_scale":
                    del reg["variants"][0]["deployment_economics_by_settlement_count"]["10000"]
                with self.assertRaises(zoo.ZooError):
                    economics.audit_zoo02_artifacts(reg, par)

    def test_compiler_lab_cli_subcommands(self):
        for cmd in ("audit", "variants", "pareto"):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main([cmd])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            if cmd == "audit":
                self.assertTrue(payload["audit_passed"])
                self.assertTrue(payload["regtest_stock_consensus_only"])
            elif cmd == "variants":
                self.assertGreaterEqual(payload["variant_count"], 10)
            elif cmd == "pareto":
                self.assertFalse(payload["production_ready"])
                self.assertFalse(payload["funded_verdict_binding"])


if __name__ == "__main__":
    unittest.main()
