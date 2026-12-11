"""Offline consumer & adversarial negative-control tests for SHZ-AUCTION-02 fixture manifest."""

from __future__ import annotations

import copy
import json
import unittest

from verifier_zoo import zoo
from verifier_zoo.fresh_corpus import auction02_consumer

MANIFEST_PATH = zoo.ROOT / "evidence" / "shz_auction_02_fixture_manifest.json"


class ShzAuction02ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_archived_auction02_manifest_audits_cleanly_offline(self):
        summary = auction02_consumer.audit_auction02_manifest(self.manifest)
        self.assertTrue(summary["audit_passed"])
        self.assertGreaterEqual(summary["gate_b_variants"], 5)
        self.assertGreaterEqual(summary["gpu_runs_cold_verified"], 12)
        self.assertGreaterEqual(summary["max_fills_chained_epoch_proved_on_gpu"], 8192)
        self.assertEqual(summary["sessions_replayed"], 17)
        self.assertGreaterEqual(summary["trace_vm_v2_entries_accepted"], 4)
        self.assertGreaterEqual(summary["fresh_w64_zoo03_garbled_measurements"], 3)
        self.assertTrue(summary["zoo03_macro_path_plan_binding_reconciled"])
        self.assertFalse(summary["gpu_prover_rebuild_required"])
        self.assertFalse(summary["production_ready"])
        self.assertFalse(summary["funded_verdict_binding"])

    def test_fail_closed_rejections(self):
        mutations = [
            "leaked_home_path",
            "leaked_token",
            "production_ready_true",
            "funded_verdict_true",
            "zoo03_unreconciled",
            "cpu_cuda_linkage",
            "experimental_claims_shz_equiv",
            "failed_cold_verify",
            "rss_over_6gib",
            "broken_8192_state_chain",
            "false_recursion_claim",
            "unlabeled_multi_gpu_tier",
            "garbled_tamper_accepted",
            "zoo03_mismatched_plan_not_rejected",
            "regtest_double_spend_not_rejected",
        ]
        for mut in mutations:
            with self.subTest(mutation=mut):
                m = copy.deepcopy(self.manifest)
                if mut == "leaked_home_path":
                    m["provenance"]["note"] = "/home/example/private"
                elif mut == "leaked_token":
                    m["provenance"]["note"] = "hf_" + ("X" * 30)
                elif mut == "production_ready_true":
                    m["safety_and_privacy"]["production_ready"] = True
                elif mut == "funded_verdict_true":
                    m["safety_and_privacy"]["funded_verdict_binding"] = True
                elif mut == "zoo03_unreconciled":
                    m["safety_and_privacy"]["zoo03_macro_path_plan_binding_reconciled"] = False
                elif mut == "cpu_cuda_linkage":
                    m["provenance"]["binaries_and_lockfiles_sha256"]["cpu_verifier_cuda_linkage_detected"] = True
                elif mut == "experimental_claims_shz_equiv":
                    m["gate_b_variants"][0]["equivalent_to_shz_v2_600b_transcript"] = True
                elif mut == "failed_cold_verify":
                    m["gate_cd_gpu_runs"][0]["all_shards_pure_cpu_cold_verified"] = False
                elif mut == "rss_over_6gib":
                    m["gate_cd_gpu_runs"][0]["peak_aggregate_rss_mib"] = 7000.0
                elif mut == "broken_8192_state_chain":
                    r8 = next(r for r in m["gate_cd_gpu_runs"] if int(r["total_fills"]) >= 8192)
                    r8["all_state_links_chained"] = False
                elif mut == "false_recursion_claim":
                    m["gate_d_recursive_feasibility"]["full_recursion_achieved"] = True
                elif mut == "unlabeled_multi_gpu_tier":
                    prof0 = next(iter(m["gate_e_venue_economics"]["proving_profiles"].values()))
                    prof0["gpu_tiers"]["32_gpu"]["scaling_basis"] = "measured_hardware"
                elif mut == "garbled_tamper_accepted":
                    g = next(e for e in m["gate_e_bitvm_audit"]["entries"] if e.get("actual_garbled_w64_leaf") is not None)
                    g["actual_garbled_w64_leaf"]["exit_tamper_verdict"] = True
                elif mut == "zoo03_mismatched_plan_not_rejected":
                    g = next(e for e in m["gate_e_bitvm_audit"]["entries"] if e.get("actual_garbled_w64_leaf") is not None)
                    g["actual_garbled_w64_leaf"]["zoo03_mismatched_plan_rejected"] = False
                elif mut == "regtest_double_spend_not_rejected":
                    m["gate_e_regtest_controls"]["bitvm3_optimistic_dispute_control"]["settled_utxo_double_spend_rejected"] = False
                with self.assertRaises(zoo.ZooError):
                    auction02_consumer.audit_auction02_manifest(m)


if __name__ == "__main__":
    unittest.main()
