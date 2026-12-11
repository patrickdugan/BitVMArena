"""Offline consumer & adversarial negative-control tests for SHZ-AUCTION-01 fixture manifest."""

from __future__ import annotations

import copy
import json
import unittest

from verifier_zoo import zoo
from verifier_zoo.fresh_corpus import auction_consumer

MANIFEST_PATH = zoo.ROOT / "evidence" / "shz_auction_01_fixture_manifest.json"


class ShzAuction01ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_archived_auction_manifest_audits_cleanly_offline(self):
        summary = auction_consumer.audit_auction_manifest(self.manifest)
        self.assertTrue(summary["audit_passed"])
        self.assertGreaterEqual(summary["phase_a_sessions"], 17)
        self.assertGreaterEqual(summary["phase_b_regimes"], 5)
        self.assertGreaterEqual(summary["distinct_relations"], 4)
        self.assertGreaterEqual(summary["gpu_runs_cold_verified"], 10)
        self.assertGreaterEqual(summary["max_trades_proved_on_gpu"], 1024)
        self.assertGreaterEqual(summary["trace_vm_v2_entries_accepted"], 4)
        self.assertGreaterEqual(summary["fresh_w64_garbled_measurements"], 3)
        self.assertFalse(summary["gpu_prover_rebuild_required"])
        self.assertFalse(summary["production_ready"])
        self.assertFalse(summary["funded_verdict_binding"])

    def test_fail_closed_rejections(self):
        mutations = [
            "leaked_home_path",
            "leaked_token",
            "production_ready_true",
            "funded_verdict_true",
            "cpu_cuda_linkage",
            "experimental_claims_shz_equiv",
            "failed_cold_verify",
            "rss_over_6gib",
            "trace_vm_rejected",
            "garbled_tamper_accepted",
            "regtest_premature_not_rejected",
        ]
        for mut in mutations:
            with self.subTest(mutation=mut):
                m = copy.deepcopy(self.manifest)
                if mut == "leaked_home_path":
                    m["provenance"]["note"] = "/home/example/private"
                elif mut == "leaked_token":
                    m["provenance"]["note"] = "ghp_" + ("X" * 36)
                elif mut == "production_ready_true":
                    m["safety_and_privacy"]["production_ready"] = True
                elif mut == "funded_verdict_true":
                    m["safety_and_privacy"]["funded_verdict_binding"] = True
                elif mut == "cpu_cuda_linkage":
                    m["provenance"]["binaries_and_lockfiles_sha256"]["cpu_verifier_cuda_linkage_detected"] = True
                elif mut == "experimental_claims_shz_equiv":
                    exp = next(r for r in m["phase_c_relations"] if r["relation_id"] != "lnmarkets/sha256-transcript-accounting/v2")
                    exp["equivalent_to_shz_v2_600b_transcript"] = True
                elif mut == "failed_cold_verify":
                    m["phase_d_gpu_runs"][0]["all_proofs_pure_cpu_cold_verified"] = False
                elif mut == "rss_over_6gib":
                    m["phase_d_gpu_runs"][0]["peak_aggregate_rss_mib"] = 7000.0
                elif mut == "trace_vm_rejected":
                    m["phase_e_bitvm_audit"]["entries"][0]["trace_vm_accepted"] = False
                elif mut == "garbled_tamper_accepted":
                    g = next(e for e in m["phase_e_bitvm_audit"]["entries"] if e.get("actual_garbled_w64_leaf") is not None)
                    g["actual_garbled_w64_leaf"]["exit_tamper_verdict"] = True
                elif mut == "regtest_premature_not_rejected":
                    m["phase_e_regtest_controls"]["bitvm3_optimistic_dispute_control"]["premature_csv_payout_rejected"] = False
                with self.assertRaises(zoo.ZooError):
                    auction_consumer.audit_auction_manifest(m)


if __name__ == "__main__":
    unittest.main()
