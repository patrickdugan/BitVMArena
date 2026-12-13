"""Offline consumer & adversarial negative-control tests for SHZ-AUCTION-03 blocker-resolution manifest."""

from __future__ import annotations

import copy
import json
import unittest

from verifier_zoo import zoo
from verifier_zoo.fresh_corpus import auction03_consumer

MANIFEST_PATH = zoo.ROOT / "evidence" / "shz_auction_03_blocker_resolution_manifest.json"


class ShzAuction03ManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    def test_archived_auction03_manifest_audits_cleanly_offline(self):
        summary = auction03_consumer.audit_auction03_manifest(self.manifest)
        self.assertTrue(summary["audit_passed"])
        self.assertGreaterEqual(summary["gpu_runs_cold_verified"], 12)
        self.assertTrue(summary["in_circuit_bip340_vectors_verified"])
        self.assertEqual(summary["v5_v3_m256_vdom_pow2"], 21)
        self.assertTrue(summary["live_garbled_regtest_real_labels"])
        self.assertEqual(summary["zoo01_families_audited"], 8)
        self.assertFalse(summary["gpu_prover_rebuild_required"])
        self.assertFalse(summary["production_ready"])
        self.assertFalse(summary["full_epoch_funded_verdict_binding"])

    def test_fail_closed_rejections(self):
        mutations = [
            "leaked_home_path",
            "leaked_mnt_d_path",
            "leaked_token",
            "production_ready_true",
            "full_epoch_binding_true",
            "cpu_cuda_linkage",
            "bip340_vectors_false",
            "false_full_recursion_claim",
            "m256_vdom_exceeds_2p21",
            "broken_4x256_chain",
            "synthetic_dummy_regtest_preimages",
            "missing_regtest_neg_control",
            "claims_shz_v2_600b_equiv",
            "rss_over_6gib",
        ]
        for mut in mutations:
            with self.subTest(mutation=mut):
                m = copy.deepcopy(self.manifest)
                if mut == "leaked_home_path":
                    m["provenance"]["note"] = "/home/private/user"
                elif mut == "leaked_mnt_d_path":
                    m["provenance"]["note"] = "/mnt/d/work"
                elif mut == "leaked_token":
                    m["provenance"]["note"] = "hf_" + ("Z" * 30)
                elif mut == "production_ready_true":
                    m["safety_and_privacy"]["production_ready"] = True
                elif mut == "full_epoch_binding_true":
                    m["safety_and_privacy"]["full_epoch_funded_verdict_binding"] = True
                elif mut == "cpu_cuda_linkage":
                    m["provenance"]["binaries_and_lockfiles_sha256"]["cpu_verifier_cuda_linkage_detected"] = True
                elif mut == "bip340_vectors_false":
                    m["blocker_1_in_circuit_bip340"]["official_bip340_vectors_0_1_2_3_passed_in_r1cs"] = False
                elif mut == "false_full_recursion_claim":
                    m["blocker_2_recursion_frontier"]["full_1child_transparent_whir_fits_6gib_rss"] = True
                elif mut == "m256_vdom_exceeds_2p21":
                    m["blocker_3_batch_scaling_and_bitvm3_setup"]["v5_v3_m256_max_nnz"] = (1 << 21) + 1
                elif mut == "broken_4x256_chain":
                    m["blocker_3_batch_scaling_and_bitvm3_setup"]["epoch_1024_4x256_continuity"]["state_root_links_verified"] = 2
                elif mut == "synthetic_dummy_regtest_preimages":
                    m["blocker_4_live_garbled_regtest"]["synthetic_dummy_preimages_used"] = True
                elif mut == "missing_regtest_neg_control":
                    m["blocker_4_live_garbled_regtest"]["negative_controls"]["forged_equivocation_rejected"] = False
                elif mut == "claims_shz_v2_600b_equiv":
                    m["blocker_5_canonical_lnmjnl01_bridge"]["equivalent_to_shz_v2_600b_transcript"] = True
                elif mut == "rss_over_6gib":
                    ok_run = next(r for r in m["gpu_campaign_runs"] if r["status"] == "ok")
                    ok_run["peak_rss_mib"] = 7000
                with self.assertRaises(zoo.ZooError):
                    auction03_consumer.audit_auction03_manifest(m)


if __name__ == "__main__":
    unittest.main()
