"""Offline consumer audit tests for the WHIR-GPU-ZOO-01 versioned public proof corpus."""

from __future__ import annotations

import copy
import json
import os
import unittest
from pathlib import Path

from verifier_zoo import zoo
from verifier_zoo.fresh_corpus import consumer

MANIFEST_PATH = zoo.ROOT / "evidence" / "whir_gpu_zoo_01_corpus_manifest.json"


class FreshCorpusConsumerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        cls.catalog = zoo.load_catalog()

    def test_archived_manifest_audits_cleanly_without_gpu_prover(self):
        summary = consumer.audit_corpus_manifest(self.manifest, catalog=self.catalog)
        self.assertTrue(summary["audit_passed"])
        self.assertEqual(summary["independent_1row_batches"], 32)
        self.assertEqual(summary["independent_8row_batches"], 4)
        self.assertEqual(summary["independent_statement_batches"], 36)
        self.assertGreaterEqual(summary["cpu_parity_control_batches"], 2)
        self.assertGreaterEqual(summary["repeated_proving_observations"], 2)
        self.assertEqual(summary["total_shz_proofs_audited"], 108)
        self.assertEqual(summary["total_shz_k1_trace_vm_v2_accepted"], 68)
        self.assertEqual(summary["experimental_micro_proofs_audited"], 5)
        self.assertFalse(summary["gpu_prover_rebuild_required"])
        self.assertEqual(summary["open_cells_closed"], 0)
        self.assertFalse(summary["production_ready"])

    def test_optional_git_bundle_disk_verification(self):
        zk_env = os.environ.get("WHIR_ZOO_ZK_SOURCE")
        if not zk_env:
            self.skipTest("WHIR_ZOO_ZK_SOURCE not set (offline manifest-only mode)")
        summary = consumer.audit_corpus_manifest(
            self.manifest,
            catalog=self.catalog,
            zk_source_dir=Path(zk_env),
        )
        self.assertTrue(summary["audit_passed"])
        self.assertGreaterEqual(summary["git_bundled_artifacts_hash_verified"], 16)

    def test_fail_closed_rejections(self):
        mutations = [
            "leaked_home_path",
            "leaked_hf_token",
            "cpu_cuda_linkage",
            "heldout_family_overlap",
            "tampered_shard_vk",
            "missing_gpu_participation",
            "failed_cold_verify",
            "micro_claims_shz",
            "duplicate_independent_journal",
            "broken_conservation",
            "invalid_catalog_target",
            "production_ready_true",
            "missing_setup_projections",
        ]
        for mut in mutations:
            with self.subTest(mutation=mut):
                m = copy.deepcopy(self.manifest)
                if mut == "leaked_home_path":
                    m["provenance"]["leaked_note"] = "/home/tester/secret/path"
                elif mut == "leaked_hf_token":
                    m["provenance"]["leaked_note"] = "hf_" + ("A" * 34)
                elif mut == "cpu_cuda_linkage":
                    m["provenance"]["binaries_and_lockfiles_sha256"]["cpu_verifier_cuda_linkage_detected"] = True
                elif mut == "heldout_family_overlap":
                    m["semantic_splits"]["held_out_families"].append(m["semantic_splits"]["calibration_families"][0])
                elif mut == "tampered_shard_vk":
                    m["verifying_keys"]["shz_shard_k1_gc1"]["vk_sha256"] = "0" * 64
                elif mut == "missing_gpu_participation":
                    gpu_p = next(p for p in m["shz_proofs"] if p["actual_proving_backend"] == "gpu")
                    gpu_p["resource_measurements"]["gpu_dft_calls"] = 0
                elif mut == "failed_cold_verify":
                    m["shz_proofs"][0]["cold_verification"]["verified"] = False
                elif mut == "micro_claims_shz":
                    m["experimental_micro_profile"]["shz_settlement_relation"] = True
                elif mut == "duplicate_independent_journal":
                    indep = [b for b in m["shz_batches"] if b["observation_kind"] == "independent_statement" and b["actual_proving_backend"] == "gpu"]
                    indep[1]["journal_sha256_hex"] = indep[0]["journal_sha256_hex"]
                elif mut == "broken_conservation":
                    m["shz_batches"][0]["final_totals"][2] += 1
                elif mut == "invalid_catalog_target":
                    k1 = next(p for p in m["shz_proofs"] if p["artifact_kind"] == "row_shard_k1")
                    k1["applicable_verifier_zoo_targets"].append("whir.v2.nonexistent.target")
                elif mut == "production_ready_true":
                    m["exclusions_and_privacy"]["production_ready"] = True
                elif mut == "missing_setup_projections":
                    del m["trace_vm_v2_and_garbling_summary"]["total_setup_projections_separate"]
                with self.assertRaises(zoo.ZooError):
                    consumer.audit_corpus_manifest(m, catalog=self.catalog)


if __name__ == "__main__":
    unittest.main()
