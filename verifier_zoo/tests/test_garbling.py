import copy
import unittest

from verifier_zoo import zoo
from verifier_zoo.fresh_fixtures import panel as fixtures
from verifier_zoo.garbling import panel


class GarblingAuditTests(unittest.TestCase):
    def sample(self):
        # Synthetic receipt only: no ciphertext generation or evaluation here.
        rows = []
        counter = 0
        for prior in panel.archived_rows():
            row = {k: prior[k] for k in panel.IDENTITY}
            row["arms"] = []
            for old in prior["arms"]:
                count = old["nonfree"] - 1
                arm = {"mode": old["mode"], "nonfree": old["nonfree"],
                       "estimated_bytes": 16 * old["nonfree"], "controls": []}
                for name, verdict in (("honest", True), ("successor_step", False)):
                    counter += 1
                    arm["controls"].append({
                        "name": name, "expected": verdict, "native": verdict,
                        "plain_verdict": verdict, "verdict": verdict,
                        "verified_full_ciphertext": True, "actual_output_commitment_match": True,
                        "same_process_fixture": True, "ciphertext_count": count,
                        "ciphertext_bytes": 16 * count, "ciphertext_sha256": f"{counter:064x}",
                        "ciphertext_merkle_root": f"{counter+100:064x}",
                        "garble_seconds": 1.0, "evaluate_seconds": 2.0, "seconds": 4.0,
                    })
                row["arms"].append(arm)
            rows.append(row)
        return {"schema": "bitvm-arena/zoo-garbling01-native/v1", "fixture": panel.FIXTURE,
                "program_id": fixtures.PROGRAM, "code_root": fixtures.CODE_ROOT,
                "vk_sha256": fixtures.VK, **fixtures.PINS[panel.FIXTURE],
                "reference_accepted": True, "actual_ciphertext_measured": True,
                "new_proof_roots": False, "production_relation_changed": False,
                "funded_verdict_binding": False, "rows": rows}

    def test_inventory_and_actual_vs_estimated(self):
        s = panel.audit(self.sample())
        self.assertEqual((s["sites"], s["arms"], s["fresh_garblings"]), (20, 35, 70))
        self.assertEqual((s["positive_checks"], s["negative_checks"]), (35, 35))
        self.assertEqual(s["total_estimated_bytes"] - s["total_serialized_bytes"], 70 * 16)

    def test_reject_site_and_count_drift(self):
        r = self.sample()
        r["rows"][0]["pc"] += 1
        with self.assertRaisesRegex(zoo.ZooError, "site identity"):
            panel.audit(r)
        r = self.sample()
        r["rows"][0]["arms"][0]["nonfree"] += 1
        with self.assertRaisesRegex(zoo.ZooError, "plain count drift"):
            panel.audit(r)

    def test_reject_missing_arm_and_duplicate_site(self):
        r = self.sample()
        next(row for row in r["rows"] if row["kind"] == 5)["arms"].pop()
        with self.assertRaisesRegex(zoo.ZooError, "arm inventory"):
            panel.audit(r)
        r = self.sample()
        r["rows"][0] = copy.deepcopy(r["rows"][1])
        with self.assertRaisesRegex(zoo.ZooError, "site identity"):
            panel.audit(r)

    def test_reject_verdict_and_commitment_drift(self):
        for field in ("verified_full_ciphertext", "actual_output_commitment_match", "same_process_fixture"):
            r = self.sample()
            r["rows"][0]["arms"][0]["controls"][0][field] = False
            with self.subTest(field=field), self.assertRaisesRegex(zoo.ZooError, "readback"):
                panel.audit(r)
        r = self.sample()
        c = r["rows"][0]["arms"][0]["controls"][1]
        c.update(expected=True, native=True, plain_verdict=True, verdict=True)
        with self.assertRaisesRegex(zoo.ZooError, "verdict parity"):
            panel.audit(r)

    def test_reject_duplicate_digest_and_wrong_bytes(self):
        r = self.sample()
        c = r["rows"][0]["arms"][0]["controls"]
        c[1]["ciphertext_sha256"] = c[0]["ciphertext_sha256"]
        with self.assertRaisesRegex(zoo.ZooError, "repeated ciphertext"):
            panel.audit(r)
        r = self.sample()
        for c in r["rows"][0]["arms"][0]["controls"]:
            c["ciphertext_bytes"] += 16
        with self.assertRaisesRegex(zoo.ZooError, "serialized size"):
            panel.audit(r)
        r = self.sample()
        r["rows"][0]["arms"][0]["controls"][1]["ciphertext_bytes"] += 16
        with self.assertRaisesRegex(zoo.ZooError, "count invariance"):
            panel.audit(r)

    def test_reject_scope_and_nonfinite_time(self):
        r = self.sample()
        r["new_proof_roots"] = True
        with self.assertRaisesRegex(zoo.ZooError, "scope flags"):
            panel.audit(r)
        r = self.sample()
        r["rows"][0]["arms"][0]["controls"][0]["seconds"] = float("nan")
        with self.assertRaisesRegex(zoo.ZooError, "timing field"):
            panel.audit(r)


if __name__ == "__main__":
    unittest.main()
