import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from verifier_zoo import zoo


class CatalogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = zoo.load_catalog()
        cls.suites = {s["id"]: s for s in cls.c["suites"]}
        evidence = json.loads((zoo.ROOT / "upstream_evidence.json").read_text())
        assert evidence["schema"] == "bitvm-arena/verifier-zoo-upstream-evidence/v1"
        cls.evidence = {e["suite"]: e for e in evidence["results"]}

    def test_inventory_and_open_plan(self):
        self.assertEqual(len(self.c["targets"]),47)
        self.assertEqual(len(self.suites),11)
        plan=zoo.plan(self.c)
        self.assertEqual(plan["cell_count"],282)
        self.assertEqual(len({(x["target"],x["axis"]) for x in plan["cells"]}),282)
        self.assertTrue(all(x["status"]=="open" for x in plan["cells"]))

    def test_invalid_catalogs(self):
        for change in ("pin","duplicate","unknown_suite","env","opcode"):
            with self.subTest(change=change):
                c=copy.deepcopy(self.c)
                if change=="pin":
                    c["source"]["commit"]="0"*40
                elif change=="duplicate":
                    c["targets"].append(c["targets"][0])
                elif change=="unknown_suite":
                    c["targets"][0]["suites"]=["unknown"]
                elif change=="env":
                    c["suites"][0]["env"]={"ARBITRARY":"0"}
                else:
                    next(x for x in c["targets"] if "opcode" in x)["opcode"]=99
                with self.assertRaises(zoo.ZooError):
                    zoo.validate_catalog(c)

    def test_all_upstream_receipts_audit(self):
        self.assertEqual(set(self.evidence),set(self.suites))
        for sid,e in self.evidence.items():
            with self.subTest(suite=sid):
                self.assertEqual(e["evidence_level"],"upstream_log_derived_public_fixture")
                self.assertEqual(e["run_id"],self.suites[sid]["upstream_run"])
                result=zoo.audit_receipt(self.suites[sid],e["receipt"])
                self.assertIsInstance(result,dict)

    def test_key_metrics_and_negative_result(self):
        def summary(sid):
            return zoo.audit_receipt(self.suites[sid],self.evidence[sid]["receipt"])
        self.assertEqual((summary("set-constant-local")["positive"],summary("set-constant-local")["negative"]),(8,56))
        self.assertEqual((summary("proof-read-local")["positive"],summary("proof-read-local")["negative"]),(30,44))
        self.assertEqual(summary("proof-read-local")["candidate_nonfree"],1209706)
        self.assertEqual(summary("constant-macro-0")["candidate_ciphertext_bytes"],52312944)
        self.assertTrue(summary("constant-macro-32")["unchanged_control"])
        self.assertFalse(summary("rom-constant-0")["advancement"])

    def test_self_consistent_wrong_verdict_rejected(self):
        r=copy.deepcopy(self.evidence["proof-read-local"]["receipt"])
        rows=r["rows"][0]["controls"]
        # Swapping a positive and negative self-reported verdict preserves counts
        # and internal agreement, yet must violate the fixed external expectation.
        for name in ("honest","proof_root"):
            x=next(x for x in rows if x["variant"]==name)
            for k in ("expected","native","baseline","candidate"):
                x[k]=not x[k]
        with self.assertRaises(zoo.ZooError):
            zoo.audit_receipt(self.suites["proof-read-local"],r)

    def test_invalid_garbling_and_duplicate_control_rejected(self):
        r=copy.deepcopy(self.evidence["constant-macro-0"]["receipt"])
        r["garblings"][0]["verified_full_ciphertext"]=False
        with self.assertRaises(zoo.ZooError):
            zoo.audit_receipt(self.suites["constant-macro-0"],r)
        r=copy.deepcopy(self.evidence["rom-constant-0"]["receipt"])
        r["arms"][0]["negative_controls"][0]=r["arms"][0]["negative_controls"][1]
        with self.assertRaises(zoo.ZooError):
            zoo.audit_receipt(self.suites["rom-constant-0"],r)

    def test_local_ledger_identity_and_cost_cannot_be_swapped(self):
        sid="operation-ledger-32"
        base=self.evidence[sid]["receipt"]
        r=copy.deepcopy(base)
        r["local"][0]["pc"] ^= 1
        with self.assertRaisesRegex(zoo.ZooError,"opcode/PC"):
            zoo.audit_receipt(self.suites[sid],r)
        r=copy.deepcopy(base)
        r["local"][0]["nonfree"] += 1
        r["local"][1]["nonfree"] -= 1
        for row in r["local"]:
            row["estimated_bytes"]=16*row["nonfree"]
        with self.assertRaisesRegex(zoo.ZooError,"cost drift"):
            zoo.audit_receipt(self.suites[sid],r)

    def test_missing_duplicate_and_malformed_receipt_rejected(self):
        marker="TRACE08A_RECEIPT"
        for log in ("",marker+" {}",marker+" {}\n"+marker+" {}",marker+" []",marker+" x"):
            if log==marker+" {}":
                self.assertEqual(zoo.extract_receipt(log,marker),{})
            else:
                with self.assertRaises(zoo.ZooError):
                    zoo.extract_receipt(log,marker)

    def test_refuse_wrong_head_dirty_source(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)
            with patch.object(zoo,"checked_git",return_value="0"*40):
                with self.assertRaisesRegex(zoo.ZooError,"wrong HEAD"):
                    zoo.verify_source(self.c,path)
            with patch.object(zoo,"checked_git",side_effect=[zoo.PIN," M Cargo.lock"]):
                with self.assertRaisesRegex(zoo.ZooError,"dirty"):
                    zoo.verify_source(self.c,path)

    def test_failed_runner_retains_failure_and_never_promotes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            source=root/"source"
            source.mkdir()
            out=root/"report.json"
            with patch.object(zoo,"verify_source",return_value=source), \
                    patch.object(zoo,"run_suite",side_effect=zoo.ZooError("fixture failed")):
                r=zoo.replay(self.c,source,out,["proof-read-local"],False)
            self.assertFalse(r["all_passed"])
            self.assertFalse(r["production_ready"])
            self.assertFalse(r["funded_verdict_binding"])
            self.assertEqual(r["results"][0]["evidence_level"],"arena_replay_failure")
            self.assertEqual(json.loads(out.read_text()),r)

    def test_output_inside_source_and_overwrite_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            source=Path(d)/"source"
            source.mkdir()
            with self.assertRaisesRegex(zoo.ZooError,"outside"):
                zoo.replay(self.c,source,source/"report.json",["proof-read-local"],False)
            out=Path(d)/"report.json"
            out.write_text("previous")
            with self.assertRaisesRegex(zoo.ZooError,"fresh"):
                zoo.replay(self.c,source,out,["proof-read-local"],False)


if __name__=="__main__":
    unittest.main()
