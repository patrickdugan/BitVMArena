import copy
import unittest
from verifier_zoo import matrix, zoo


class MatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog=zoo.load_catalog()
        cls.samples={r["suite"]:r for r in matrix.upstream_samples(cls.catalog)}
        cls.suites={r["id"]:r for r in cls.catalog["suites"]}

    def receipt(self, sid):
        return {"schema":"bitvm-arena/verifier-zoo-replay/v1",
                "source_revision":zoo.PIN,"catalog_sha256":zoo.sha256_file(zoo.ROOT/"catalog.json"),
                "production_ready":False,"funded_verdict_binding":False,"all_passed":True,
                "results":[{"suite":sid,"status":"passed","evidence_level":"arena_replayed_public_fixture",
                            "source_revision":zoo.PIN,"binary_sha256":"1"*64,
                            "cargo_lock_sha256":"2"*64,"test_output_sha256":"3"*64,
                            "production_ready":False,"funded_verdict_binding":False,
                            "test_filter":self.suites[sid]["filter"],"fixture_env":self.suites[sid]["env"],
                            "summary":copy.deepcopy(self.samples[sid]["summary"])}]}

    def test_scoped_coverage_stays_open(self):
        data=matrix.coverage(self.catalog)
        self.assertEqual(data["open_cells"],282)
        self.assertEqual(data["cells_with_upstream_samples"],38)
        self.assertEqual(data["cells_without_samples"],244)
        self.assertEqual(data["cells_with_replay_receipt_content_checked"],0)
        self.assertTrue(all(c["status"]=="open" for c in data["cells"]))
        cells={(c["target"],c["axis"]):c for c in data["cells"]}
        self.assertFalse(cells[("whir.v2.candidate.set-const-u0","fresh_garbling_parity")]["samples"])
        self.assertFalse(cells[("whir.v2.candidate.proof-read-word","fresh_garbling_parity")]["samples"])
        self.assertFalse(cells[("whir.v2.generic.mem-load","semantic_negative")]["samples"])

    def test_local_ledger_mapping_does_not_inherit_macro_negatives(self):
        data=matrix.coverage(self.catalog,[self.receipt("operation-ledger-32")])
        cells={(c["target"],c["axis"]):c for c in data["cells"]}
        self.assertEqual(data["cells_with_replay_receipt_content_checked"],14)
        for name in ("branch","proof-read-word","assert-u-eq-mem","r-alu"):
            target=f"whir.v2.pinned.{name}"
            for axis in ("honest_reference_parity","cost_and_resource"):
                self.assertTrue(any(s["level"]=="arena_replay_receipt_content_checked"
                                    for s in cells[(target,axis)]["samples"]))
            self.assertFalse(cells[(target,"semantic_negative")]["samples"])
            self.assertFalse(cells[(target,"fresh_garbling_parity")]["samples"])

    def test_archived_replay01_remains_readable(self):
        import json
        evidence=json.loads((zoo.ROOT/"evidence/replay01_hosted.json").read_text())
        data=matrix.coverage(self.catalog,[evidence["receipt"]])
        self.assertEqual(data["cells_with_replay_receipt_content_checked"],19)
        self.assertEqual(data["open_cells"],282)
        self.assertEqual(data["replay_failures"],[])

    def archived(self, name):
        import json
        return json.loads((zoo.ROOT/"evidence"/name).read_text())["receipt"]

    def test_combined_panel_maps_only_exercised_arms(self):
        replays=[self.archived("replay01_hosted.json"),self.archived("replay02_hosted.json")]
        data=matrix.coverage(self.catalog,replays,[self.archived("fixtures01_hosted.json")])
        self.assertEqual(data["cells_with_replay_receipt_content_checked"],38)
        self.assertEqual(data["cells_with_panel_receipt_content_checked"],144)
        self.assertEqual(data["cells_with_arena_receipt_content_checked"],170)
        self.assertEqual(data["cells_without_samples"],112)
        self.assertEqual(data["open_cells"],282)
        cells={(c["target"],c["axis"]):c for c in data["cells"]}
        for kind in ("generic","pinned"):
            for target in (r for r in self.catalog["targets"] if r["id"].startswith(f"whir.v2.{kind}.")):
                for axis in ("honest_reference_parity","semantic_negative","authenticated_context","cost_and_resource"):
                    self.assertTrue(any(s["level"]=="arena_panel_receipt_content_checked"
                                        for s in cells[(target["id"],axis)]["samples"]))
                self.assertFalse(cells[(target["id"],"canonical_encoding_bounds")]["samples"])
                self.assertFalse(cells[(target["id"],"fresh_garbling_parity")]["samples"])
        self.assertFalse(any(s["level"]=="arena_panel_receipt_content_checked"
                             for c in data["cells"] if ".candidate." in c["target"] or ".macro." in c["target"]
                             for s in c["samples"]))

    def test_panel_scope_and_identity_regressions(self):
        base=self.archived("fixtures01_hosted.json")
        for key,value in (("overlay_sha256","0"*64),("source_revision","0"*40),
                          ("new_proof_roots",True),("source_clean_after",False)):
            r=copy.deepcopy(base)
            r[key]=value
            with self.subTest(key=key),self.assertRaises(zoo.ZooError):
                matrix.panel_samples(self.catalog,r)
        r=copy.deepcopy(base)
        r["results"][0]["summary"]["positive_arm_checks"]+=1
        with self.assertRaisesRegex(zoo.ZooError,"summary drift"):
            matrix.panel_samples(self.catalog,r)
        r=copy.deepcopy(base)
        r["results"].reverse()
        with self.assertRaisesRegex(zoo.ZooError,"fixture inventory"):
            matrix.panel_samples(self.catalog,r)

    def test_combined_garbling_coverage_and_scope(self):
        replays=[self.archived("replay01_hosted.json"),self.archived("replay02_hosted.json")]
        data=matrix.coverage(self.catalog,replays,[self.archived("fixtures01_hosted.json")],
                             [self.archived("garbling01_hosted.json")])
        self.assertEqual(data["cells_with_replay_receipt_content_checked"],38)
        self.assertEqual(data["cells_with_panel_receipt_content_checked"],144)
        self.assertEqual(data["cells_with_garbling_receipt_content_checked"],72)
        self.assertEqual(data["cells_with_arena_receipt_content_checked"],206)
        self.assertEqual(data["cells_without_samples"],76)
        self.assertEqual(data["open_cells"],282)
        cells={(c["target"],c["axis"]):c for c in data["cells"]}
        for t in self.catalog["targets"]:
            target=t["id"]
            if t["unit"] in ("opcode_coverage","step_kind"):
                samples=cells[(target,"fresh_garbling_parity")]["samples"]
                self.assertTrue(any(s["level"]=="arena_garbling_receipt_content_checked" for s in samples))
                self.assertFalse(cells[(target,"canonical_encoding_bounds")]["samples"])
            else:
                self.assertFalse(any(s["level"]=="arena_garbling_receipt_content_checked"
                                     for c in data["cells"] if c["target"]==target for s in c["samples"]))
        s=cells[("whir.v2.pinned.branch","fresh_garbling_parity")]["samples"]
        self.assertEqual(len(s),1)
        self.assertEqual(s[0]["actual_ciphertext_bytes"],7885584)

    def test_garbling_receipt_provenance_and_scope(self):
        base=self.archived("garbling01_hosted.json")
        for key,value in (("overlay_sha256","0"*64),("archived_panel_sha256","0"*64),
                          ("source_revision","0"*40),("all_passed",False),
                          ("funded_verdict_binding",True)):
            r=copy.deepcopy(base)
            r[key]=value
            with self.subTest(key=key),self.assertRaises(zoo.ZooError):
                matrix.garbling_samples(self.catalog,r)
        r=copy.deepcopy(base)
        r["result"]["summary"]["total_serialized_bytes"]+=16
        with self.assertRaisesRegex(zoo.ZooError,"summary drift"):
            matrix.garbling_samples(self.catalog,r)
        r=copy.deepcopy(base)
        r["result"]["receipt"]["rows"][0]["arms"][0]["controls"][0]["verified_full_ciphertext"]=False
        with self.assertRaisesRegex(zoo.ZooError,"readback"):
            matrix.garbling_samples(self.catalog,r)

    def test_imported_receipt_is_content_checked_only(self):
        data=matrix.coverage(self.catalog,[self.receipt("proof-read-local")])
        self.assertEqual(data["cells_with_replay_receipt_content_checked"],5)
        self.assertEqual(data["open_cells"],282)
        self.assertEqual(data["replay_failures"],[])
        self.assertIn("provenance",data["scope"])

    def test_receipt_scope_and_metric_drift(self):
        for field,value in (("source_revision","0"*40),("catalog_sha256","0"*64),
                            ("production_ready",True),("funded_verdict_binding",True)):
            r=self.receipt("proof-read-local")
            r[field]=value
            with self.subTest(field=field),self.assertRaises(zoo.ZooError):
                matrix.check_replay(self.catalog,r)
        r=self.receipt("proof-read-local")
        r["results"][0]["summary"]["negative"]=43
        with self.assertRaisesRegex(zoo.ZooError,"summary drift"):
            matrix.check_replay(self.catalog,r)

    def test_failure_retained_and_no_sample_promoted(self):
        r=self.receipt("proof-read-local")
        r["all_passed"]=False
        r["results"]=[{"suite":"proof-read-local","status":"failed","evidence_level":"arena_replay_failure",
                       "source_revision":zoo.PIN,"reason":"fixture failed"}]
        data=matrix.coverage(self.catalog,[r])
        self.assertEqual(data["cells_with_replay_receipt_content_checked"],0)
        self.assertEqual(data["replay_failures"],[{"suite":"proof-read-local","reason":"fixture failed"}])

    def test_duplicate_and_empty_replay_rejected(self):
        for rows in ([],[self.receipt("proof-read-local")["results"][0]]*2):
            r=self.receipt("proof-read-local")
            r["results"]=rows
            with self.assertRaises(zoo.ZooError):
                matrix.check_replay(self.catalog,r)


if __name__=="__main__":
    unittest.main()
