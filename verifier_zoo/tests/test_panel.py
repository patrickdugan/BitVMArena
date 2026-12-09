import copy
import unittest
from verifier_zoo import zoo
from verifier_zoo.fresh_fixtures import panel


class PanelAuditTests(unittest.TestCase):
    def sample(self):
        # Synthetic receipt for the audit logic, never execution evidence.
        fixture="shard0_gpu"
        pins=panel.PINS[fixture]
        late=[pins["reference_steps"]*k//9 for k in range(1,9)]
        keys=[(k,0) for k in range(5)]+[(5,op) for op in range(15)]
        rows=[]
        for step,kind,opcode,selection in (
                [(i,k,o,"coverage") for i,(k,o) in enumerate(keys)]+
                [(i,0,0,"late") for i in late]):
            arms=[]
            for mode in (["generic","rom_pinned"] if kind==5 else ["generic"]):
                arms.append({"mode":mode,"nonfree":100,"estimated_bytes":1600,
                             "controls":[{"name":n,"expected":v,"native":v,"verdict":v}
                                         for n,v in (("honest",True),("successor_step",False),("code_path",False))]})
            rows.append({"step":step,"pc":step,"kind":kind,"opcode":opcode,"selection":selection,"arms":arms})
        return {"schema":"bitvm-arena/zoo-fixtures01-native/v1","fixture":fixture,
                "program_id":panel.PROGRAM,"code_root":panel.CODE_ROOT,"vk_sha256":panel.VK,
                **pins,"reference_accepted":True,"first_signature_site_count":30,"late_indices":late,
                "rows":rows,"actual_ciphertext_measured":False,"new_proof_roots":False,
                "production_relation_changed":False,"funded_verdict_binding":False}

    def test_complete_synthetic_inventory(self):
        r=panel.audit(self.sample(),"shard0_gpu")
        self.assertEqual(r["sites"],28)
        self.assertEqual(r["positive_arm_checks"],43)
        self.assertEqual(r["negative_arm_checks"],86)

    def test_reject_missing_opcode_and_late_site(self):
        r=self.sample()
        r["rows"][5]["opcode"]=1
        with self.assertRaisesRegex(zoo.ZooError,"coverage keys"):
            panel.audit(r,"shard0_gpu")
        r=self.sample()
        r["rows"][-1]["step"]+=1
        with self.assertRaisesRegex(zoo.ZooError,"selection inventory"):
            panel.audit(r,"shard0_gpu")

    def test_reject_coherent_wrong_expected_verdict(self):
        r=self.sample()
        row=r["rows"][0]["arms"][0]["controls"][1]
        row.update(expected=True,native=True,verdict=True)
        with self.assertRaisesRegex(zoo.ZooError,"verdict parity"):
            panel.audit(r,"shard0_gpu")

    def test_reject_reference_and_scope_drift(self):
        for k,v in (("trace_root","0"*64),("new_proof_roots",True),
                    ("program_id","0"*64),("funded_verdict_binding",True)):
            r=self.sample()
            r[k]=v
            with self.subTest(key=k),self.assertRaises(zoo.ZooError):
                panel.audit(r,"shard0_gpu")

    def test_reject_missing_pinned_arm_and_duplicate_site(self):
        r=self.sample()
        r["rows"][5]["arms"].pop()
        with self.assertRaisesRegex(zoo.ZooError,"arm inventory"):
            panel.audit(r,"shard0_gpu")
        r=self.sample()
        r["rows"][1]["step"]=r["rows"][0]["step"]
        with self.assertRaisesRegex(zoo.ZooError,"site inventory"):
            panel.audit(r,"shard0_gpu")


if __name__=="__main__":
    unittest.main()
