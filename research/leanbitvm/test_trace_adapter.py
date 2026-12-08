import copy
import unittest
from bitvm_arena.cli import run_scenario
from bitvm_arena.model import digest
from trace_adapter import project, generate, encode_string

class TraceTests(unittest.TestCase):
    def case(self, scenario, profile="strict"):
        trace = run_scenario(scenario, profile).export_trace()
        return trace, project(trace, scenario=scenario, profile=profile)

    def test_honest(self):
        _, row = self.case("honest-uncontested")
        self.assertTrue(row["payout"])
        self.assertEqual(row["unauthorized_sats"], 0)
        self.assertEqual(row["exposure_cap_sats"], 0)

    def test_watcher_outage(self):
        _, row = self.case("watchtower-outage")
        self.assertTrue(row["challenge_failure"])
        self.assertGreater(row["unauthorized_sats"], 0)
        self.assertLessEqual(row["unauthorized_sats"], row["exposure_cap_sats"])

    def test_amount_is_not_diversion(self):
        _, row = self.case("amount-substitution", "amount-unbound")
        self.assertGreater(row["unauthorized_sats"], 0)
        self.assertEqual(row["diverted_sats"], 0)
        self.assertTrue(row["proof_failure"] or row["challenge_failure"])

    def test_replay_identity(self):
        trace, _ = self.case("honest-uncontested")
        with self.assertRaises(ValueError):
            project(trace, scenario="honest-challenged", profile="strict")
        with self.assertRaises(ValueError):
            project(trace, scenario="honest-uncontested", profile="early-finalize")

    def test_tampered_receipt(self):
        trace, _ = self.case("honest-uncontested")
        altered = copy.deepcopy(trace)
        altered["score"]["unauthorized_sats"] = 1
        with self.assertRaises(ValueError):
            project(altered, scenario="honest-uncontested", profile="strict")
        altered = copy.deepcopy(trace)
        altered["funded_target_digest"] = digest({"other": "target"})
        with self.assertRaises(ValueError):
            project(altered, scenario="honest-uncontested", profile="strict")

    def test_generated_bound(self):
        _, row = self.case("honest-uncontested")
        source = generate([row])
        self.assertIn("example : unauthorized case0 = 0 := by decide", source)
        self.assertIn("exposure_sound case0 (by decide)", source)
        self.assertNotEqual(encode_string("x"), encode_string("\0x"))

if __name__ == "__main__":
    unittest.main()
