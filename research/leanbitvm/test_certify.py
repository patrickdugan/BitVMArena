import unittest
from certify import certificate

class CertificateTests(unittest.TestCase):
    def test_strict_boundary(self):
        generated, good = certificate("", 6, [1, 2, 1, 2], "strict")
        self.assertFalse(good)
        self.assertIn("strictCheck submittedBudget 6 = false := by decide", generated)

    def test_inclusive_boundary(self):
        generated, good = certificate("", 6, [1, 2, 1, 2], "inclusive")
        self.assertTrue(good)
        self.assertIn("inclusiveCheck submittedBudget 6 = true := by decide", generated)

    def test_slack(self):
        self.assertTrue(certificate("", 7, [1, 2, 1, 2], "strict")[1])

    def test_reject_bad_inputs(self):
        for stages in ([True, 0, 0, 0], [-1, 0, 0, 0], [0, 0, 0], ["0", 0, 0, 0]):
            with self.subTest(stages=stages):
                with self.assertRaises(ValueError):
                    certificate("", 6, stages, "strict")

    def test_reject_unknown_boundary(self):
        with self.assertRaises(ValueError):
            certificate("", 6, [0, 0, 0, 0], "untrusted")

if __name__ == "__main__":
    unittest.main()
