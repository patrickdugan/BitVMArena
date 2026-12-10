import itertools
import unittest

from gate_kernels import dot_circuit, encode, parity_circuit, run_experiment, tanner_circuit


class GateTests(unittest.TestCase):
    def test_dot_exhaustive_small_fields_including_noncanonical(self):
        for prime in (3, 5, 7):
            width = prime.bit_length()
            circuit = dot_circuit(prime, 1)
            for a, b, c in itertools.product(range(1 << width), repeat=3):
                expected = a < prime and b < prime and c < prime and a * b % prime == c
                self.assertEqual(circuit.evaluate(encode([a, b, c], width)), [int(expected)])

    def test_two_term_accumulation_exhaustive(self):
        prime, width = 3, 2
        circuit = dot_circuit(prime, 2)
        for a, b, c, d, out in itertools.product(range(prime), repeat=5):
            self.assertEqual(circuit.evaluate(encode([a, b, c, d, out], width)),
                             [int((a * c + b * d) % prime == out)])

    def test_tanner_exhaustive(self):
        circuit = tanner_circuit(5, 3)
        for word in itertools.product(range(8), repeat=3):
            expected = all(x < 5 for x in word) and sum(word) % 5 == 0 and (word[1] + 2 * word[2]) % 5 == 0
            self.assertEqual(circuit.evaluate(encode(word, 3)), [int(expected)])

    def test_reference_vectors(self):
        receipt = run_experiment()
        self.assertTrue(receipt["range_checks_included"])
        self.assertTrue(all(row["checked_vectors"] > 0 for row in receipt["rows"]))
        self.assertTrue(all(row["conditional_half_gate_table_bytes_128bit_labels"] == 32 * row["AND"]
                            for row in receipt["rows"]))

    def test_invalid_configuration(self):
        for modulus, length in ((2, 3), (257, 0), (True, 3), (257, True), (257, 129)):
            with self.assertRaises(ValueError):
                dot_circuit(modulus, length)
        with self.assertRaises(ValueError):
            parity_circuit(True)


if __name__ == "__main__":
    unittest.main()
