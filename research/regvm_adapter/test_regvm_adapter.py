"""Self-contained RegVM-04 / RegVM-09 analytical comparator tests for BitVMArena."""
from __future__ import annotations

from dataclasses import dataclass
import unittest


BLOCK_MAX_WORK = 13_632_876
SINGLE_INPUT_MAX_WORK = 4_000_407


@dataclass(frozen=True)
class VerifierFrontierEntry:
    name: str
    hash_primitive: str
    native_regscript_work: int
    bitvm3_nonfree_gates: int | None
    evidence_layer: str

    @property
    def feasible_single_input_block(self) -> bool:
        return self.native_regscript_work <= SINGLE_INPUT_MAX_WORK


@dataclass(frozen=True)
class PQAIOracleState:
    ecc_broken: bool = False
    hash160_broken: bool = False
    poseidon2_broken: bool = False
    ot_reused: bool = False
    sha256_broken: bool = False


def custody_survives(arch: str, state: PQAIOracleState) -> bool:
    if arch == "vanilla_ecc_bitvm3":
        return not (state.ecc_broken or state.poseidon2_broken)
    if arch == "espressovm_pqsb_n74":
        return not (state.hash160_broken or state.ot_reused or state.poseidon2_broken)
    if arch == "regscript_stateless_sha256":
        return not state.sha256_broken
    raise ValueError(f"unknown architecture: {arch}")


class TestBitVMArenaRegVMAdapter(unittest.TestCase):
    def test_poseidon2_vs_sha256_verifier_frontier(self) -> None:
        whir_sha256 = VerifierFrontierEntry("WHIR-M31-SHA256", "SHA-256", 3_654, None, "DEMONSTRATED_C11_PY")
        ligerito_sha256 = VerifierFrontierEntry("Ligerito-M31-SHA256", "SHA-256", 5_222, None, "DEMONSTRATED_C11_PY")
        whir_poseidon2 = VerifierFrontierEntry("WHIR-KB-Poseidon2-1201", "Poseidon2", 14_706_245, 49_679_709, "NEGATIVE_INFEASIBLE")
        self.assertTrue(whir_sha256.feasible_single_input_block)
        self.assertTrue(ligerito_sha256.feasible_single_input_block)
        self.assertFalse(whir_poseidon2.feasible_single_input_block)
        self.assertGreater(whir_poseidon2.native_regscript_work, BLOCK_MAX_WORK)

    def test_compound_quad_failure_separation(self) -> None:
        quad = PQAIOracleState(ecc_broken=True, hash160_broken=True, poseidon2_broken=True, ot_reused=True)
        self.assertFalse(custody_survives("vanilla_ecc_bitvm3", quad))
        self.assertFalse(custody_survives("espressovm_pqsb_n74", quad))
        self.assertTrue(custody_survives("regscript_stateless_sha256", quad))
        catastrophic = PQAIOracleState(ecc_broken=True, sha256_broken=True)
        self.assertFalse(custody_survives("regscript_stateless_sha256", catastrophic))


if __name__ == "__main__":
    unittest.main()
