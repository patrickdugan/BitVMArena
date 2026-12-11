# RAMZK-05 Arena Companion: Batched WHIR Audit, KoalaBear ZetaProofs Crossover, RamFRI Study & Boolean Costs

Date: 2026-12-11.

This companion pins the primary RAMZK-05 execution in `patrickdugan/zk-rusto-no-bitcoino` at exact commit `0ea8fe07b658c9e29987f812a3fd65d553369b33`, independently audits its batched WHIR Full-ZK/CPU/GPU payment proofs, GPU Hiding-WHIR probe, field-native KoalaBear ZetaProofs crossover, and separate RamFRI coding arm, and evaluates `14` Boolean verifier kernels on BitVMArena's unmodified `corpus/bitvm_corpus/gc.py:Circuit` IR.

Frozen RAMZK-01, RAMZK-02, RAMZK-03, and RAMZK-04 artifacts remain untouched.

## Execution Layers

| Evidence | Execution Layer | Status |
|---|---|---|
| Core `31.1` regtest 64-payment batch workload | Isolated Bitcoin Core `31.1` regtest (`zk_proof_executed_by_core: false`) | Audited (`32` same-block + `32` multi-block, `>= 6` confs) |
| Batched WHIR Full-ZK & Transparent CPU/GPU proofs | Native Rust `spartan-whir@14d6da42` + `shz-whir-gpu-bench@139334fc`, pure-CPU cold verified | Audited (`36` live proofs, `4` cold CPU GPU verifications; `B=8` `333.6 KB/pay`, `4.38 s/pay`; `B=16` `172.4 KB/pay`) |
| GPU Full-ZK Hiding-WHIR probe | Native `p3-whir::HidingWhirPcs` (`ell_zk=3, 116b`) via `HybridGpuHidingMmcs` | Audited (`4.57×` commit / `2.85×` total at `n_vars=20`; zero-fork end-to-end Spartan Full-ZK GPU: `false`) |
| Field-native KoalaBear ZetaProofs (`n = 4..128`) | Native Rust KoalaBear R1CS + Spartan-WHIR (`separate_from_payment_circuit: true`) | Audited (`n=4` ratio `1.18×` vs `7.13×` Ristretto255; full crossover at `n=32`; `3` cold CPU GPU verifications at `n=64`) |
| Separate RamFRI coding research arm | Exact $\mathbb{F}_{257}$ sparse linear algebra, Merkle & tensor/sumcheck binding (`replaces_whir: false`) | Audited (`8` `PG(2,q)` codes, max `R=33.87%`, `d_SS=89`, `100%` local opening saturation) |
| BitVMArena Boolean verifier kernels (`boolean_costs.py`) | Evaluated Boolean circuit (`corpus/bitvm_corpus/gc.py:Circuit`) | Executed & verified (`14` kernels) |
| Full WHIR verifier garbling / BitVM3 settlement / red teaming | Excluded / open | **Not executed** |

## Replay

```bash
python research/ramzk05/boolean_costs.py --check research/ramzk05/results/boolean_costs.json
python research/ramzk05/audit.py --upstream ../zk-rusto-no-bitcoino --check research/ramzk05/results/audit.json
python -m unittest discover -s research/ramzk05 -p 'test_*.py' -v
python research/ramzk05/bundle.py --check
```
