# RAMZK-04 Arena Companion: Native WHIR ZK Payment Audit & Evaluated Boolean Costs

Date: 2026-12-11.

This companion pins the primary RAMZK-04 execution in `patrickdugan/zk-rusto-no-bitcoino` at exact commit `9befa8e90c8f7c49d858bf10ff6ffd951aa00262`, audits its WHIR Full-ZK/CPU/GPU payment proofs, ZetaProofs linkage costs, and separate RamFRI coding research arm, and compiles & evaluates Boolean verifier kernels on BitVMArena's unmodified `corpus/bitvm_corpus/gc.py:Circuit` IR.

Frozen RAMZK-01, RAMZK-02, and RAMZK-03 artifacts remain untouched.

## Execution Layers

| Evidence | Execution Layer | Status |
|---|---|---|
| Core `31.1` regtest `10,000`-sat payment (`ramzk03/honest`) | Isolated Bitcoin Core `31.1` regtest (`zk_proof_executed: false`) | Executed & verified |
| WHIR Full-ZK SPARK (`PoseidonZkSpartanProtocol`, CPU) | Native Rust `spartan-whir@14d6da42` (`116`-bit `JohnsonBound`, `zk: true`) | Executed & verified (`2,223,011` B, `41.47 s` prove, `150.18 ms` verify) |
| WHIR Transparent SPARK (CPU vs RTX 5080 CUDA GPU) | Native Rust CPU + `shz-whir-gpu-bench` CUDA `sm_120`, pure-CPU cold verified | Executed & verified (`29.36 s` -> `21.78 s`, `1.35×`, identical `vk_sha256`) |
| Experimental ZetaProofs payment subrelation | Native `libsodium` Ristretto255 interactive HVZK (`post_quantum: false`) | Executed & verified (`n=2, 4`; `direct/field/crt`) |
| Separate RamFRI coding research arm | Exact finite `F_257` linear algebra & authenticated Merkle checks (`replaces_whir: false`) | Executed & verified (`2/43`, `4/43`, `10/43`; `RS[16,4]` control `13/16`) |
| BitVMArena Boolean verifier kernels (`boolean_costs.py`) | Evaluated Boolean circuit (`corpus/bitvm_corpus/gc.py:Circuit`) | Executed & verified (`9` kernels) |
| Garbled full WHIR verifier / BitVM3 settlement / red teaming | Excluded / open | **Not executed** |

## Replay

```bash
python research/ramzk04/boolean_costs.py --check research/ramzk04/results/boolean_costs.json
python research/ramzk04/audit.py --upstream ../zk-rusto-no-bitcoino --check research/ramzk04/results/audit.json
python -m unittest discover -s research/ramzk04 -p 'test_*.py' -v
python research/ramzk04/bundle.py --check
```
