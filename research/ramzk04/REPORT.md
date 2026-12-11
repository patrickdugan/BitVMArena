# RAMZK-04 Companion Report: Audited WHIR Payment Proof, Linkage Costs, and Boolean Gate Ledger

Date: 2026-12-11.

- **Pinned primary revision:** `patrickdugan/zk-rusto-no-bitcoino@9befa8e90c8f7c49d858bf10ff6ffd951aa00262`
- **Primary reproducibility bundle SHA-256:** `774f044fc973cf42bdda88cbc5fc17fe5b4e7a468b1caaf752c02b81d2f7496e` (`ramzk04-primary.tar.gz`)
- **Pinned base harness:** `BitVMArena@a12ac407b268fc09ef9f2f197823b1a0ae9ee379` (RAMZK-03 honest native Core `31.1` payment harness)

## 1. Audited WHIR Payment Inclusion Proofs

`audit.py` checks exact upstream commit, manifest hashes, source hashes, receipt byte equality, identical R1CS relation digest (`06ed3d23...`), identical CPU/GPU `vk_sha256` (`f8964887...`), pure-CPU cold verification of GPU proofs, and all negative tamper controls:

| Proof Mode | ZK Hiding | Proof Size | Prover Time | Verifier Time (Cold CPU) | Peak Host RSS | Peak VRAM | Tamper Rejected |
|---|---|---:|---:|---:|---:|---:|---:|
| WHIR Full-ZK SPARK (CPU, 4T) | **Yes** | 2,223,011 B | 41,470.6 ms | 150.18 ms | 3,260.7 MiB | N/A | 6 / 6 |
| WHIR Transparent SPARK (CPU, 4T) | No | 1,191,872 B | 29,357.8 ms | 42.61 ms (27.30 ms) | 3,275.3 MiB | N/A | 6 / 6 |
| WHIR Transparent SPARK (RTX 5080) | No | 1,193,440 B | 21,782.7 ms (`1.35×`) | 43.94 ms (44.27 ms) | 3,214.3 MiB | 580.9 MiB | 5 / 5 |

Circuit dimensions (`ramzk04.bitcoin_payment_inclusion.v1`): `604,530` R1CS constraints, `588,144` witness vars, `79` public inputs (`blockhash`, `output_index`, `recipient_script_len`, `recipient_script`, `amount_sat`), `19` SHA-256 compression blocks, padded `2^20 × 2^20`, `441` SPARK product sumcheck rounds. Chain selection, PoW, and `>= 6` confirmations remain explicitly separated as Bitcoin Core `31.1` regtest observations (`zk_proof_executed_by_core: false`).

## 2. Evaluated Boolean Verifier Kernels (`boolean_costs.py`)

Compiled and evaluated directly on BitVMArena's unmodified `corpus/bitvm_corpus/gc.py:Circuit` IR (`garbling_executed: false`, `bitcoin_script_dispute_executed: false`):

| Arm | Kernel | Inputs (bits) | Wires | AND | XOR | NOT | Half-Gate Bytes (32 B/AND) |
|---|---|---:|---:|---:|---:|---:|---:|
| WHIR statement | `payment_output_statement_equality` | 272 | 909 | 271 | 0 | 366 | 8,672 B |
| WHIR primitive | `koalabear_add_mod_check` | 93 | 1,030 | 220 | 582 | 135 | 7,040 B |
| WHIR primitive | `koalabear_mul_mod_check` | 93 | 21,754 | 5,799 | 14,227 | 1,635 | 185,568 B |
| ZetaProofs | `crt_dot_product_p65521_len2` | 80 | 11,250 | 3,157 | 7,643 | 370 | 101,024 B |
| ZetaProofs | `crt_dot_product_p65521_len4` | 144 | 22,450 | 6,299 | 15,289 | 718 | 201,568 B |
| RamFRI | `ramfri_pg23_single_vertex_4edges` | 36 | 1,462 | 349 | 893 | 184 | 11,168 B |
| RamFRI | `ramfri_pg23_edge_pair_7edges` | 63 | 2,871 | 689 | 1,761 | 358 | 22,048 B |
| RamFRI | `ramfri_pg23_closed_star_16edges` | 144 | 7,098 | 1,709 | 4,365 | 880 | 54,688 B |
| RamFRI | `ramfri_pg23_dual_eval_bind_3term` | 63 | 5,775 | 1,529 | 3,612 | 571 | 48,928 B |

## 3. Audited ZetaProofs Linkage & RamFRI Separation

- **ZetaProofs (`10,000`-sat invoice subrelation):** 6/6 honest native libsodium Ristretto255 runs verified, 3/3 tampered-amount (`10,001` sat) runs rejected, CRT adds `+1,496` / `+3,080` auxiliary bit-OR proofs (`12.58×` / `7.13×` prover bytes vs large-field Freivalds), public-amount cross-backend anchor adds `0` extra R1CS constraints vs `~884,800` estimated non-native R1CS constraints for a private Pedersen bridge. Classical discrete-log interactive HVZK (`post_quantum: false`).
- **RamFRI (`KEEP_SEPARATE_CODING_RESEARCH_ARM_DO_NOT_REPLACE_WHIR`):** Exact finite constants `2/43` (`2,263` draws), `4/43` (`1,109` draws), and `10/43` (`416` draws) all open `52/52` symbols on `PG(2,3)`. Non-dyadic `PG(2,q)` sizes and unbound equivocation attack confirmed against `RS[16,4,13]` quotient control (`13/16` exact MDS gap).
- **Evidence gate tests (`test_ramzk04.py`):** 11/11 tests verify positive evidence and reject Core ZK overclaims, CPU/GPU VK mismatch, unverified cold CPU GPU proofs, failed tamper checks, GPU Full-ZK overclaims, omitted CRT bit proofs, ZetaProofs PQ overclaims, RamFRI replacement overclaims, non-minimal query counts, and garbling overclaims.
