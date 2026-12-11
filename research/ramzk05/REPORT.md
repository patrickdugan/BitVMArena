# RAMZK-05 Arena Companion Report: Evidence Audit & Evaluated Boolean Verifier Costs

Date: 2026-12-11  
Pinned Primary Upstream: `patrickdugan/zk-rusto-no-bitcoino@0ea8fe07b658c9e29987f812a3fd65d553369b33` (`research/ramzk01-ramfri-zetaproofs`)  
Primary Bundle SHA-256 (`ramzk05-primary.tar.gz`): `cfb94fc6053181f6600aea23c8d564482bc9333c17b155d6f280eb773aece397`

---

## 1. Independent Upstream Provenance & Evidence Audit

`research/ramzk05/audit.py` cryptographically verifies the checked-out primary commit SHA (`0ea8fe07b658c9e29987f812a3fd65d553369b33`), all `10` pinned file hashes in `UPSTREAM.json`, every `source_sha256` (`24` files) and `receipt_sha256` (`113` JSON receipts) listed in upstream `results/manifest.json`, and byte-for-byte equality with `upstream/{summary.json, gpu_hiding_probe.json, ramfri_study.json}`. All `14` evidence-gate and negative-mutation tests in `test_ramzk05.py` pass (`14/14`).

| Audited Domain | Verified Invariants | Key Audited Metrics |
|---|---|---|
| **Bitcoin Core `31.1` Workload** | `core_version = 310100`, `synthetic_funds_only = true`, `zk_proof_executed_by_core = false`, all `64` payments `confirmations >= 6` & `verifytxoutproof = true` | `32` same-block (`depth=6`, `10` confs) + `32` multi-block (`4` blocks, `depth=4`, `>=6` confs) |
| **Batched WHIR Payment Proofs** | `primary_success_criterion_met = true`, `recursive_aggregation_supported_by_existing_backend = false`, RAMZK-04 `B=1` parity (`604,530` cons, `19` SHA-256 blks), `B=4` strategy ordering (`multiproof < shared_header < naive`), `4/4` cold pure-CPU GPU verifications match `vk_sha256` & `proof_sha256` | `36` live measured proofs; `same_block B=8` Full-ZK **`333.6 KB/pay`** (`6.67×` smaller), **`4.38 s/pay`**, **`9.63 ms/pay`** ver, GPU **`3.64 s/pay`**; `same_block B=16` Full-ZK **`172.4 KB/pay`** (`12.91×` smaller, SPC2 `140.3 KB/pay`); `multi_block B=16` Full-ZK **`176.9 KB/pay`** (`12.59×` smaller) |
| **GPU Full-ZK Investigation** | `hybrid_pcs_gpu_hiding_supported = true`, `end_to_end_spartan_full_zk_gpu_supported_zero_fork = false`, all `n_vars ∈ {16, 18, 20}` bit-exact commitment with CPU, unmodified CPU verified, tampered claim rejected | At `n_vars = 20`: **`4.567×`** commit speedup, **`2.851×`** total speedup, `96.5 MiB` VRAM; zero-fork end-to-end blocked by `spartan-whir` `pub(crate)` visibility |
| **Field-Native KoalaBear ZetaProofs** | `separate_from_payment_circuit = true`, `zero_wrap_certified = true` (`max_eq < P_KB/2`) on all `51` receipts, soundness `>= 153b` (`field`) and `>= 129b` (`crt`), `3/3` cold CPU GPU verifications at `n=64` | `n=4` CRT/field proof-size ratio **`1.181×`** (vs RAMZK-04 Ristretto255 **`7.13×`**); full crossover at **`n=32`** (`0.907×` cons, `0.470×` Full-ZK prove time vs `field`); `n=128` accounting **`0.251×`** cons vs `direct` (`3.99×` fewer) |
| **Separate RamFRI Research Arm** | `separate_from_payment_proof_backend = true`, `replaces_whir = false`, `decision = KEEP_SEPARATE_CODING_RESEARCH_ARM_RETAIN_WHIR_OPERATIONAL`, `PG(2,3) [52,3,24]` reproduced, `PG(2,4) GRS[5,2,4]` `k=0` collapse, `100%` local opening saturation | `8` `PG(2,q)` codes (`N = 52..657`), max rate **`33.87%`**, max `d_SS = 89`; Ligero/Brakedown tensor `O(sqrt(M))` vs Sumcheck+RS quotient `O(log^2 M)` (`49/64`, `97/128` MDS gaps) |

---

## 2. Evaluated Boolean Verifier Kernels (`corpus/bitvm_corpus/gc.py:Circuit`)

Generated and replayed deterministically by `research/ramzk05/boolean_costs.py` (`results/boolean_costs.json`). Scope boundaries are strictly preserved: `execution_layer = "evaluated_boolean_circuit"`, `garbling_executed = false`, `full_whir_verifier_garbled_here = false`, `bitcoin_script_dispute_executed = false`.

| Research Arm | Kernel | Input Bits | Wires | AND Gates | XOR Gates | NOT Gates | Conditional Half-Gate Table (B, 128-bit labels) | Checked Vectors |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Batched WHIR statement | `payment_batch_statement_eq_b1` | 272 | 862 | `271` | 0 | 319 | `8,672` | 2 |
| Batched WHIR statement | `payment_batch_statement_eq_b2` | 544 | 1,744 | `543` | 0 | 657 | `17,376` | 2 |
| Batched WHIR statement | `payment_batch_statement_eq_b4` | 1,088 | 3,536 | `1,087` | 0 | 1,361 | `34,784` | 2 |
| Batched WHIR statement | `merkle_multiproof_256bit_distinct_siblings` | 512 | 1,790 | `255` | 256 | 767 | `8,160` | 2 |
| WHIR & Zeta KoalaBear | `koalabear_add_mod_check` (`P = 2^31 - 2^24 + 1`) | 93 | 1,030 | `220` | 582 | 135 | `7,040` | 4 |
| WHIR & Zeta KoalaBear | `koalabear_mul_mod_check` (`P = 2^31 - 2^24 + 1`) | 93 | 21,754 | `5,799` | 14,227 | 1,635 | `185,568` | 4 |
| WHIR & Zeta KoalaBear | `koalabear_poseidon2_x3_sbox_check` | 62 | 42,695 | `11,439` | 28,059 | 3,135 | `366,048` | 10 |
| ZetaProofs 13-bit CRT | `crt_13bit_p7919_canonical_check` (`p = 7919`) | 13 | 68 | `13` | 37 | 5 | `416` | 3 |
| ZetaProofs 13-bit CRT | `crt_13bit_p7919_dot_len4` (`p = 7919`) | 117 | 13,856 | `3,896` | 9,361 | 482 | `124,672` | 3 |
| ZetaProofs 13-bit CRT | `crt_13bit_p7919_dot_len8` (`p = 7919`) | 221 | 27,672 | `7,780` | 18,725 | 946 | `248,960` | 3 |
| RamFRI stronger local | `ramfri_pg24_grs533_vertex_check` (`d=5, F_257`) | 45 | 2,326 | `557` | 1,434 | 290 | `17,824` | 3 |
| RamFRI stronger local | `ramfri_pg25_grs634_vertex_check` (`d=6, F_257`) | 54 | 5,256 | `1,255` | 3,338 | 609 | `40,160` | 3 |
| RamFRI stronger local | `ramfri_pg27_grs845_vertex_check` (`d=8, F_257`) | 72 | 13,556 | `3,214` | 8,804 | 1,466 | `102,848` | 3 |
| RamFRI stronger local | `ramfri_pg28_grs955_vertex_check` (`d=9, F_257`) | 81 | 16,376 | `3,876` | 10,665 | 1,754 | `124,032` | 3 |

Reference analytical context (estimated, not garbled): schoolbook quintic extension multiplication over KoalaBear is estimated at `150,255` AND gates (`25` base multiplications + `24` base additions/reductions). Full Poseidon2 Merkle-opening garbling tables and BitVM3 Bitcoin Script dispute execution remain explicitly excluded.

---

## 3. Reproducibility & Frozen Regression Integrity

- Cross-platform POSIX-sorted deterministic archive: `research/ramzk05/bundle/ramzk05-arena.tar.gz` (+ `.sha256`), verified byte-identical on both Windows and Linux.
- Frozen `research/ramzk01/`, `research/ramzk02/`, `research/ramzk03/`, and `research/ramzk04/` artifacts remain unmodified.
