# BitVMArena Independent Research Track: EspressoVM (EspressoVM-15)

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and fail-closed compositional 4-axis verification
(`bitvm-arena-espressovm-verdict-v7`), plus dedicated **`native_consensus_comparator_track`**
and **`batch_dlc_settlement_track`** evaluations:
- Exact 6-candidate identity enforcement (`EXACT_CANDIDATE_IDENTITIES`)
- **125-theorem Lean 4.19.0 auditing** (`BatchedSettlement.lean` batch value conservation, per-trade policy isolation, aggregate proof binding, batch cumulative reorg budgets, and stateful PQ signature counter anti-reuse / epoch handover / rollback failure / stateless fallback, alongside `CumulativeFinality.lean`, `GlobalChainSettlement.lean`, and `ByzantineDisclosure.lean`)
- **Standalone pure-Python NIST FIPS 204 (`ML-DSA-44`) & FIPS 205 (`SLH-DSA-SHA2-128f/s`) + RFC 8032 (`Ed25519`) verification** (`pq_verify.py`, zero imports from EspressoVM) independently verifying BOTH Python and optimized Rust (`fips204 0.5.0`, `4,041 certs/s`, `44.2×–55.0×` verify speedup) `N=4/Q=3`, `N=7/Q=5`, and `Epoch 1 -> Epoch 2` handover certificates using ONLY public keys
- Dedicated GPU hardware gate audit (`v15_gpu_hardware_gate.json` + passed 80 W gate `1,001.29 M/s`, `1,500 MHz P4`, `0` competing apps) + independent raw-trial replay of `liveness-v3` (90 trials), `liveness-v4` (`n = 72` CPU control), and **`liveness-v5` (`154` live Core 31.1 + `ML-DSA-44` BFT 80 W GPU trials: `10/10` published control, `71/72` `224 n=74` `[0.9250, 0.9996]`, `43/72` `422 n=74` `[0.4750, 0.7112]`, exposing `30/30` right-censored trials under the `86–87 °C → P8` laptop firmware thermal latch)**
- **`native_consensus_comparator_track`:** Audits the isolated experimental `P2MR + CTV/TXHASH + SHRINCS` consensus prototype (`207 vB` stateful, `249 vB` dynamic CPFP at `249 sat/vB`, 16-leaf stateful lifecycle & anti-reuse, `2,090 vB` stateless `SLH-DSA-128s`, `133 vB` permissionless disprove, `101 vB` matured CSV) strictly separated from stock Bitcoin Core 31.1 rejection (`bad-txns-nonstandard-inputs`)
- **`batch_dlc_settlement_track`:** Audits SatsHedgeZero and Lightninger batch DLC workloads across `K ∈ {32, 128, 512, 2048, 8192}` (`21,824` verified synthetic trades), exact value conservation, single-trade tamper root invalidation, per-trade isolation, explicit modeled-prover labeling, and `O(1)` recursive WHIR necessity at `K=8,192`
- **WHIR Acceleration v5 audit (`whir-bitvm@c2060240`):** Verifies AES-NI/AVX-512 SIMD + zero-allocation recycled ring (`8.461 claims/min`, `4.26×` over v14's `1.986`, `484.4 MiB/s`, `-12.0%` RSS) and `MultiGarble<4>` (`4.17 claims/min`), enforcing preserved independent garbling domains and strictly off-chain scope (`grants_onchain_custody_certificate = false`)

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned bundle commit:** `51328521666a152d7abcfca92a086c7560d32a50` (producer code commit `704218607afe1724109d8d96f677b32f8193dad5`)
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pinned Spartan-WHIR verifier:** `c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked externally)
- **Bundle digest (`bundle_content_sha256`):** `14fc9baa2d17aec111a125152e4495e5658c830c72d3a144dfc10198fc1d397d`
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Independent EspressoVM-15 4-Axis & Track Verdicts (`receipt.json`)

| Qualification Axis / Track | Independent Arena Verdict / Result | Grants PQ Security Certificate? |
|---|---|---|
| **Overall settlement-feasibility verdict** | **`SCALABLE_BATCH_AND_NATIVE_PQ_FRONTIER_ESTABLISHED_STOCK_WRAPPERS_CRYPTOGRAPHICALLY_UNVERIFIED`** | **No** |
| **Axis 1: Structural Compatibility** | **`PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY`** — exact 6-candidate identities verified; `0/40` published wrappers fit; `6/6` reduced wrappers fit `<= 3,600 B / 201 ops`; `19/19` Core 31.1 wrapper controls | **No** |
| **Axis 2: Measured Liveness (Independent Replay)** | **`PUBLISHED_CPU_N72_PASSES_95PCT_LB_AND_80W_GPU_N72_MEASURED_THERMAL_HYSTERESIS_EXPOSED`** — `72/72` CPU `L80` control (`[0.9501, 1.0000]`) preserved; **independently replayed all 154 live 80 W GPU `liveness-v5` trials** (`1,001.29 M/s` gate pass): `10/10` published control (`p50 = 1.02 s`), `71/72` `224 n=74` (`98.61%`, `[0.9250, 0.9996]`, KM `p50 = 5.71 s / p95 = 77.45 s`), `43/72` `422 n=74` (`59.72%`, `[0.4750, 0.7112]`, KM `p50 = 46.71 s` vs. success-only `11.32 s`, `p75/p90/p95 = UNIDENTIFIED`; `30/30` censored trials attributed to `86–87 °C → P8` laptop firmware thermal latch) | **No** |
| **Axis 3: Conditional Settlement Safety** | **`BATCHED_CONSERVATION_STATEFUL_COUNTER_AND_NATIVE_PQ_FRONTIER_ESTABLISHED_CONDITIONAL_ON_HW_COUNTER_AND_FINALITY`** — **125 sorry-free Lean 4.19.0 theorems** across 17 modules; standalone `pq_verify.py` verified Rust & Python `ML-DSA-44` + `SLH-DSA` certificates/handovers; simulated monotonic storage strictly non-hardware-backed | **No** |
| **Axis 4: Cryptographic Assurance** | **`UNVERIFIED`** — **`6/6` exact-identity stock-consensus reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates | **No** |
| **`native_consensus_comparator_track`** | **`ISOLATED_EXPERIMENTAL_PROTOTYPE_VERIFIED_STRICTLY_SEPARATE_FROM_STOCK_CORE_31_1`** — Core 31.1 rejects SegWit v2 P2MR (`bad-txns-nonstandard-inputs`); experimental 5-leaf P2MR engine verified (`207 / 249 / 2,090 / 133 / 101 vB`, 16-leaf anti-reuse, 5 remaining assumptions audited) | **No** |
| **`batch_dlc_settlement_track`** | **`BATCH_CONSERVATION_AND_K32_TO_K8192_FRONTIER_AUDITED_RECURSIVE_PROVER_MODELED`** — SatsHedgeZero & Lightninger `K = 32..8,192` (`21,824` trades); `35.12` blocks stock vs. `5.42 / 2.73 vB/t` net & `0.0305 vB/t` pool-root; unfolded misses Lightninger 12-blk stress window while `O(1)` recursive clears it | **No** |
| **Off-chain Spartan-WHIR verification (v1..v5)** | Pinned `whir-bitvm@c2060240`: AES-NI + zero-alloc 16 MiB ring reaches **`8.461 claims/min`** (**`4.26×`** vs v14's `1.986`, `484.4 MiB/s`, `2,872 MiB` RSS); `MultiGarble<4>` reaches `4.17 claims/min`; independent garbling domains verified everywhere | **No** (off-chain proof layer only) |
| **Reproducible negative results** | **`29/29` negative controls verified (`NEG-01` through `NEG-29`)** | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
