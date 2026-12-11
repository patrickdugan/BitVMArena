# BitVMArena Independent Research Track: EspressoVM (EspressoVM-14)

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and fail-closed compositional 4-axis verification
(`bitvm-arena-espressovm-verdict-v6`), including:
- Exact 6-candidate identity enforcement (`EXACT_CANDIDATE_IDENTITIES`)
- **110-theorem Lean 4.19.0 auditing** (`CumulativeFinality.lean` cumulative shallow reorgs, Bitcoin Backbone common-prefix reorg budget, 7-premise audit, and `W`-block multi-claim capacity pigeonhole starvation, plus `GlobalChainSettlement.lean` and `ByzantineDisclosure.lean`)
- **Standalone pure-Python NIST FIPS 204 (`ML-DSA-44`) & FIPS 205 (`SLH-DSA-SHA2-128f/s`) + RFC 8032 (`Ed25519`) verification** (`pq_verify.py`, zero imports from EspressoVM) of `N=4/Q=3` and `N=7/Q=5` PQ BFT reservation certificates, `f=1` equivocation fraud proofs, and `Epoch 1 -> Epoch 2` handover certificates using ONLY public keys
- Dedicated GPU hardware gate audit (`v14_gpu_hardware_gate.json`, `throttled_gpu_campaign_repeated = false`) + independent raw-trial replay of `liveness-v3` (90 trials) and `liveness-v4` (`n = 72` CPU control)
- Isolated-regtest native PQ consensus comparator audit (`P2MR + CTV/TXHASH + SHRINCS`), enforcing explicit `SIMULATED_PROPOSED_SOFTFORK_CONSENSUS_NOT_ACTIVE_IN_CORE_31_1` labeling and Core 31.1 SegWit v2 non-activation rejection
- Multi-claim WHIR throughput scaling audit (`K = 1, 2, 4, 8, 16, 32` across `W = 1..8` live streaming waves, rejecting illegal half-gate ciphertext sharing or on-chain custody certification)
- End-to-end settlement simulation audit enforcing strict separation of conditional custody safety vs. legitimate completion across shared capacity `B`, fee pressure (`10–250 sat/vB`), confirmation depth `k`, and `Delta_CSV`

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned bundle commit:** `18c9e4b96ebf463be408b7f3be215744f47faca8` (producer code commit `c237eba130ff44622e408e9feeefea629a070734`)
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pinned Spartan-WHIR verifier:** `c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked externally)
- **Bundle digest (`bundle_content_sha256`):** `6665d2dda3a79660e4262243e960966d2484f33e9cbe7355980fabd796e0ee0f`
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Independent EspressoVM-14 4-Axis Verdicts & Measurements (`receipt.json`)

| Qualification Axis / Layer | Independent Arena Verdict / Result | Grants PQ Security Certificate? |
|---|---|---|
| **Overall settlement-feasibility verdict** | **`END_TO_END_PQ_FRONTIER_ESTABLISHED_GPU_GATE_BLOCKED_CRYPTOGRAPHICALLY_UNVERIFIED`** | **No** |
| **Axis 1: Structural Compatibility** | **`PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY`** — exact 6-candidate identities verified; `0/40` published wrappers fit; `6/6` reduced wrappers fit `<= 3,600 B / 201 ops`; `19/19` Core 31.1 wrapper controls | **No** |
| **Axis 2: Measured Liveness (Independent Replay)** | **`PUBLISHED_CPU_N72_CLEARS_95PCT_LB_REDUCED_GPU_BLOCKED_BY_HARDWARE_GATE_V14`** — EspressoVM-14 GPU gate re-confirmed `180 MHz P8 / 13.38 M/s` throttling and halted repeats (`throttled_gpu_campaign_repeated = false`); `72/72` CPU published `L80` control independently replayed (`[0.9501, 1.0000]`) with `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP` enforced | **No** |
| **Axis 3: Conditional Settlement Safety** | **`COMMON_PREFIX_CUMULATIVE_FINALITY_AND_PQ_BFT_DISCLOSURE_CONDITIONAL_ON_CAPACITY_REORGS_AND_HW_COUNTER`** — **110 sorry-free Lean 4.19.0 theorems** across 16 modules; standalone `pq_verify.py` verified `ML-DSA-44`, `SLH-DSA-SHA2-128f`, and `SLH-DSA-SHA2-128s` certificates/fraud-proofs/handovers across `N=4/Q=3` & `N=7/Q=5`; simulated monotonic storage & simulated soft-fork comparator strictly labeled; end-to-end simulation separates safety vs. completion | **No** |
| **Axis 4: Cryptographic Assurance** | **`UNVERIFIED`** — **`6/6` exact-identity reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates | **No** |
| **Off-chain Spartan-WHIR verification (v1..v4)** | Pinned `whir-bitvm@c2060240`: `16` live 64 MiB streaming runs (`53.67 GiB` real ciphertexts) scaling `W=1..8` across `K = 1, 2, 4, 8, 16, 32`; at `K=32`, native pre-filtering + `W=8` cuts makespan **`10.32×`** (`2,493.7 s → 241.7 s`, `-75%` traffic to `26.84 GiB`); half-gate ciphertext sharing forbidden | **No** (off-chain proof layer only) |
| **Reproducible negative results** | **`24/24` negative controls verified (`NEG-01` through `NEG-24`)** | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
