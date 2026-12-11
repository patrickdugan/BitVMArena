# BitVMArena Independent Research Track: EspressoVM (EspressoVM-13)

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and fail-closed compositional 4-axis verification
(`bitvm-arena-espressovm-verdict-v5`), including:
- Exact 6-candidate identity enforcement (`EXACT_CANDIDATE_IDENTITIES`)
- 99-theorem Lean 4.19.0 auditing (`GlobalChainSettlement.lean` parameterized `k`-confirmation finality & shared-chain safety-vs-liveness isolation + `ByzantineDisclosure.lean` `2Q > N+f` / `Q <= N-f` & epoch handover)
- **Standalone pure-Python RFC 8032 Ed25519 signature verification** of `N=4/Q=3` and `N=7/Q=5` BFT reservation certificates, the `f=1` equivocation fraud proof, and the `Epoch 1 -> Epoch 2` handover certificate + membership digest recomputation using ONLY public keys
- Independent raw-trial replay of `liveness-v3` (90 trials) and `liveness-v4` (GPU hardware gate + `n = 72` CPU-verifiable control with Clopper-Pearson CIs, Kaplan-Meier cohort quantiles, and `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP` / `UNIDENTIFIED_BEYOND_FOLLOWUP` discipline)
- WHIR 64 MiB streaming + multi-claim FIFO/native-prefilter/parallel contention scheduling checks
- Modeled-architecture scope-restriction enforcement (avoiding unsupported universal stock-consensus impossibility claims)

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned bundle commit:** `9e8146429dbb68a77e70c5bbfd652a097319dc50` (producer code commit `055715df8434cf4fa942956bb00c20730cec5cff`)
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pinned Spartan-WHIR verifier:** `c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked externally)
- **Bundle digest (`bundle_content_sha256`):** `41f44f4a99532080bdaa4de4f4f02a00d31b7843301acb0cf9dbd92905ab1fb7`
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Independent EspressoVM-13 4-Axis Verdicts & Measurements (`receipt.json`)

| Qualification Axis / Layer | Independent Arena Verdict / Result | Grants PQ Security Certificate? |
|---|---|---|
| **Overall settlement-feasibility verdict** | **`GLOBAL_CHAIN_AND_BFT_CONDITIONAL_SAFETY_GPU_GATE_BLOCKED_CRYPTOGRAPHICALLY_UNVERIFIED`** | **No** |
| **Axis 1: Structural Compatibility** | **`PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY`** — exact 6-candidate identities verified; `0/40` published wrappers fit; `6/6` reduced wrappers fit `<= 3,600 B / 201 ops`; `19/19` Core 31.1 wrapper controls | **No** |
| **Axis 2: Measured Liveness (Independent Replay)** | **`PUBLISHED_CPU_N72_CLEARS_95PCT_LB_REDUCED_GPU_BLOCKED_BY_HARDWARE_GATE_NO_REDUCED_RELIABILITY_GUARANTEE`** — GPU gate caught `180 MHz / 16.83 M/s` throttling and halted throttled repeats (`throttled_gpu_campaign_repeated = false`); independently replayed `72/72` CPU published `L80` control (Clopper-Pearson CI `[0.9501, 1.0000]`, KM `p50 = 1.904 s`, `p90 = 6.255 s`); `UNIDENTIFIED_OUTSIDE_OBSERVED_FOLLOWUP` & retroactive `liveness-v3` `UNIDENTIFIED_BEYOND_FOLLOWUP` enforced | **No** |
| **Axis 3: Conditional Settlement Safety** | **`GLOBAL_CHAIN_FINALITY_AND_BFT_QUORUM_SAFETY_CONDITIONAL_ON_BOUNDED_REORG_CAPACITY_AND_HARDWARE_COUNTER`** — **99 sorry-free Lean 4.19.0 theorems** across 15 modules; BitVMArena independently verified Ed25519 signatures on `N=4/Q=3`, `N=7/Q=5`, `f=1` fraud proof, and `Epoch 1 -> 2` handover cert; simulated monotonic storage strictly labeled `provides_physical_hardware_assurance = false`; scope restricted to 6 modeled architectures | **No** |
| **Axis 4: Cryptographic Assurance** | **`UNVERIFIED`** — **`6/6` exact-identity reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates | **No** |
| **Off-chain Spartan-WHIR verification (v1..v3)** | Pinned `whir-bitvm@c2060240`: 64 MiB streaming matched runs (`225,126,203` exact ciphertexts = `3.3546 GiB`, `0.0 ms` producer stall); native pre-filter (`1.365 ms`) saves `33.33%` traffic (`164.38 -> 111.50 s`); parallel `K=2` achieves `81.57 s` (`1.367×`) at `1.461×` contention slowdown and `731.8 MiB` RSS | **No** (off-chain proof layer only) |
| **Reproducible negative results** | **`20/20` negative controls verified (`NEG-01` through `NEG-20`)** | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
