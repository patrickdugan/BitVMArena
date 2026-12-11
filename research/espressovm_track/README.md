# BitVMArena Independent Research Track: EspressoVM (EspressoVM-16)

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and fail-closed compositional 4-axis verification
(`bitvm-arena-espressovm-verdict-v7`), plus dedicated **`native_consensus_comparator_track`**
and **`batch_dlc_settlement_track`** evaluations:
- Exact 6-candidate identity enforcement (`EXACT_CANDIDATE_IDENTITIES`)
- **140-theorem Lean 4.19.0 auditing** (`CorrelatedThermalBatch.lean` thermal hysteresis, correlated outage runs vs. IID collapse, campaign reliability bounds, recursive binary-tree batch conservation & leaf-tamper invalidation, domain-separated anti-replay, concurrent batch isolation, and persistent crash-recovery vs. volatile rollback vs. stateless rollback-immune authorization, alongside `BatchedSettlement.lean`, `CumulativeFinality.lean`, `GlobalChainSettlement.lean`, and `ByzantineDisclosure.lean`)
- **Standalone pure-Python NIST FIPS 204 (`ML-DSA-44`) & FIPS 205 (`SLH-DSA-SHA2-128f/s`) + RFC 8032 (`Ed25519`) verification** (`pq_verify.py`, zero imports from EspressoVM) independently verifying BOTH Python and optimized Rust (`fips204 0.5.0`, `4,041 certs/s`, `44.2×–55.0×` verify speedup) `N=4/Q=3`, `N=7/Q=5`, and `Epoch 1 -> Epoch 2` handover certificates using ONLY public keys
- **Thermal-aware GPU prerequisite gate & correlated-failure replay (`v16_gpu_thermal_gate.json` + `thermal_reliability_audit.json`):** Enforces firmware thermal protection preservation and non-escalation when `nvidia-smi -pl` returns `Insufficient Permissions` under competing host GPU workloads (`9,017 MiB` VRAM, `15 W P8`), independently replays raw `liveness-v5` lag-1 right-censoring autocorrelation (`422 n=74`: `r_1 = +0.7019`, `N_eff = 18.4`, max run `10`, permutation `p = 0.003`, circular block-bootstrap CI95 `[0.3889, 0.7778]`; priority `224 n=74`: `71/72 = 98.61%`, `r_1 = -0.0143`, `56/56` non-`P8` cold-start, `183.99 claims/hr`), and requires explicit `PROJECTED_CALIBRATED_THERMAL_MODEL_HARDWARE_PL_PERMISSION_BLOCKED` labels for `50/60/70 W` profiles vs. `MEASURED_80W_LIVE_HARDWARE_LIVENESS_V5`
- **Executed Recursive WHIR Batching v6 (`recursive_whir_batch_v6.json`, `whir-bitvm@c2060240` + `spartan-whir@14d6da4`):** Audits real binary-tree `K ∈ {32, 128, 512, 2048, 8192}` Spartan-WHIR proofs (`511` real proofs at `K=8,192` in `0.039 s`, `2,244 B` `O(1)` root, `260.4 MiB` RSS), measured `80/100/120`-bit security (`85.30M` non-free gates, `1.271 GiB`, `7.770 s` AES-NI garble+eval with `+1 sat` garbled tamper rejected) vs. live rejection of `128`-bit (`SecurityAboveMaximum`, `MAX_SECURITY_BITS = 123`) and projected `128`-bit widened digests & in-circuit SNARK-in-SNARK IVC arithmetization (`in_circuit_recursive_whir_verifier_arithmetized = false`)
- **`native_consensus_comparator_track`:** Audits the isolated experimental `P2MR + CTV/TXHASH + SHRINCS` consensus prototype (`86` experimental blocks; `207/249/2,090/133/101 vB`; Scenario 7 real wire-serialized batched stateful `SHRINCS` vs. stateless `SLH-DSA-128s`: `246 vB` vs. `2,129 vB` pool-root with `OP_CTV` tamper rejection, and `+4.26% / +8.47%` stateless overhead at `K=8,192` direct-net; Scenario 8 SQLite WAL+`fsync` crash recovery strictly labeled non-hardware-backed, TPM 2.0 NV `100k`-cycle wear `2.03 days` unbatched vs. `45.6–273.8 years` batched, and `4/4` concurrent recoveries) strictly separated from stock Bitcoin Core 31.1 rejection (`bad-txns-nonstandard-inputs`)
- **`batch_dlc_settlement_track`:** Audits SatsHedgeZero and Lightninger batch DLC workloads across `K ∈ {32, 128, 512, 2048, 8192}` (`21,824` verified synthetic trades), anchored to executed `recursive_whir_batch_v6` (`120`-bit `7.77 s`) and concurrent recovery matrix `C ∈ {1, 2, 4, 8}` (`C = 8` = `65,536` trades cleared in `62.16 s` & `1,064 vB` disprove vs. unfolded failure at SatsHedgeZero `C = 4` and Lightninger `C = 1`)

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned bundle commit:** `07cb0048101ba7749f17a1217bd5df0972eab818` (producer code commit `0a5ebc6fb46749346893619a57c92711173d8d65`)
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pinned Spartan-WHIR verifier:** `c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked externally)
- **Bundle digest (`bundle_content_sha256`):** `fa2199394beb9bfb47189a80e1b4f52d2cd1068bbfde4d8bc4fad9b5e4eef24a`
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Independent EspressoVM-16 4-Axis & Track Verdicts (`receipt.json`)

| Qualification Axis / Track | Independent Arena Verdict / Result | Grants PQ Security Certificate? |
|---|---|---|
| **Overall settlement-feasibility verdict** | **`SCALABLE_BATCH_AND_NATIVE_PQ_FRONTIER_ESTABLISHED_STOCK_WRAPPERS_CRYPTOGRAPHICALLY_UNVERIFIED`** | **No** |
| **Axis 1: Structural Compatibility** | **`PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY`** — exact 6-candidate identities verified; `0/40` published wrappers fit; `6/6` reduced wrappers fit `<= 3,600 B / 201 ops`; `19/19` Core 31.1 wrapper controls | **No** |
| **Axis 2: Measured Liveness (Independent Replay)** | **`PUBLISHED_CPU_N72_PASSES_95PCT_LB_AND_80W_GPU_CORRELATED_THERMAL_HYSTERESIS_QUALIFIED`** — `72/72` CPU `L80` control preserved; all `154` live 80 W GPU `liveness-v5` trials independently replayed; **`422 n=74` lag-1 autocorrelation `r_1 = +0.7019` (`N_eff = 18.4`, permutation `p = 0.003`, block-bootstrap CI95 `[0.3889, 0.7778]`, `M=8` campaign `0.1762`)**, priority **`224 n=74` (`71/72`, `56/56` cold-start non-`P8`, `183.99 claims/hr`, `M=16` steady `0.8374`)**; `v16` GPU gate preserved firmware protections (`nvidia-smi -pl` permission-blocked; `50/60/70 W` explicitly labeled projected) | **No** |
| **Axis 3: Conditional Settlement Safety** | **`CORRELATED_THERMAL_BATCHED_RECURSIVE_AND_PERSISTENT_PQ_FRONTIER_ESTABLISHED_CONDITIONAL_ON_HW_COUNTER_AND_FINALITY`** — **140 sorry-free Lean 4.19.0 theorems** across 18 modules (incl. `CorrelatedThermalBatch.lean`); standalone `pq_verify.py` verified Rust & Python `ML-DSA-44` + `SLH-DSA` certificates/handovers; SQLite WAL & simulated monotonic storage strictly non-hardware-backed | **No** |
| **Axis 4: Cryptographic Assurance** | **`UNVERIFIED`** — **`6/6` exact-identity stock-consensus reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates | **No** |
| **`native_consensus_comparator_track`** | **`ISOLATED_EXPERIMENTAL_PROTOTYPE_VERIFIED_STRICTLY_SEPARATE_FROM_STOCK_CORE_31_1`** — Core 31.1 rejects SegWit v2 P2MR (`bad-txns-nonstandard-inputs`); experimental 5-leaf P2MR engine (`86` blocks) verified batched stateful vs. stateless (`246 vs. 2,129 vB` pool-root; `+4.26% / +8.47%` at `K=8,192` direct-net), `OP_CTV` root-tamper rejection, SQLite WAL crash recovery, TPM 2.0 wear (`2.03 days` unbatched vs. `45.6–273.8 years` batched), and `4/4` concurrent recoveries | **No** |
| **`batch_dlc_settlement_track`** | **`BATCH_CONSERVATION_AND_K32_TO_K8192_FRONTIER_AUDITED_RECURSIVE_PROVER_MODELED`** — SatsHedgeZero & Lightninger `K = 32..8,192` (`21,824` trades); anchored to executed `recursive_whir_batch_v6` (`120`-bit `7.77 s`); `C = 8` concurrent disputes (`65,536` trades) clear both margins in `62.16 s` & `1,064 vB` disprove vs. unfolded failures at SatsHedgeZero `C = 4` & Lightninger `C = 1` | **No** |
| **Off-chain Spartan-WHIR verification (v1..v6)** | Pinned `whir-bitvm@c2060240` + `spartan-whir@14d6da4`: measured `80/100/120`-bit (`85.30M` gates, `1.271 GiB`, `7.770 s` garble+eval, `+1 sat` tamper rejected) and `511`-proof `K = 8,192` binary tree (`0.039 s`, `2,244 B` root, `260.4 MiB` RSS) vs. `MAX_SECURITY_BITS = 123` (`128`-bit rejected) and projected widened-digest `128`-bit & in-circuit IVC | **No** (off-chain proof layer only) |
| **Reproducible negative results** | **`33/33` negative controls verified (`NEG-01` through `NEG-33`)** | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
