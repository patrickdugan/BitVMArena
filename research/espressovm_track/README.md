# BitVMArena Independent Research Track: EspressoVM (EspressoVM-12)

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and fail-closed compositional 4-axis verification
(`bitvm-arena-espressovm-verdict-v4`), including exact 6-candidate identity
enforcement, independent raw-trial replay of Kaplan-Meier survival curves,
Clopper-Pearson 95% CIs, and 5-stage settlement latencies, 82-theorem Lean
small-step/multi-claim auditing, multi-process CFT disclosure-service verification,
WHIR streaming v2 backpressure checks, and epistemic provenance auditing.

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned bundle commit:** `5707b7374a0c5ca84ad3c46a9aecb794a4b7e1b6` (producer code commit `fd51679ce2389e7aba3b53a5cc80327984913247`)
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pinned Spartan-WHIR verifier:** `c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked externally)
- **Bundle digest (`bundle_content_sha256`):** `34f22402b03f9658ae61c9b3cc4360b72f090bf5481143647e7a59d19be55fa2`
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Core Guarantee: Fail-Closed Compositional 4-Axis Discipline

The Arena evaluator (`evaluator.py`, schema `bitvm-arena-espressovm-verdict-v4`)
verifies the bundle's SHA-256, Git blob SHA-1, canonical `bundle_content_sha256`,
and exact 6-candidate identities (`EXACT_CANDIDATE_IDENTITIES`), **ignores any
self-reported `VERIFIED` or pre-aggregated summary claims**, and replays all raw
trial, Lean axiom, disclosure-service, and WHIR metrics independently.

Regression mutants (`test_espressovm_track.py`, 20 tests) enforce fail-closed
rejection of:
- Candidate renaming, substitution, or parameter tampering (`EXACT_CANDIDATE_IDENTITIES`)
- Forged `VERIFIED` / all-checked PQ-RACE manifests
- Missing `SmallStepSettlement.lean` / `multi_claim_isolation_censored_a_safe_b` / `regtest_260000_sat_censorship_regression` theorems or Lean `sorryAx`
- Tampered Clopper-Pearson 95% CIs, tampered Kaplan-Meier survival curves, dropped raw trials, or inconsistent 5-stage settlement latency sums in `liveness-v3`
- False Byzantine-fault-tolerance claims (`byzantine_fault_tolerance_achieved = true`) on the `N=3, Q=2` CFT multi-process disclosure service
- Mislabeled hardware extrapolations, unsupported concrete quantum security, or illustrative exposure ratios claimed as demonstrated attacks
- WHIR v2 missing data-oblivious ciphertext parity, missing backpressure telemetry, or illegal on-chain custody certification claims
- Consensus comparator omitting shared transaction-inclusion assumptions across both stock-consensus and soft-fork architectures

## Independent EspressoVM-12 4-Axis Verdicts & Measurements (`receipt.json`)

| Qualification Axis / Layer | Independent Arena Verdict / Result | Grants PQ Security Certificate? |
|---|---|---|
| **Overall settlement-feasibility verdict** | **`COMPOSITIONAL_CONDITIONAL_SAFETY_ONLY_CONTENDED_LIVENESS_CRYPTOGRAPHICALLY_UNVERIFIED`** | **No** |
| **Axis 1: Structural Compatibility** | **`PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY`** — exact 6-candidate identities verified; `0/40` published wrappers fit; `6/6` reduced wrappers fit `<= 3,600 B / 201 ops`; `19/19` Core 31.1 wrapper controls | **No** |
| **Axis 2: Measured Liveness (Independent Replay)** | **`PREREGISTERED_CONTENDED_HOST_SURVIVAL_CHARACTERIZED_BELOW_95PCT_LB_NO_RELIABILITY_GUARANTEE`** — independently replayed `90/90` `liveness-v3` trials (all contended host; `n >= 72` all-success dedicated required for `CI_lo > 0.95`): `published_L80_standalone_cpu_60s` `30/30` (CI `[0.8843, 1.0000]`, signing `p50 = 5.894 s`, disclosure `81 ms`, inclusion `26 ms`, complete ex-proof `6.651 s`); `reduced_224_n74_L79eq_gpu_30s` (`180 MHz P8`) `2/30` (CI `[0.0082, 0.2207]`, `28` censored); `reduced_422_n74_L80eq_gpu_30s` (`180 MHz P8`) `0/30` (CI `[0.0000, 0.1157]`, `30` censored) | **No** |
| **Axis 3: Conditional Settlement Safety** | **`COMPOSITIONAL_SMALLSTEP_SAFETY_CONDITIONAL_ON_INCLUSION_MARGIN_CFT_QUORUM_AND_DESTINATION_BINDING`** — **82 sorry-free Lean 4.19.0 theorems** across 13 modules (`SmallStepSettlement.lean` small-step transitions, reorg eviction, 9-step `260k` censorship trace, concurrent multi-claim isolation), live 3-process CFT (`N=3, Q=2`) disclosure service with HMAC-SHA256 binding + blind-rollback negative control, and consensus comparator v3 confirming inclusion assumptions apply to BOTH stock and soft-fork architectures | **No** |
| **Axis 4: Cryptographic Assurance** | **`UNVERIFIED`** — **`6/6` exact-identity reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates | **No** |
| **Off-chain Spartan-WHIR verification (v1 + v2)** | Pinned `whir-bitvm@c2060240`: native fast-path pre-check (`2.65 ms` honest / `0.47 ms` mutated reject); matched chunk-batched streaming (`225,126,203` exact ciphertexts = `3.3546 GiB`, `data_oblivious_ciphertext_parity = true`, `GARBLER_PRODUCER_BOUND`); `64 MiB` channel eliminates producer stalls (`0.0 ms`) at `316.7 MiB` peak RSS (`11.85×` below materialized buffer) | **No** (off-chain proof layer only) |
| **Reproducible negative results** | **`16/16` negative controls verified (`NEG-01` through `NEG-16`)** | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
