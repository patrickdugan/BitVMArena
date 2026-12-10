# BitVMArena Independent Research Track: EspressoVM (EspressoVM-11)

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and independent arithmetic, simulation-hygiene,
Lean-axiom, Core-isolation, Clopper-Pearson CI, replicated-disclosure,
multi-round streaming Spartan-WHIR scope-separation, architectural,
fee-overhead, and policy-conformance checks.

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned bundle commit:** `259ed99c5f00f38f35aea2b41fd63b4460b96099` (producer code commit `e77e8673fd0199b3a68bbb40dba86163224f52d1`)
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pinned Spartan-WHIR verifier:** `c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked externally)
- **Bundle digest (`bundle_content_sha256`):** `16d96a69ad93dc24c70034566548467d57f1ebc39dd3acc12fd04d191de134a3`
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Core Guarantee: Fail-Closed 4-Axis Qualification Discipline

The Arena evaluator (`evaluator.py`, schema `bitvm-arena-espressovm-verdict-v3`)
verifies the bundle's SHA-256, Git blob SHA-1, and canonical
`bundle_content_sha256` digest, **ignores any self-reported `VERIFIED` or
passing-test claims** from the implementation repository, and emits **four
strictly separated independent axes** so neither structural feasibility,
small-sample liveness confirmations, Lean conditional safety theorems, nor
off-chain WHIR streaming verification can silently promote cryptographic
assurance.

Regression mutants (`test_espressovm_track.py`, 16 tests) enforce fail-closed
rejection of:
- Forged `VERIFIED` / all-checked PQ-RACE manifests (even if conditional Lean arrangement lemmas are falsely flagged unconditional)
- Missing `regtest_260000_sat_censorship_regression` or EspressoVM-11 Lean safety/replicated-quorum theorems
- Tampered Clopper-Pearson 95% CIs or unsupported guaranteed-reliability claims on small samples
- Missing or bypassed rollback / split-brain negative controls in `replicated_disclosure_audit`
- Upstream hardware extrapolations mislabeled as locally measured rates, idealized QROM query complexity claimed as concrete quantum security, or illustrative exposure ratios misclassified as demonstrated attacks
- Off-chain multi-round streaming Spartan-WHIR missing statement-digest binding, mutation rejection, ciphertext-byte parity, or strict separation from on-chain settlement enforcement
- Over-limit Script resources (`> 201` ops) and Lean `sorryAx` contamination

## Independent EspressoVM-11 4-Axis Verdicts & Measurements (`receipt.json`)

| Qualification Axis / Layer | Independent Arena Verdict / Result | Grants PQ Security Certificate? |
|---|---|---|
| **Overall settlement-feasibility verdict** | **`CONDITIONAL_SAFETY_ONLY_REQUIRES_INCLUSION_MARGIN_AND_QUORUM_CRYPTOGRAPHICALLY_UNVERIFIED`** | **No** |
| **Axis 1: Structural Compatibility** | **`PASS_STANDARD_P2WSH_REDUCED_POOLS_ONLY`** — `0/40` published wrappers fit; `6/6` reduced wrappers (`n=74/56/48`) fit `<= 3,600 B / 201 ops`; `19/19` Core 31.1 full-size wrapper controls verified (`10` positive, `8` negative, `1` `MINIMALIF` divergence) | **No** |
| **Axis 2: Measured Liveness** | **`OBSERVED_UNDER_CONTENTION_WITH_TAIL_DEADLINE_CENSORING_NO_RELIABILITY_GUARANTEE`** — EspressoVM-11 `liveness-v2` grouped CUDA on contended shared host (`15` trials, `0` dedicated unloaded): `2/2` published `L80` anchors; `4/4` `224 n=74 L79-eq` (`5.77–17.72 s`, Clopper-Pearson 95% CI `[0.3976, 1.0000]`); `3/4` `422 n=74 L80-eq` (`10.66–67.97 s`, CI `[0.1941, 0.9937]`, `1` tail miss at `300.4 s` / `42.95B` tries); `2/2` tight `30 s`; `3/3` stress censored (`4` total right-censored) | **No** |
| **Axis 3: Conditional Settlement Safety** | **`CONDITIONAL_ON_INCLUSION_MARGIN_ROLLBACK_FREE_QUORUM_AND_DESTINATION_BINDING`** — `69` audited Lean 4.19.0 theorems across `12` modules (`0` `sorry`, `0` custom axioms), including `contested_recovery_preserves_principal`, tightness lemmas, `regtest_260000_sat_censorship_regression`, and `ReplicatedDisclosure` (`2Q > N` consistency separated from availability; 1-replica rollback & split-brain negative controls); `6` architectures compared (`0` achieve stock-consensus permissionless PQ slashing; soft fork strictly flagged separate) | **No** |
| **Axis 4: Cryptographic Assurance** | **`UNVERIFIED`** — **`6/6` reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates; quantum-claim hygiene verified (`0/104` simulation parity mismatches, `BEST=1 == BEST=0`) | **No** |
| **Off-chain Spartan-WHIR proof verification** | Pinned `whir-bitvm@c2060240`: `4/4` upstream tests (`25/25` mutations rejected) + EspressoVM-11 multi-round streaming `GarbleMode+EvaluateMode` (`225,126,451` nonfree gates, `225,126,203` exact ciphertexts / `3.3546 GiB`, `360,864 KiB` peak RSS, statement-digest binding enabled, honest accepted, wrong statement digest & mutated `round0_opening` rejected with garbled `reject_label`, `60.39 s` unloaded) | **No** (off-chain proof layer only) |
| **Reproducible negative results** | **`13/13` negative controls verified (`NEG-01` through `NEG-13`)** | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
