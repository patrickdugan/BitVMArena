# BitVMArena Independent Research Track: EspressoVM

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and independent arithmetic, Lean-axiom,
Core-isolation, fee-overhead, and policy-conformance checks.

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned commit:** `620c991d54798b39541ce3eee33a6beaf76696b7`
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Core Guarantee: No Self-Certification

The Arena evaluator (`evaluator.py`) verifies the bundle's SHA-256, Git blob
SHA-1, and canonical `bundle_content_sha256` digest, then **ignores any
self-reported `VERIFIED` or passing-test claims** from the implementation
repository. Every reduced wrapper's PQ-RACE evidence is audited against
underlying Lean, Core, disclosure-authority, and quantum-bound obligations.
A planted regression test (`NEG-06-anti-self-certification-rejection`) confirms
that a forged bundle claiming `VERIFIED` across all six wrappers is still
downgraded to **`UNVERIFIED`** (`0` native PQ certificates granted).

## Independent Verdicts & Measurements (`receipt.json`)

| Evidence Layer / Metric Axis | Independent Arena Result | Grants PQ Security Certificate? |
|---|---|---|
| **Model & static accounting** | 20 published profiles checked, `0/40` direct wrapper fits, `616/1,388` reduced feasible (`338` grouped-tag), 65,793 numeric encodings, 32 holding-policy valuations, 0 disclosure-model violations | **No** |
| **Lean 4.19.0 theorems** | `38` audited theorems, `0` `sorry`, `0` custom axioms, allowed axioms only (`propext`, `Quot.sound`) | **No** (Core & QROM external) |
| **Native Core 31.1 regtest** | 12/12 semantic boundary controls (`4` model/Core consensus disagreements, `1` policy/consensus split), BitVM3 + WHIR + L64 honest/reorg & disprove/recovery lifecycle controls passed under standard policy | **No** (L64 low-cost control only; `0` reduced dual-pool runs) |
| **PQ-RACE cryptographic qualification** | **`6/6` reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates | **No** |
| **Legitimate completion** | `UNMEASURED` for all 6 reduced dual-pool wrappers; separated from custody safety on censored control | — |
| **Fee overhead (BitVM3 + WHIR)** | `8.68×` honest vB vs. vanilla BitVM3 (`4,287` vs. `494` vB); `6.36×` honest / `7.11×` dispute vB vs. soft-fork comparator | — |
| **Reproducible negative results** | `6/6` negative controls verified (`NEG-01` through `NEG-06`) | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
