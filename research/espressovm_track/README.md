# BitVMArena Independent Research Track: EspressoVM (EspressoVM-10)

Independently evaluates commit-pinned `EspressoVM` evidence bundles using
BitVMArena's own `PQ-RACE-03` conditional authorization framework
(`../pq_race_03/admission.py`) and independent arithmetic, simulation-hygiene,
Lean-axiom, Core-isolation, real-WHIR scope-separation, architectural,
fee-overhead, and policy-conformance checks.

## Pinned Input Bundle

- **Source repository:** `https://github.com/patrickdugan/EspressoVM`
- **Source branch:** `research/espressovm-09-architecture-20261209`
- **Pinned bundle commit:** `b679cf62373b7aa4ffd25f5bcffbe6a4d8c5aac9` (code commit `4a2d930270fad8577289069ed0c5dc9f1f1a8ae0`)
- **Upstream PQSB pin:** `3580b122962cca4089b92ae11cbd0ab1791682c5`
- **Pinned Spartan-WHIR verifier:** `c206024010dd04d505f89e2802d5b4b87a0e8574` (`whir-bitvm`, GPL-3.0-only, invoked externally)
- **Pin manifest:** [`pinned_bundles/PIN_MANIFEST.json`](pinned_bundles/PIN_MANIFEST.json)

## Core Guarantee: Fail-Closed Rejection of Unsupported Qualification Claims

The Arena evaluator (`evaluator.py`) verifies the bundle's SHA-256, Git blob
SHA-1, and canonical `bundle_content_sha256` digest, then **ignores any
self-reported `VERIFIED` or passing-test claims** from the implementation
repository. Regression mutants (`test_espressovm_track.py`) enforce fail-closed
rejection of:
- Forged `VERIFIED` / all-checked PQ-RACE manifests (even if conditional Lean arrangement lemmas are falsely flagged unconditional)
- Upstream hardware extrapolations mislabeled as locally measured rates
- Idealized QROM query complexity claimed as concrete quantum security
- Illustrative QROM exposure-window ratios misclassified as demonstrated attacks
- Off-chain Spartan-WHIR proof verification missing strict separation from on-chain settlement enforcement
- Over-limit Script resources (`> 201` ops) and Lean `sorryAx` contamination

## Independent EspressoVM-10 Verdicts & Measurements (`receipt.json`)

| Evidence Layer / Metric Axis | Independent Arena Result | Grants PQ Security Certificate? |
|---|---|---|
| **Settlement-feasibility verdict** | **`CONDITIONALLY_FEASIBLE_AT_L80_EQ_GPU_ONLY_CRYPTOGRAPHICALLY_UNVERIFIED`** | **No** |
| **Model, static accounting & simulation audit** | `20` published profiles (`0/40` wrapper fits), `616/1,388` feasible (`338` grouped-tag), `0/104` draw-by-draw parity mismatches, `BEST=1 == BEST=0` zero recovery, measured workstation rates strictly separated from upstream extrapolations | **No** |
| **Lean 4.19.0 theorems** | `57` audited theorems across 10 modules (`ArrangementBounds.lean` + `ScriptRefinement.lean` hashed), `0` `sorry`, `0` custom axioms, allowed axioms only | **No** (conditional on `CryptoAssumptions` & Core external) |
| **Native Core 31.1 regtest** | `12/12` boundaries (`4` model/Core disagreements), `19/19` full-size wrapper refinement controls (`10` positive, `8` negative, `1` `MINIMALIF` divergence), `20` liveness/deadline/censorship trials (`9/9` standalone `L64/L72/L80` confirmed, `4` reduced `L64-eq/L72-eq` confirmed, `5` `DEADLINE_FAILURE`, `2` live censorship runs including **`260,000 sat` custody loss** on disprove censorship) | **No** |
| **Off-chain Spartan-WHIR proof verification** | `4/4` pinned `whir-bitvm@c2060240` tests passed (`1.17 GiB` RSS): `52,006,551` nonfree gates (`793.56 MiB`, `85.14 s` garble+eval, `18/18` mutations rejected) & `224,662,387` nonfree gates (`3.35 GiB` implied, `224.52 s` execute, `7/7` mutations rejected) | **No** (off-chain proof layer only) |
| **PQ-RACE cryptographic qualification** | **`6/6` reduced dual-pool wrappers `UNVERIFIED`**, `0` `CONDITIONAL_PASS`, `0` `VERIFIED`, `0` native PQ certificates | **No** |
| **Architectural comparison & fee overhead** | `5` architectures compared (`taproot_keypath_quantum_safe = false`, in-script multi-watcher P2WSH infeasible at `8,066 B / 609 ops`, decoupled blocked by front-running, segregated vaults `3.0×` capital); monolithic `n=74` is `8.68×` honest vB vs. vanilla BitVM3 and `6.36×` honest / `7.11×` dispute vB vs. soft-fork comparator | — |
| **Reproducible negative results** | `10/10` negative controls verified (`NEG-01` through `NEG-10`) | — |

## Replay

From `research/espressovm_track/`:

```sh
python3 -m unittest discover -s . -p "test_*.py" -v
python3 evaluator.py --check receipt.json
```
