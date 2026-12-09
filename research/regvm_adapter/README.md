# RegVM Adapter for BitVMArena (Verifier Zoo Comparator & PQAI Threat Gym)

Analytical comparator and executable stress-testing adapter propagating **REGVM-04** (native RegScript vs. BitVM3 garbled-verifier resource frontier) and **REGVM-09** (PQAI single and compound failure-oracle stress gym) into `BitVMArena`.

- **Execution Layer & Policy Discipline (per `AGENTS.md`):**
  - Preserves strict separation between **custody safety**, **unauthorized release**, and **legitimate completion**.
  - Explicitly tags evidence layers (`DEMONSTRATED` C11+Python/Lean vs. `CONDITIONAL` crypto assumptions vs. `SPECULATIVE` unactivated soft-fork rules).
  - Preserves all stock-consensus BitVM2/BitVM3 corpus receipts (`bitvm2-core31.1.json`, `bitvm3-m14-core31.1.json`, `ZOO-GARBLING-01`) untouched.
- **Shared RegVM Suite:** `patrickdugan/jurassic-bitcoin` (`research/regvm-suite-20261209`, `research/regvm-04`, `research/regvm-09`, `research/regvm-report`)

## Verifier-Zoo Resource Frontier Summary

| Verifier Workload | BitVM3 Garbled Circuit (Stock Consensus) | Native RegScript (`0xe8`, Candidate Soft Fork) | Frontier Verdict |
|---|---:|---:|---|
| Spartan-WHIR Control (Poseidon2, 80b) | `49.68M` nf / `758 MiB` | `~14.7M` work (`1,201` Poseidon2 perms) | **INFEASIBLE native RegScript** (`3,925×` Poseidon2 cliff) |
| Spartan-WHIR Trace-VM V2 Step | `492k–3.24M` nf / `7.9–49.5 MiB` | Hybrid: `282 vB` L1 tx-bind + step dispute | **FEASIBLE Hybrid** |
| **M31 + SHA-256 WHIR** (12-rd SC, 16 Q) | N/A | **`1,761 vB`** (`610 B` prog, `3,654` work, `0 B` annex) | **FEASIBLE Single Std Tx** |
| **M31 + SHA-256 Ligerito** (16-rd SC, 24 Q) | N/A | **`2,498 vB`** (`610 B` prog, `5,222` work, `0 B` annex) | **FEASIBLE Single Std Tx** |
| **M31 + SHA-256 FRI** (d=10, 32 Q) | N/A | **`3,013 vB`** (`303 B` prog, `4,581` work, `0 B` annex) | **FEASIBLE Single Std Tx** |
| Stwo Circle STARK S6 (M31, 35 Q) | `1.72B` nf / `27.53 GB` | `~75 kvB` projected (with SHA-256 replacement) | **FEASIBLE Std Tx Tight** |
| SP1 M14 BLAKE3 (KoalaBear, 94 Q) | `792.5M` nf / `12.68 GB` | `~285 kvB` projected (with SHA-256) | **Exceeds 400k WU Std Tx; Fits 4M WU Block** |

## Run Adapter Tests

```sh
python3 -m unittest discover -s research/regvm_adapter -v
```
