# RAMZK-06 Companion Report (`BitVMArena`)

## Summary

This companion package audits the pinned RAMZK-06 primary release (`patrickdugan/zk-rusto-no-bitcoino@77749a2fc4935f3a83cb6ba973e2775d83b0452e`, bundle SHA-256 `3c301c7a6903ddfd592cacb4d07bd3e2582cf10bb5dfc8931540bc4a68db0bdb`), evaluates 10 RAMZK-06 verifier Boolean kernels on BitVMArena's unmodified `corpus/bitvm_corpus/gc.py:Circuit` IR, and verifies 15 negative mutation/evidence-gate tests.

## Audited Primary Claims (`results/audit.json`)

- **Objective A (Memory Ceiling)**: All 4/4 RAMZK-05 OOM targets proved live with Full-ZK well under the 19 GiB WSL2 RAM budget and verified in cold pure-CPU (`CUDA_VISIBLE_DEVICES=""`) unmodified `ethereum/spartan-whir@14d6da42`:
  - `zeta_n128_crt`: `2,777,203` cons, `val_dom = 2^24`, `6,704.75 MiB` HWM, cold verify `216.41 ms`.
  - `same_block_b32`: `6,852,265` cons, `val_dom = 2^25`, `13,653.29 MiB` HWM, cold verify `114.79 ms`.
  - `multi_block_b16`: `4,482,620` cons, `val_dom = 2^25`, `12,931.47 MiB` HWM, cold verify `89.28 ms`.
  - `multi_block_b32`: `7,655,916` cons, `val_dom = 2^25`, `14,112.02 MiB` HWM, cold verify `340.36 ms`.
- **Objective B (End-to-End GPU Full-ZK)**: Verified RTX 5080 Full-ZK staged proving (`multi_block B=1`: `setup = 2.99 s` [`4.39×` vs CPU, `5.53×` vs transparent GPU], `27` GPU MMCS commits, `4` resident GPU DFT $\to$ MMCS handoffs, `578.0 MiB` peak VRAM, cold unmodified upstream pure-CPU verification `711.42 ms`, `tamper_rejected = true`), with host 15 W GPU power-cap boundary explicitly documented.
- **Objective C (128-Bit Classical Security)**: Verified `12/12` paired `116`-bit Quintic vs `128`-bit `Poseidon12OcticEngine` proofs (`JohnsonBound` + `UniqueDecoding`, `178`-bit attainable classical security) with quantum BHT collision security strictly separated at **`123.95 bits`**.
- **Objective D (Batch-Clearing Application Arithmetic)**: Verified matched `direct`/`field`/`crt` Full-ZK proofs across `n ∈ {8, 16, 32, 64}` with identical public commitments (`Com_pre`, `Com_E`, `Com_post`), zero-wrap bounds strictly below $P_{\text{KB}}/2$, `field` crossover at **`n = 16`**, and both `field` (`-27.8%`) and `crt` (`-22.9%`) beating `direct` at **`n = 64`** while dropping `padded_cons` from $2^{22} \to 2^{21}$.

## Evaluated RAMZK-06 Boolean Verifier Kernels (`results/boolean_costs.json`)

Execution layer: **`evaluated_boolean_circuit`** (`corpus/bitvm_corpus/gc.py:Circuit`). Garbling table generation (`garbling_executed: false`) and Bitcoin Script dispute/settlement execution (`bitcoin_script_dispute_executed: false`) are explicitly excluded.

| Kernel | Inputs (bits) | Wires | AND Gates | XOR Gates | NOT Gates | Conditional Half-Gate Table (128-bit labels) | Valid / Invalid Tests |
|---|---:|---:|---:|---:|---:|---:|---:|
| `poseidon8_digest_eq` (`116`-bit control) | `496` | `3,623` | `759` | `1,704` | `664` | `24,288 B` | `3` / `4` |
| `poseidon12_digest_eq` (`128`-bit upgrade) | `744` | `5,435` | `1,139` (`1.50×`) | `2,556` | `996` | `36,448 B` | `3` / `4` |
| `koalabear_quintic_add` ($F_P^5$) | `465` | `5,154` | `1,104` | `2,910` | `675` | `35,328 B` | `3` / `3` |
| `koalabear_octic_add` ($F_P^8$) | `744` | `8,247` | `1,767` | `4,656` | `1,080` | `56,544 B` | `3` / `3` |
| `koalabear_quintic_mul_x5_p_x2_m1` ($F_P^5$) | `465` | `542,979` | `145,269` | `357,632` | `39,613` | `4,648,608 B` | `2` / `2` |
| `koalabear_octic_mul_x8_m3` ($F_P^8$) | `744` | `1,387,422` | `371,366` (`2.56×`) | `914,580` | `100,732` | `11,883,712 B` | `2` / `2` |
| `batch_clearing_conservation_solvency_n8` | `960` | `7,877` | `1,567` | `4,942` | `408` | `50,144 B` | `1` / `2` |
| `batch_clearing_conservation_solvency_n16` | `1,920` | `16,149` | `3,175` | `10,318` | `736` | `101,600 B` | `1` / `2` |
| `batch_payment_statement_b16` | `4,352` | `14,447` | `4,351` | `0` | `5,744` | `139,232 B` | `1` / `2` |
| `batch_payment_statement_b32` | `8,704` | `28,965` | `8,703` | `0` | `11,558` | `278,496 B` | `1` / `2` |

### Key Verifier Boolean Cost Finding
Upgrading the verifier arithmetic from `116`-bit `PoseidonQuinticEngine` ($F_P^5$, 8-elem digest) to `128`-bit `Poseidon12OcticEngine` ($F_P^8$, 12-elem digest) increases exact extension-field multiplication Boolean AND gates by **`2.5564×`** (`145,269 -> 371,366` AND gates) and Merkle digest equality AND gates by **`1.5007×`** (`759 -> 1,139` AND gates). Meanwhile, payment-batch statement checking scales strictly linearly at **`272` AND gates/payment** (`8,703` AND gates for `B = 32`), and batch-clearing conservation + solvency checking requires only `3,175` AND gates at `n = 16`.
