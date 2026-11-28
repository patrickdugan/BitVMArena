# BVA-PROVERS handoff

Date: 2026-11-29. Report: [provers_redteam.md](provers_redteam.md). This file says what is
done, how far each piece was checked, and what is left.

## State of the repository

Commits on `main` (this work):

1. `94b3ba5` Add the shz-batcher and utxoref-v2 tracks
2. `7fe5a92` Add the shz-statement track and its probe
3. `e151b11` utxoref-v2: take the checkout and Node paths from the environment
4. `09a51ed` BVA-PROVERS: report and handoff

| Piece | Files | Built by | Checked by the lead session |
| --- | --- | --- | --- |
| `shz-batcher` | `corpus/bitvm_corpus/shz_batcher.py`, `corpus/tests/test_shz_batcher.py`, `corpus/examples/native/shz-batcher-core31.1.json` | lead session | written, run three times on Core 31.1 (11 of 11 each), audit clean, 8 tests pass including the live one |
| `utxoref-v2` | `corpus/bitvm_corpus/utxoref_v2.py` (1,046 lines), `corpus/tools/utxoref_v2_driver.cjs` (440), `corpus/tests/test_utxoref_v2.py`, `corpus/examples/native/utxoref-v2-core31.1.json` | subagent | re-run twice on Core 31.1 with identical outcomes, audit clean, 9 tests pass including the live one. Scoring of `settlement_keys_from_own_commitment` changed (contained by the graph verifier), `documented_by_target` added, hard-coded local paths removed. The driver's imports were checked (crypto, fs, path, readline and the target's modules). The module and driver were not read line by line |
| `shz-statement` | `corpus/bitvm_corpus/shz_statement.py` (486), `corpus/tools/shz_statement_probe/` (Rust, `src/main.rs` 1,004 lines), `corpus/tests/test_shz_statement.py`, `corpus/examples/native/shz-statement.json` | subagent | saved evidence audited clean, 12 offline tests pass, hard-coded local path removed. The claims behind B3, B4 and B5 were read in `relation/src/lib.rs` (lines 342-422, 548-601). The probe binary was not re-run and its source was not reviewed by the lead session |

All three tracks are registered in `corpus/bitvm_corpus/cli.py` (`TRACK_MODULES`). The full
offline suite passes with all three in place: `python -m unittest discover -s tests`, 196
tests, 19 skipped (the skipped ones need Core, Node, the probe binary or WSL).

Local setup used:

- Python `%LOCALAPPDATA%\Programs\Python\Python312\python.exe`, Core
  `%LOCALAPPDATA%\Programs\BitcoinCore\bitcoin-31.1\bin\bitcoind.exe`, Node
  `%LOCALAPPDATA%\Programs\nodejs\node.exe`.
- UTXO-Ref checkout at the pin: `%USERPROFILE%\wt\sr-utxoref` (`BVA_UTXOREF`).
- SatsHedgeZero checkout at the pin: `D:\shz\SatsHedgeZero` (other sessions build there; do
  not write into it).
- Probe build: `CARGO_TARGET_DIR=D:/shz/tmp/bva-probe-target cargo +1.99.0-x86_64-pc-windows-msvc
  build --release --locked` in `corpus/tools/shz_statement_probe` (297 s, 605 MB). Binary:
  `D:\shz\tmp\bva-probe-target\release\shz-statement-probe.exe`. One `execute` takes about
  274 s.

## Left to do

1. **Watch CI for these commits.** The `corpus` job runs the whole test directory on Python
   3.11 and 3.13 on Linux. The new code was run on Python 3.12 on Windows only.
2. **Review the two subagent-built tracks.** Read `utxoref_v2.py`, the driver and the probe's
   `main.rs`. Re-run the probe and compare with the saved evidence. Steps the driver
   assembles itself (forged disproves, the two collusion spends) are marked in each step's
   `source`; check that marking is complete.
3. **Campaign registry and docs.** Add a `BVA-PROVERS` entry to
   `campaigns/initial_campaigns.json` (targets and pins above, the three tracks and evidence
   files) and the two new evidence levels `target_code_regtest` and `target_code_native` to
   its `evidence_levels`. `BVA-UTXOREF` says "an on-chain BitVM challenge path need[s]
   separate evidence": point it at `utxoref-v2`. Update `docs/campaigns.md`, the README table
   and `corpus/docs/ROADMAP.md`.
4. **CI.** In `.github/workflows/ci.yml`:
   - add `shz-batcher`, `utxoref-v2` and `shz-statement` to the offline audit loop of the
     `corpus` job (`shz-statement.json` has no `-core31.1` suffix);
   - add `shz-batcher` to the run loop of `corpus-regtest` (it needs only Core);
   - `utxoref-v2` live needs a checkout of UTXO-Ref at `f848cbfb` and Node 24;
   - `tests/test_native.py` asserts `provenance["chain"] == "regtest"` for its track list, so
     do not add `shz-statement` there.
5. **Close the five `needs_new_clearing_proof` rows on Colab.** Rows
   `z0_and_batch_cash_shifted`, `vk_hash_passthrough`,
   `fabricated_batch_against_carried_channel`, `clearing_z0_fabricated` and
   `clearing_unsigned_rows` carry `colab_inputs` (z_0, expected z_K, rows, manifest,
   settlement). Proving runs on Colab through Antigravity, never on the laptop; the prompt
   must say "Lightninger in SatsHedgeZero".
6. **Hardened profile for `shz-batcher`.** The track has the as-built profile only. A
   hardened profile would show each fix closing its row: a disprove presigned by the
   committee to the pool, a payout leaf that also needs the operator's signature, the vault
   outpoint in the statement, a bond. The Arena's `bitvm3` track already has these as
   single-fix recipes.
7. **Fixes in the targets** (none made; both target repositories are untouched):
   - SatsHedgeZero: garble with `GarbleMode::new_with_seed` and a fresh 256-bit seed, hand
     evaluators `gate_hasher_seed()` only, never publish the seed (B1); presign the disprove
     output (B2); fill `assertion_txid`/`assertion_vout` (B3); chain each epoch to the
     previous epoch's state so `carry_in` and the batch range are proven (B4, B5); verify
     lane acks or state plainly who does (B6).
   - UTXO-Ref: fix the disprove's outputs at setup (U1); make `currentHeight` mandatory in
     the verifier (U2); have `verifyUtxoRefSettlementV2` take the keys, fee and windows from
     the caller's policy (U3).
8. **Disclosure.** The report is in a public repository. The batcher claim graph has run on
   regtest only; the live testnet4 settler does not use it. B1 applies to any gsv user that
   calls the `u64` seed constructor, which includes our other garbled claims: check
   `nova-bitvm3` M14 (`m14-claim`) and the In-and-Out-Burger and Cashu release instances for
   the same constructor and for published seeds.
9. **Not attacked yet:** the KeyAgentNet payment gate (the statement has no field for the
   request, so the first request citing a proven payment wins), the LNMarkets Nova batch, the
   UTXO-Ref Groth16 statement codec, the DLC adaptor and oracle code, the batcher's variant B
   (MuSig2 key path with `0x83` only), and the clearing joint statement's TapSighash, Secq
   and M17 folds.

## Cleanup

- `corpus/work/regtest/` holds the regtest datadirs of these runs (gitignored).
- `D:\shz\tmp\bva-probe-target` (605 MB), `D:\shz\tmp\bva-probe-out`,
  `D:\shz\tmp\bva-probe-build.sh` and `D:\shz\tmp\bva-probe-evidence.py` belong to the probe
  build and can be deleted once the probe has been re-run.
