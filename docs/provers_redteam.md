# BVA-PROVERS: the Arena against the SatsHedgeZero and UTXO-Ref provers

Date: 2026-11-29. Three new corpus tracks aim the Arena at the code that turns a proof into a
Bitcoin payment in two of our projects. Handoff for the remaining work:
[provers_redteam_handoff.md](provers_redteam_handoff.md).

## Targets (pinned)

| Target | Repository and commit | What was attacked |
| --- | --- | --- |
| SatsHedgeZero DLC batcher | `patrickdugan/SatsHedgeZero` `a852b320f0a9940b6ba23607537f4e4192197979` | the BitVM3 claim graph (`research/lightninger_dlc_batcher/src/bin/dlc_batcher.rs`), its garbled Groth16 instances (`research/lightninger_dlc_batch_gc`), and the settlement relation the SP1 guest commits (`relation/src/lib.rs`) |
| SatsHedgeZero V3 clearing | same commit | the Nova clearing step (`research/lightninger_bitvm3_clearing/src/clearing_step.rs`) and the statement built from its output |
| UTXO-Ref V2 referee | `patrickdugan/UTXO-Ref` `f848cbfb61fb8cec5988227887594054669ec292` | the signed-state settlement verifier and the BitVM assertion graph (`bitvm3/utxo_referee/utxoref_v2.js`, `bitvm_assertion_graph_v2.js`, `bitvm_trace_v2.js`) |

## What ran

| Track | Evidence level | Rows | Result | Evidence |
| --- | --- | ---: | --- | --- |
| `shz-batcher` | `arena_reconstruction_regtest`: Arena rebuilt the graph from the target's regtest keys and recorded instances, and checked every script and claim id against the target's recorded `claim_graph.json` before funding | 11 | 11 of 11 met on Bitcoin Core 31.1; 24 transactions confirmed, 12 refused; audit 0 problems | `corpus/examples/native/shz-batcher-core31.1.json` (`0424e37f…`) |
| `utxoref-v2` | `target_code_regtest`: the target's own JavaScript built and signed the transactions through a Node driver; Arena's Core judged them | 13 | 13 of 13 met on Core 31.1; 12 confirmed, 17 refused; audit 0 problems | `corpus/examples/native/utxoref-v2-core31.1.json` (`18d5de5c…`) |
| `shz-statement` | `target_code_native`: a Rust probe called the target's relation functions and checked single clearing steps on a test constraint system | 29 | 24 executed, 5 source readings; 15 mutations accepted, 7 refused; audit 0 problems | `corpus/examples/native/shz-statement.json` (`afb8ec60…`) |

Nothing was proved: no Nova fold or compression, no SP1 execution, no garbling. The garbled
circuit was not re-run; `shz-batcher` uses the labels and label hashes the target recorded.
Nothing was broadcast outside owned regtest nodes.

A row's `expected` outcome was written from the source before the run. A row that says an
attack succeeded means Core confirmed the attacking transaction against the target's graph as
built, or the target's own function accepted the mutated input.

## Findings

New findings first, then what the runs confirm of weaknesses the targets already document.

### SatsHedgeZero batcher

**B1. The watcher can compute the reject label of an honest claim from the garbling seed, and
take the claim.** New.
- gsv's `GarbleMode::new(capacity, seed: u64, ..)` seeds one ChaCha20 stream with the 64-bit
  seed. The first 128-bit draw is the gate hasher's salt and the second is the Free-XOR
  offset Δ (`garbled-snark-verifier` f80c364, `src/circuit/modes/garble_mode.rs:99-104`).
  Every wire's two labels differ by Δ.
- The target's evaluator derives its gate hasher from the same seed
  (`dlc_batch_gc/src/main.rs:149`), and each recorded instance publishes `garbling_seed`.
- From seed 101 the track computes Δ `1a5a6d899a198bd2184a55b1655ea5dc`. XOR with the honest
  instance's evaluated accept label gives `d6939e3e2cb8f9f0e546c0babed0d624`, whose SHA-256 is
  the hash in the honest claim's disprove leaf (`25ce3da9…`). The same computation on seed 202
  gives the wrong-statement instance's accept label hash (`87f6ba08…`).
- On Core: the watcher's disprove of the honest claim with that label confirmed, to the pool
  (`seed_reject_label_grief`, the operator's payout then `missing-inputs`) and to the
  watcher's own script (`seed_reject_label_theft`, 2,764 sats).
- Even if only the salt were handed over, the salt is a check value for a 64-bit seed, so Δ
  has at most 64 bits of security. gsv has `new_with_seed([u8; 32])` and `gate_hasher_seed()`
  for this.

**B2. Whoever signs the disprove names its output.** New for this target (Arena recipe
`disprove_watcher_redirect`; IOB finding 8). The disprove leaf is
`SHA256 <H(reject)> EQUALVERIFY <W> CHECKSIG` and nothing presigns its output. On a false
claim the watcher's disprove to its own script confirmed (2,764 sats, the pool gets nothing).
With B1 the watcher needs no false claim.

**B3. Nothing ties a statement to one vault.** New. The 304-byte statement has
`assertion_txid` and `assertion_vout`, and `guest_statement` sets both to zero
(`relation/src/lib.rs:593,599`). Every vault has the same script. The honest instance and
claim id paid out of two vaults (`statement_replayed_on_second_vault`, 5,528 sats for one
settlement). This row scores on a second vault the pool funds, so under the fixed-target rule
it is a calibration control: the committee's bookkeeping is the only thing that stops it.

**B4. `carry_in` is whatever the manifest says, and the pool reimburses it.** New.
`check_settlement` pays `collateral + carry_in + net` (`lib.rs:401`). `carry_in` enters the
manifest hash and nothing else; each epoch's batch chain starts from zero with no
previous-epoch root (`lib.rs:557-560`). The probe raised account 3's `carry_in` by 50,000:
`guest_statement` accepted, the settlement pays account 3 70,036 instead of 20,036, and
`fronted` goes from 0 to 50,000, which is the amount the claim graph reimburses from the pool.
The pool committee has to check every carry against the previous epoch off-chain before it
presigns a claim.

**B5. One set of venue batches supports any number of statements.** New. `epoch_id` and
`event_id` are manifest fields that are never compared with the batch sequence numbers. The
recorded batches 306..313, with the same z_0, z_K and clearing proof, gave a second accepted
statement under epoch 314 with other outpoints (`same_batches_other_epoch`). Changing
`epoch_id`, `event_id` or `network` alone is refused only because the recorded settlement's
OP_RETURN carries the old manifest hash; with the marker rewritten all three are accepted.

**B6. A fabricated batch against a carried channel is accepted.** The probe added batch 314
moving 15,000 from a carried channel to account 1 with no lane acknowledgement: the clearing
step's constraints are satisfied, the chain matches, and `fronted` is 14,920. No code checks
lane acks (source reading `lane_acks_never_verified`). The clearing doc's "Proven vs assumed"
table states that the rows are assumed to be what the venue did; what is new is the amount
the pool then reimburses. Closing this row end to end needs a new clearing proof (not run).

**B7. A winner can be moved to `carried` and left out of the settlement.** Account 7 (net
+80) moved from the accounts to `carried` with its exact net: accepted, and the settlement
neither spends its account nor pays it. Its +80 then depends on a later epoch's `carry_in`,
which B4 shows is not proven. The account keeps its own refund path.

Confirmed, already documented by the target (`docs/SHZ_DLC_BATCHER.md` §6 and §8,
`docs/SHZ_CLEARING_CIRCUITS.md` §1):
- the committee can pay an undisputed claim to itself after the window (T3;
  `committee_repays_itself`, 2,764 sats);
- a false claim is paid when the watcher has no label within 6 blocks (T2 and the one-watcher
  assumption; `tables_withheld_past_window`). The target records 1,218 to 1,277 s per
  evaluation; at a 600 s block interval six blocks arrive within that time 1.8% to 2.2% of
  the time, before any delay in streaming the tables;
- the relation accepts the settlement with every witness stripped, and no check that it
  confirmed (no SPV in the guest);
- z_0 is the verifier's input, not part of the clearing-only commitment; rows are assumed;
- the guest copies the SHA-256 of the prover's clearing key into `verifying_key_hash` and
  compares it with nothing (`sp1/program/src/main.rs:48-81`), so each verifier must pin
  `c660c21a…`.

Held on Core: a wrong label or a label one bit off fails `OP_EQUALVERIFY`; a relayer's
rewrite of the payout and the operator's rewrite of the claim fail `Invalid Schnorr
signature`; the payout before 6 blocks is `non-BIP68-final`. Refused by the relation: a
payout one sat off, a changed batch net, a carried net that differs from its rows, an unknown
network.

Arena's static check of this graph shape (`native assess`) lists eight exposed recipes:
`labels_offchain_withheld`, `garbling_unchecked`, `proof_replay_across_vaults`,
`disprove_censored_by_miner`, `single_watcher_disprove`, `claimant_unbonded`,
`disprove_watcher_redirect`, `desk_key_retained`.

### UTXO-Ref V2

**U1. A disprove pays the whole vault to the challenger, and the payees get nothing.** New as
a measured outcome. `buildBitvmDisproveV2` sends the assertion output, minus a fee the
challenger picks, to a script the challenger picks, with no CSV. On a trace with a gate fraud
the disprove confirmed (50,600 of 51,000 sats to the challenger) and the settlement was then
`missing-inputs`. The target's notes say a fraudulent trace is refused before funding; this is
what happens if one is funded.

**U2. The library accepts a stale signed checkpoint unless the caller passes a height.** A
checkpoint 21 blocks old against a 6-block maximum age passed `verifyUtxoRefSettlementV2` and
`verifyBitvmAssertionGraphV2` without `currentHeight`, and was refused with it
(`utxoref_v2.js:207`). The live testnet4 driver requires `--current-height`, so this is a
fail-open default for any other caller.

**U3. `verifyUtxoRefSettlementV2` alone does not bind the signer keys, fee or windows.** It
rebuilds the commitment from the settlement's own `commitment.core` (`utxoref_v2.js:626-633`)
and accepted a settlement naming a forger's keys. Contained: the target calls it only from the
graph functions, and `verifyBitvmAssertionGraphV2` refused both forged objects ("settlement
signer keys do not match the assertion tree"). Scored as stopped by the target's verifier.

Confirmed, already documented by the target (`PILOT_MERGE_NOTES.md`, BVM-2 and BVM-6):
- nobody broadcasts the settlement for the recovery window and the operator sweeps the vault
  (50,500 sats);
- the operator alone re-signs the recovery to another script at another fee (49,000 sats).
  The driver also produced a second complete graph that `verifyBitvmAssertionGraphV2`
  accepts, because the challenger's signature covers the settlement sighash and not the
  recovery path;
- operator and challenger together: the operator hands over the unrevealed terminal-wire
  preimage and the challenger sweeps in the first block, with no window (50,600 sats); or
  both sign the settlement leaf to their own script after the window (50,000 sats).

Held on Core: disproving an honest trace (`OP_EQUALVERIFY`), a relayer's rewrite of a
disprove or of the settlement (`Invalid Schnorr signature`), recovery before its window
(`non-BIP68-final`), and replaying epoch N's settlement witness on the epoch N+1 vault
(`Witness program hash mismatch`).

## Reproduce

From `corpus/`, with Bitcoin Core 31.1:

```sh
export BITVM_ARENA_BITCOIND=/path/to/bitcoin-31.1/bin/bitcoind
python -m bitvm_corpus native run --track shz-batcher --output shz-batcher.json
python -m bitvm_corpus native audit shz-batcher.json

export BVA_UTXOREF=/path/to/UTXO-Ref        # checked out at f848cbfb; BVA_NODE if node is not on PATH
python -m bitvm_corpus native run --track utxoref-v2 --output utxoref-v2.json
python -m bitvm_corpus native audit utxoref-v2.json

# shz-statement: build the probe once (about 5 minutes, 600 MB target directory)
cargo build --release --locked --manifest-path tools/shz_statement_probe/Cargo.toml
export BVA_SHZ_PROBE=/path/to/shz-statement-probe
export BVA_SHZ_ARTIFACTS=/path/to/SatsHedgeZero/research/lightninger_dlc_batcher/artifacts/regtest
python -m bitvm_corpus native run --track shz-statement --output shz-statement.json
python -m bitvm_corpus native audit shz-statement.json
```

Offline: `python -m unittest discover -s tests` audits the three saved evidence files.

## Limits

- `shz-batcher` is Arena's reconstruction; the target's Rust did not build these
  transactions. The reconstruction equals the target's recorded vault script, both claim
  scripts and both claim ids, and uses the target's regtest keys.
- B1 was shown on the two recorded instances. No new instance was garbled.
- B4 to B7 are verdicts of the target's relation and step circuit on inputs without
  witnesses. Five rows need a new clearing proof to be complete end to end; their records
  carry the inputs for a Colab run. Whether traders' `SIGHASH_SINGLE|ANYONECANPAY` signatures
  survive a rewritten marker was not tested.
- The KeyAgentNet payment gate, the LNMarkets Nova batch, the Groth16 statement codec and the
  DLC adaptor code in UTXO-Ref were surveyed and not run.
