# BitVM Arena Verifier Zoo

A Circom-zoo-style registry for circuit implementations and their verification obligations. This is a sibling of the protocol corruption corpus. Circuit correctness, garbled evaluation and funded settlement have separate evidence levels.

## Inventory

The first scheme is the V2 authenticated Spartan-WHIR trace VM for the SHZ k=1 relation. Its upstream Rust checkout is pinned at [c2060240](https://github.com/patrickdugan/zk-rusto-no-bitcoino/tree/c206024010dd04d505f89e2802d5b4b87a0e8574/integrations/bitvm3-nova/whir-bitvm). Arena references the existing GPL-licensed implementation in its own repository rather than copying it into this package. No compiler or cryptographic primitive is reimplemented.

| Coverage group | Targets |
| --- | ---: |
| V2 transition kinds | 6 |
| Generic memory/transcript opcode coverage | 15 |
| Authenticated ROM-pinned opcode coverage | 15 |
| Existing fixed-family specializations | 3 |
| Test-only SET_CONST_U0 and PROOF_READ_WORD variants | 2 |
| Complete macro variants, including retired constant-only wrapper | 4 |
| Planned ASSERT_U_EQ_MEM specialization and proof-read macro | 2 |
| Total | 47 |

A target is a coverage unit; several targets use the same circuit implementation. There are six stress axes per target (282 open cells), with separately catalogued formal models, runtime profiles and protocol obligations. An upstream sample or passing replay suite cannot close every cell that references it. In particular, the eight-step test-only SET_CONST macro is distinct from the proof-read local candidate.

The whole-verifier M14 historical control is registered against the existing corpus track and its exact source pin. More proof schemes require their own source identity, adapter, expected verdicts and held-out fixtures. The registry does not treat M14 and Spartan-WHIR as interchangeable statements or proof systems.

## Run

Python 3.11+, standard library:

```sh
python verifier_zoo/zoo.py list
python verifier_zoo/zoo.py plan > /tmp/verifier-zoo-plan.json
python -m unittest discover -s verifier_zoo/tests -v
```

The offline tests audit selected public receipt fields from eleven upstream runs/profiles and reject altered expected outcomes, missing receipts and provenance mismatches. Those samples retain their original upstream source revisions; this is an offline audit of log-derived data, not new circuit execution.

For independent execution, prepare a clean, disposable checkout of the pinned source above, with its locked Cargo dependencies available. The runner verifies HEAD and the two pinned Git blobs, builds a selected test binary, hashes that binary before and after execution, verifies the expected result and exports only scoped metrics. Cargo is offline by default; `--allow-fetch` explicitly permits dependency retrieval. Use a dedicated CPU host with enough RAM and disk. The runner has timeouts and two build jobs, but does not provide a hard memory or OS sandbox boundary.

```sh
python verifier_zoo/zoo.py replay \
  --source /path/to/disposable/zk-rusto-no-bitcoino \
  --suite proof-read-local --suite set-constant-local \
  --out /tmp/zoo-local.json

python verifier_zoo/zoo.py replay \
  --source /path/to/disposable/zk-rusto-no-bitcoino \
  --suite all --out /tmp/zoo-full.json
```

The replay command is opt-in. It never uses a wallet, node, transaction or live settlement backend. A temporary build directory and separate transient scratch directory for each suite keep generated data outside the source tree. Raw test logs, labels, witnesses and ciphertexts are excluded from exported Arena receipts. Use an independent OS sandbox for stronger isolation. Failure reports retain the suite and bounded error information; empty and zero-test successes are rejected.

## Current upstream anchors

| Measurement | Scope | Result |
| --- | --- | --- |
| TRACE-08D | SET_CONST_U0 local | 2,489,380 to 492,002 non-free gates |
| TRACE-08E | eight-step SET_CONST macro | 164,691,888 to 52,312,944 actual ciphertext bytes |
| TRACE-08G | PROOF_READ_WORD local | 2,489,380 to 1,209,706 non-free gates |
| TRACE-07E | complete compact/streaming runtime | 88,404 and 85,060 KiB peak process RSS |
| TRACE-08C | constant-only wrapper | failed advancement threshold |
| TRACE-08F | abstract decoded-state equations | 8 Lean declarations; Rust refinement open |

The primary pinned source's dedicated proof-read, opcode, pinned-ROM, shared-path and V2 parity suites passed upstream. Its broad verifier suite [failed](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/48079586384) because `trace06b_terminal_manifest` required `TRACE06B_MANIFEST_OUT` at line 109. Do not claim the entire upstream suite is green.

## Stress-test expansion

For each new implementation or opcode coverage cell, freeze a source revision, scheme/relation/profile, input ABI and independently chosen expected result. Run honest/native parity, coherent semantic negatives, canonical encoding/boundary checks, context authentication, resource measurements and fresh garbling parity. Keep different measurements (estimated bytes, actual serialized ciphertext, total setup volume, process memory and native execution time) in separate fields. For a macro, check all local transitions, linkage, endpoints and the unchanged comparison arm.

Assign complete semantic fixture families to calibration or held-out splits before extending the matrix. Repeated public fixtures measure regression and performance; fresh independent fixtures measure broader coverage. Keep unsupported cells explicitly open. The existing corpus tracks assess protocol and funded effects separately, with the original funded target preserved. The formal model layer only supplies theorem-level claims under its stated assumptions.

This folder changes neither the existing campaign registry nor the production verifier. It does not authorize mainnet execution, prove malicious-garbler correctness, establish data availability, or solve late funded circuit selection.

## Replay 01 and scoped sample coverage (2026-12-09)

The initial zoo's 10 offline tests passed on both Python 3.11 and 3.13 at
`be1194b61421e19f4607279832d29694948902d6`; the existing Arena workflow
also passed all eight jobs. See [baseline CI evidence](evidence/offline_ci_baseline.json)
and [the hosted run](https://github.com/patrickdugan/BitVMArena/actions/runs/48093707736).
The archived CI receipt is log-derived; original artifact ZIPs were not independently hashed.

`matrix.py` maps receipt samples to individually named target/axis cells using
an explicit scope contract. It never closes a stress cell. The initial
contracts cover 26 distinct cells; 256 have no mapped sample. In particular,
the local proof-read and set-constant circuits still need independent fresh
garbled evaluation coverage. Pooled opcode-family controls are not assigned
to individual opcode cells without per-case evidence.

```sh
python verifier_zoo/matrix.py > /tmp/zoo-coverage.json
python verifier_zoo/matrix.py --replay-receipt /tmp/zoo-local.json > /tmp/zoo-coverage-with-replay.json
```

An imported replay receipt is content-checked against the exact catalog pin,
named suite and prior deterministic summary. It is not authenticated by that
check; use evaluator-owned receipts or independently verified CI provenance.

[Replay 01](https://github.com/patrickdugan/BitVMArena/actions/runs/48210422625)
registers authentication-cost, set-constant-local, proof-read-local and
constant-macro-0 at the existing source pin. The dedicated research-branch
workflow uses a disposable checkout and temporary build/output directories;
a fresh replay is intentionally launched by the workflow commit. Further
execution remains opt-in. The replay and new matrix tests are pending at this
handoff. This runner has timeouts, not a hard memory or OS sandbox boundary.

## Replay 01 results and Replay 02 registration (2026-12-09)

[Replay 01](https://github.com/patrickdugan/BitVMArena/actions/runs/48210422625)
passed all four independently executed suites at Arena source
`a9f13740b7482e22351dfc8be4d443774f72ddb6`, upstream source
`c206024010dd04d505f89e2802d5b4b87a0e8574`. Six Arena implementation,
catalog, evidence, test and workflow blobs match the executed source.
All four runs used the same recorded test executable SHA-256
`023d325a6594f02187b83971e498f53c9c91fc1c247e740bbb5a18d261a17924`.
The locked dependency file SHA-256 was
`f7ca01d137ac6b46bf9e01b2dd91d66bed0828725be25e2b5c10d760f47e7ef4`.

| Suite | Reproduced result | Execution seconds |
| --- | --- | ---: |
| Authentication cost | 8 valid / 8 negative; all four gate counts matched | 0.225 |
| SET_CONST_U0 local | 8 valid / 56 negative; 492,002 candidate gates | 28.369 |
| PROOF_READ_WORD local | 30 valid / 44 negative; 1,209,706 candidate gates | 38.069 |
| SET_CONST macro, window 0 | Four fresh garblings; 52,312,944 candidate ciphertext bytes | 51.874 |

Timings exclude compilation. Fifteen offline tests passed in the replay
preflight, and the report-head dedicated Python 3.11/3.13 workflow
48210517893 passed. [Hosted execution evidence](evidence/replay01_hosted.json)
archives selected log-derived JSON with source and binary provenance;
the original artifact ZIP was not independently downloaded or hashed.
Nineteen stress cells have independently replayed sample evidence, all
282 remain open for qualification.

The next revision checks the exact step, PC, opcode, implementation family,
gate count and estimated bytes for all 16 local operation-ledger rows before
crediting any per-opcode coverage. It maps honest parity and cost evidence
to six individually sampled pinned opcodes, adding 12 mapped cells (38
mapped upstream, 244 with no mapped sample). Macro-level negative checks
cannot credit per-opcode negative or fresh-garbling coverage. The archived
Replay 01 receipt remains compatible; operation-ledger receipts now require
the more detailed local summary.

[Replay 02](https://github.com/patrickdugan/BitVMArena/actions/runs/48211615387),
registered at `65aea3c85fc8e341b543ba0e44033d832be25471`, selects the remaining
seven suites: opcode families, pinned ROM, both operation ledgers, both
retired ROM-constant contrasts and the unchanged macro control. It combines
the new receipts with Replay 01 under the same unchanged upstream and
catalog pins. Eighteen offline tests and the seven replay suites are pending
at registration. This completes the registered replay inventory if all
suites pass; fresh fixture generation and per-opcode broader stress testing
remain separate work.

## Replay 02 complete; independent fixture panel registered (2026-12-09)

[Replay 02](https://github.com/patrickdugan/BitVMArena/actions/runs/48211615387)
passed 7/7 suites at Arena commit `65aea3c85fc8e341b543ba0e44033d832be25471`.
Combined with Replay 01, all 11 registered public-fixture suites have executed
in Arena. The eighteen-test preflight passed. Source blobs, binary digests,
lockfile digest and both receipts are retained in the
[Replay 02 evidence](evidence/replay02_hosted.json). Original artifact ZIP
bytes were not independently downloaded or hashed.

The opcode-family suite reproduced 131 positive and 286 negative checks;
pinned ROM reproduced 131 positive and 174 negative checks. Both ledgers
matched all sixteen local rows. The retired ROM-constant contrasts retained
their negative efficiency conclusions. The unchanged macro control matched
8,274,971 non-free gates. Combined coverage is 38/282 independently replayed
sample cells; 244 cells lack mapped samples and all 282 remain open.

[ZOO-FIXTURES-01](fresh_fixtures/README.md) freezes a new independent Arena-authored
test harness against the unchanged upstream pin. It selects two historical
public proof roots, covers all fifteen memory opcode families and the five
other transition kinds, and selects eight additional late sites per root.
The registered inventory is 56 sites, with honest, recomputed incorrect
successor-step and code-path controls; memory sites have both generic and
ROM-pinned arms. Late sites are new selections, not fresh proof roots.
The disposable checkout receives a single test-only overlay; source and
overlay/binary digests and per-process peak RSS are recorded. GNU time
measures the process peak; this is not an aggregate memory sandbox.
The five new offline audit regressions use explicitly synthetic receipts.

Panel implementation at `5f186696bc7ba576ace78fdc70b57e6ac5aaf8b0`;
[hosted CI](https://github.com/patrickdugan/BitVMArena/actions/runs/48218722601)
queued at registration. No panel execution or new coverage credit is claimed
until the independently audited receipt passes. Full verifier security,
funded verdict binding and production qualification remain separate.
