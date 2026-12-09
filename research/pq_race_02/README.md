# PQ-RACE-02: conditional terminal-policy assurance

Extends PQ-RACE-01 on its existing research branch. The Lean source states that any accepted terminal route conforms to a fixed policy, conditional on complete route coverage, enforcement of every route guard, and independent soundness of surviving guards. No native refinement is implied. The completeness flag alone cannot discharge the coverage premise. Settlement availability is unmeasured.

Local Python 3.13.5: 5/5 new tests and 10/10 PQ-RACE-01 tests passed. Exhaustive finite model: six guard types, 64 route subsets, up to two distinct routes, both completeness values, and eight nonconforming guard valuations. 4,160 inventories, 33,280 valuations, 12,768 certified valuations, zero certificate violations. These are model counts, not empirical probabilities.

Read-only connector recount of five pinned Core 31.1 reports at 2953eed03fccf30e0545f147ff4f2be35baa7dc3: 198 unique-within-track cases, 203 funding events, 433 confirmations, 120 rejections. All five match recorded summaries under the source counting convention (relay rejection with subsequent block acceptance is excluded from rejected transactions). Every track remains UNVERIFIED for PQ authorization. No fresh Core execution or transaction validation was performed. The Python byte-pin metadata adapter has a negative pin test but was not locally run on the full native receipts; the connector independently inspected their contents and reported blob identities. The full Arena test suite was not executed locally.

## Replay

From this directory, Python >=3.11:

    python ../pq_race_01/audit.py --test
    python verify.py --test
    python verify.py > replay.json
    cmp replay.json model_receipt.json
    python verify.py --native-root ../../corpus/examples/native > native-replay.json
    lean Authorization.lean

Lean 4.19.0 is pinned to match the sibling LeanBitVM work. No local Lean executable was available; theorem compilation remains pending until a kernel run succeeds. The local container could not resolve github.com, so repository publication uses the GitHub connector. Native evidence must stay separate from synthetic evidence. Next: establish independent coverage and semantic guard proofs for each owned isolated-regtest fixture, and independently assess legitimate completion.
