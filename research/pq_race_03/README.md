# PQ-RACE-03: setup authorization evidence

## Question

Can a BitVM settlement retain transaction-binding authority when the ordinary
ECC keys used in its setup ceremony cease to be trustworthy? This is a
defensive assurance model. It creates no keys, signatures, transactions, or
network traffic. It does not simulate key recovery or estimate attack costs.

A surviving guard must actually bind every authorized outcome to the funded
policy. A conditional guard pass requires evidence of consensus support,
transaction binding and a security bound appropriate for the deployment. The
PQSB profile additionally requires complete one-time signing history and an
applicable disclosure-lifetime bound. SHRINCS compact requires durable state
and an adequate signing budget. Its stateless fallback is a separate route.
All alternative routes need a surviving binding guard; a missing inventory
is unverified. The checker cannot certify evidence supplied as true, and a
conditional pass says nothing about legitimate completion.

## Source review and scope

- Arena BitVM2 fixture source: [pinned revision](https://github.com/patrickdugan/BitVMArena/blob/2953eed03fccf30e0545f147ff4f2be35baa7dc3/corpus/bitvm_corpus/bitvm2.py),
  blob 3d9aa3e7a584c208e7f8a6c4c303165507fa55c6. Its header explicitly documents
  merged and omitted paths and a single test key standing for MuSig2 n-of-n.
  The fixture cannot establish complete upstream route coverage.
- Arena BitVM3 fixture source: [pinned revision](https://github.com/patrickdugan/BitVMArena/blob/2953eed03fccf30e0545f147ff4f2be35baa7dc3/corpus/bitvm_corpus/bitvm3.py),
  blob adb2326a4e4814b9237fd5c13c3dc08b90fd6a07. Its header describes a NUMS
  Taproot graph with ordinary transaction-signature checks and a toy garbled
  circuit. A native receipt under normal consensus does not establish PQ
  transaction binding. These reviews do not claim upstream implementation flaws.
- PQ-RACE-02 [pinned bundle](https://github.com/patrickdugan/BitVMArena/tree/83288dac2d672de15068727d1e2607b7ba0fc43e/research/pq_race_02),
  [hosted verification](https://github.com/patrickdugan/BitVMArena/actions/runs/48268089436):
  Lean kernel check and replay of all five pinned saved metadata reports passed.
  Native PQ refinement remains open.

External design references reviewed 2026-12-09 (not vendored; revisions not pinned):
[Espresso PQSB](https://github.com/EspressoSystems/PQSB),
[authors' technical description](https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228),
[SHRINCS draft](https://github.com/SHRINCS/shrincs-bip),
[SHRINCS announcement](https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8),
[BIP 360](https://bitcoin.org/bip/360/),
[quantum attack resource estimates](https://arxiv.org/abs/2612.13694).

## Candidate research lanes

**Current-consensus PQSB.** Investigate whether a finite settlement graph can
retain complete, independently checked authorization under the intended
one-time disclosure model. Require full issuance records including unused
alternatives, independent transaction and successor binding, an applicable
security bound over the actual disclosure lifetime, complete route coverage,
and consensus/relay and legitimate-completion evidence. The published
standard-relay PPT design uses 201 counted operations; integration has no
established remaining operation budget. A long-lived presigned graph is
outside the short mempool-exposure interpretation without further analysis.
The paper's mathematical formalization does not certify the full scripts.

**Future consensus SHRINCS.** Investigate a hypothetical native signature
opcode with an output type lacking ECC-only key-path authority (e.g. proposed
P2MR). Require the exact opcode and output semantics, durable monotonic
signing state, a sufficient signing budget, independent treatment of recovery,
complete route coverage and measured legitimate completion. BIP 360 alone
does not provide PQ signatures. Both proposals remain experimental.

No candidate passes the native admission gate on these sources. No script or
wallet integration is included. All fixture evidence labels are planted model
inputs. Classical forgery budgets are not quantum security bounds. Data
availability, proof soundness and garbling integrity are distinct obligations.

## Reproduction

Python 3.11+, standard library:

    python admission.py --test
    python admission.py > /tmp/pq-race-03.json
    cmp receipt.json /tmp/pq-race-03.json

Local Python 3.13.5: 7/7 tests passed. The deterministic receipt covers 15
invented fixtures (4 conditional passes, 6 blocked, 5 unverified) and 540
single-guard evidence assignments (4 conditional passes, 460 blocked, 76
unverified). These counts are combinatorial model coverage, not risk rates.
No native or cryptographic execution; no new Lean theorem. No existing
campaign is modified.

SHA-256 of locally tested source:
87d6d83e8a8afc97457f8b3119246645ecfc1bd55fd832a756bc6569bb5ea157
SHA-256 of locally generated receipt:
fcd3a1b755529e8dcf37a9f63fe456cc38c0ade547ceade47a386674b87ad976
