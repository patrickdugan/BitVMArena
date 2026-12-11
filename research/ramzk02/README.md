# RAMZK-02 Arena evidence gate

Date: 2026-12-11.

This companion pins the native RamFRI and ZetaProofs experiments in
`patrickdugan/zk-rusto-no-bitcoino` and audits their recorded costs and security
scope. The exact revision, source manifest and replay archive hashes are in
[UPSTREAM.json](UPSTREAM.json).

## Observed result

RamFRI's q=3 fixture has exact local-test constant 2/43. Its worst one-vertex
defect lies 43 symbols from the 52-symbol code. The independent-query schedule
needs 2,263 draws for a 2^-128 arithmetic target and opens all 52 symbols in
the recorded authenticated execution.

The native private matrix protocol accepts six honest fixtures. At dimension
four, the large-field Freivalds mode sends 345,111 bytes of prover messages;
eleven-prime CRT sends 2,460,100 bytes. All modes share the same signed 16-bit
input commitments for each dimension. The CRT mode adds 3,080 auxiliary bit
proofs to establish its hidden residue and quotient bounds.

The upstream receipt also runs sixteen adversarial controls. Its unit suite
checks the separate zero-challenge knowledge-error case explicitly.

## Gate behavior

`audit.py` verifies the upstream HEAD, recorded manifest and archive hashes,
every source hash, and all receipt hashes. Imported receipt bytes must match
that revision exactly. It then checks the finite tester threshold, the same
input comparison and the full proof-component counts.

The audit independently enumerates the squarefree divisors of the fixed
eleven-prime product to reconstruct Rmax/P. The field mode must report exactly
1/L. Positive native group-operation counters are required, and each recorded
adversarial control must pass. The test suite mutates the arithmetic error,
private range costs, input identity, native counters and security claims to
exercise these checks.

| Evidence | Execution layer |
|---|---|
| Upstream matrix proofs | Interactive native Ristretto255 commitments and Sigma protocols |
| Upstream RamFRI result | Exact finite linear algebra and authenticated native checks |
| This companion | Pinned receipt and scope audit |
| Full verifier in Bitcoin Script | Open |
| Full verifier as a garbled circuit | Open |
| Post-quantum private protocol | Open |

The archived JSON records measurements and transcript hashes. The interactive
protocol's privacy statement concerns an honest verifier; a receipt has no
transferable cryptographic proof-of-origin property. Discrete-log binding and
the sequential knowledge-extraction analysis set the computational security
scope.

## Replay

Check out the primary repository at the exact commit in UPSTREAM.json and
place it beside this checkout. The companion itself needs Python 3.11 or
newer. Replaying the native primary package also requires libsodium with the
Ristretto255 APIs.

```sh
python -m unittest discover -s research/ramzk02 -p 'test_*.py' -v
python research/ramzk02/audit.py --upstream ../zk-rusto-no-bitcoino --check research/ramzk02/results/audit.json
python research/ramzk02/bundle.py --check
```

CI checks out the primary revision explicitly and replays its unit tests,
deterministic receipts and archive. RAMZK-01 and its existing hash domain tags
retain their archived bytes. The new replay bundle contains this audit,
imported receipt copies and the exact upstream provenance record.
