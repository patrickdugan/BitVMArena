# RAMZK-01 Boolean verifier kernels

This companion evaluates local verifier circuits for the RamFRI and ZetaProofs
CPU study. [UPSTREAM.json](UPSTREAM.json) pins the source package, its complete
receipt manifest and its reproducibility archive. The circuits reuse Arena's
existing `corpus/bitvm_corpus/gc.py:Circuit` class without changing it.

## Replay

From the BitVMArena repository root, with Python 3.11 or newer:

```sh
python -m unittest discover -s research/ramzk01 -p 'test_*.py' -v
python research/ramzk01/gate_kernels.py --check research/ramzk01/results/gates.json
```

The companion workflow also checks out the exact upstream commit and replays
its tests and six deterministic receipts. This binds the circuit work to a
specific version of the arithmetic and coding study.

## Executed results

| Kernel | AND | XOR | Conditional half-gate table bytes |
|---|---:|---:|---:|
| Binary vertex parity, degree 8 | 0 | 7 | 0 |
| Dual-GRS equations, degree 8, F257 | **933** | **2,517** | **29,856** |
| Modular dot product, length 8, F257 | 4,064 | 9,637 | 130,048 |
| Modular dot product, length 8, modulus 65521 | **12,583** | **30,581** | **402,656** |

Canonical input range checks are included. The conditional byte estimate uses
two 128-bit labels per AND, or 32 bytes. The circuit evaluator checks real input
bits; this pass has not run garbling or a Bitcoin dispute for these kernels.

The GRS circuit checks the unweighted sum and weights 0 through d-1. The
reference code uses weights 1 through d. Subtracting its first equation from
its second gives the circuit's second equation, so both accept the same local
code. This choice permits the compiler to fold the zero coefficient.

The modular dot-product circuits reject noncanonical field encodings. The
tests exhaust all triples of representable bit patterns for several small
moduli, validate two-term accumulation and check random deterministic fixtures
for the larger fields. All five companion tests pass.

## Cost and security scope

Gate counts cover local arithmetic and canonical input checks. Complete
statement binding, range-to-integer linkage, challenge generation and SHA-256
Merkle verification require additional circuits. In particular, the upstream
authenticated RamFRI fixture uses 349 SHA-256 calls, or 936 compression blocks,
whose gate costs are absent from this table. No total WHIR comparison follows
from these local kernel counts.

The upstream study proves an algebraic oracle error bound for ZetaProofs and
records finite code distance for RamFRI. Full zero-knowledge and post-quantum
protocol proofs remain open. Conditional garbling byte counts here use the
existing Arena label width and carry no independent post-quantum claim.

The existing Arena core suite passed 41 tests and skipped 9 that require the
optional ControlArena SDK. The new companion workflow runs its own kernels and
the pinned upstream CPU suite without optional dependencies.
