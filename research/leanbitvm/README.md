# LeanBitVM: finite security envelopes (BVA-LPDE-01)

Research prototype inspired by LeanPDE's solver-generated, kernel-checked
numerical certificates (https://leandojo.org/leanpde.html). No PDE dependency is
needed for the first discrete problem. This is an additional evidence lane;
it changes no live settlement logic, scorer, campaign gates or native receipts.

Base Arena revision: 2953eed03fccf30e0545f147ff4f2be35baa7dc3.
Read docs/architecture.md and corpus/docs/BITVM3.md before selecting a boundary.

## Run

Use Python 3.11+ and a trusted Lean 4.19.0 executable (the local lean-toolchain
file pins the elan toolchain). From this directory:

```sh
python -m unittest -v
lean Envelope.lean
python certify.py --window 7 --data 1 --evaluation 2 --broadcast 1 --inclusion 2 --out /tmp/bva-lpde-pass
python certify.py --window 6 --data 1 --evaluation 2 --broadcast 1 --inclusion 2 --out /tmp/bva-lpde-boundary
```

The numbers above are invented fixtures, not timing measurements. The strict
case passes the mathematical bound only if the four upper bounds sum to
less than the payout window. The inclusive model is explicitly opt-in:
`--boundary inclusive` represents Arena's synthetic challenge endpoint,
not a Bitcoin confirmation race.

Each fresh output directory contains the exact Lean source and SHA-256
receipt, plus the Lean log if executed. Exit 0 means the bound passed after
checking; exit 1 means the kernel checked a failing bound; exit 2 means no
kernel verdict was established. A BOUND_PASS is a conditional mathematical
claim, not a security verdict. The tool trusts the host-selected Lean binary
and its standard library. Keep the model, input, receipt and toolchain identity
under evaluator control; do not consume agent-generated proof source.

## What the theorems mean

- strict_sound / inclusive_sound: componentwise delay bounds imply the sum
  bound; no stochastic independence is assumed. Data readiness, evaluation,
  broadcast and confirmation must account for all elapsed time.
- quorum_contains_honest: if the enforced threshold exceeds a bound on
  compromised distinct identities, a qualifying quorum contains at least one
  honest identity. This assumes authenticated distinct identities and does not
  establish that the honest signer verifies the correct statement.
- union_mass / covered_bad_mass: on a finite list of nonnegative weighted
  joint worlds, the mass of a covered bad event is at most the sum of the
  covering event masses, regardless of their dependence. A normalized risk
  interpretation additionally requires a justified nonzero denominator,
  complete event coverage, and justified weights. The correlated fixture is
  not an estimate from Arena's planted scenarios.

## Evidence contract and next work

Before applying these lemmas to a native case, bind the application and
immutable funded target to a pinned receipt; derive the real payout boundary
from the actual graph; justify the availability of a valid challenge path and
each latency bound; compare the predicted case against Core. Count missing or
unbounded premises as unresolved. A measured latency is not by itself a
worst-case bound. A finite set of red-team trajectories does not establish
a real-world event probability.

Next: a typed receipt adapter for the existing native tracks, a formal
state-transition/authorization bridge, and a finite partition of joint setup
and watcher failure domains with conservative, independently justified mass
bounds. Only after those bridges are proved can the resulting quantitative
envelope bound unauthorized principal. Keep legitimate completion and diverted
principal separate. ZK soundness, public-input binding, garbling correctness,
consensus, data availability and liveness assumptions keep their own evidence
gates. For private computational statements the runtime proof requirement
remains.

Initial implementation status: Lean proof and CLI regression source supplied.
No local Lean toolchain was available to the authoring environment; build and
regression status must be established by independent execution. No native
receipt was regenerated.

## BVA-LPDE-02: fixed-target settlement certificates

The LPDE-01 hosted LeanBitVM and full Arena workflows passed at
be2812fa9b871e1f4429223516c4efee94a77736.

From this directory (trusted installed dependencies and checkout):

```sh
PYTHONPATH=../../src:../../corpus python -m unittest -v
lean Settlement.lean
PYTHONPATH=../../src python trace_adapter.py --out /tmp/lpde-settlement
PYTHONPATH=../../corpus python native_inventory.py ../../corpus/examples/native/bitvm3-core31.1.json --expected-sha256 <evaluator-pinned-sha256> --out /tmp/lpde-native.json
```

The settlement certificate takes independently replayed synthetic trajectories
and checks their policy fields (including the exact arithmetic witness),
observed finalization phase, timing, unauthorized principal, diverted principal
and exposure cap. The host fixes the scenario and profile before replay; the
original funded target is never replaced by the claim. UTF-8 string identities
are encoded injectively as natural numbers. The Lean proof partitions an
unauthorized payout into an early release, an invalid proved release, or an
invalid mature uncontested release. It proves a one-shot capital cap and its
nonnegative weighted sum across arbitrary joint worlds. These are conditional
model theorems and observed-score certificates; they do not prove that every
Python execution refines the model. The score projection and deterministic
replay remain trusted. Legitimate completion and frozen principal remain
separate replayed metrics, not newly Lean-proved quantities.

The native inventory requires an evaluator-pinned file digest, audits the
complete BitVM3 catalog and binds each original vault to its recorded funding
transaction, output index, amount and script. It retains native outcomes
separately. It does not authenticate chain inclusion or convert a native attack
outcome into a synthetic capital loss; griefing and bond failures are different
from principal release. A source- and receipt-pinned transaction-graph-to-policy
refinement is required before applying the Lean exposure theorem to native
settlement. Recorded confirmation and liveness observations do not supply
worst-case bounds.

LPDE-02 has been submitted for hosted CI. No new local Lean or Core execution
was performed. The new workflow retains generated settlement certificates and
the offline inventory if those stages execute.
