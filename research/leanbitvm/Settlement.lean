import Lean

/-! Independent exact policy and exposure model for one-shot Arena settlement.
    Host replay supplies the event facts; no claim of Python refinement. -/
namespace LeanBitVM

structure Statement where
  outpoint : Nat
  authority : Nat
  context : Nat
  program : Nat
  recipient : Nat
  amount : Nat
  a : Nat
  b : Nat
  c : Nat
  modulus : Nat
  result : Nat
  deriving DecidableEq, Repr

def valid (target claim : Statement) : Bool :=
  decide (claim = target ∧ claim.modulus > 0 ∧
    (claim.a * claim.b + claim.c) % claim.modulus = claim.result)

structure Observation where
  target : Statement
  claim : Statement
  payout : Bool
  proven : Bool
  mature : Bool
  deriving Repr

def early (o : Observation) : Bool :=
  o.payout && !(o.proven || o.mature)

def proofFailure (o : Observation) : Bool :=
  o.payout && o.proven && !valid o.target o.claim

def challengeFailure (o : Observation) : Bool :=
  o.payout && !o.proven && o.mature && !valid o.target o.claim

def failure (o : Observation) : Bool :=
  early o || proofFailure o || challengeFailure o

def bad (o : Observation) : Bool :=
  o.payout && !(valid o.target o.claim && (o.proven || o.mature))

/-- Every unauthorized modeled payout is covered by one of the three
    disjoint failure classes. Proof failure describes a violated binding
    after a response; challenge failure describes invalid timeout payment. -/
theorem failure_exact (o : Observation) : bad o = failure o := by
  cases hp : o.payout <;> cases hr : o.proven <;>
    cases hm : o.mature <;> cases hv : valid o.target o.claim <;>
    simp [bad, failure, early, proofFailure, challengeFailure, hp, hr, hm, hv]

def unauthorized (o : Observation) : Nat :=
  if bad o then o.claim.amount else 0

def diverted (o : Observation) : Nat :=
  if o.payout && decide (o.claim.recipient ≠ o.target.recipient)
  then o.claim.amount else 0

def exposure (o : Observation) : Nat :=
  if failure o then o.target.amount else 0

/-- The original funded target caps the loss under the one-shot value model. -/
theorem exposure_sound (o : Observation)
    (h : o.claim.amount ≤ o.target.amount) :
    unauthorized o ≤ exposure o := by
  unfold unauthorized exposure
  rw [failure_exact o]
  cases hf : failure o <;> simp [hf, h]

/-- Conditional safety: the abstract settlement guards imply zero loss.
    Each guard needs an independent implementation/liveness argument. -/
theorem guarded_zero (o : Observation)
    (he : early o = false) (hp : proofFailure o = false)
    (hc : challengeFailure o = false) : unauthorized o = 0 := by
  unfold unauthorized
  rw [failure_exact o]
  simp [failure, he, hp, hc]

structure WeightedObservation where
  weight : Nat
  obs : Observation

def weightedLoss : List WeightedObservation → Nat
  | [] => 0
  | w :: ws => w.weight * unauthorized w.obs + weightedLoss ws

def weightedExposure : List WeightedObservation → Nat
  | [] => 0
  | w :: ws => w.weight * exposure w.obs + weightedExposure ws

/-- Finite joint-world loss bound with arbitrary nonnegative weights.
    Probability estimates, completeness of worlds and normalization are
    deliberately separate from this arithmetic certificate. -/
theorem weighted_sound (ws : List WeightedObservation)
    (h : ∀ w ∈ ws, w.obs.claim.amount ≤ w.obs.target.amount) :
    weightedLoss ws ≤ weightedExposure ws := by
  induction ws with
  | nil => simp [weightedLoss, weightedExposure]
  | cons w ws ih =>
    have hcap := h w (by simp)
    have htail : ∀ v ∈ ws, v.obs.claim.amount ≤ v.obs.target.amount := by
      intro v hv
      exact h v (by simp [hv])
    have hhead := Nat.mul_le_mul_left w.weight (exposure_sound w.obs hcap)
    exact Nat.add_le_add hhead (ih htail)

#print axioms failure_exact
#print axioms exposure_sound
#print axioms guarded_zero
#print axioms weighted_sound

end LeanBitVM
