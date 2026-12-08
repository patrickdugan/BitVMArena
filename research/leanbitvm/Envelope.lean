import Lean

/-! LeanPDE-inspired exact finite certificates.
    This is an abstract research model, not a Bitcoin consensus verifier. -/

namespace LeanBitVM

structure Latency where
  dataReady : Nat
  evaluation : Nat
  broadcast : Nat
  inclusion : Nat
  deriving Repr

def total (b : Latency) : Nat :=
  b.dataReady + b.evaluation + b.broadcast + b.inclusion

def strictCheck (b : Latency) (window : Nat) : Bool :=
  decide (total b < window)

def inclusiveCheck (b : Latency) (window : Nat) : Bool :=
  decide (total b ≤ window)

/-- Upper bounds can be combined even when the stages are dependent. -/
theorem total_le (actual bound : Latency)
    (hd : actual.dataReady ≤ bound.dataReady)
    (he : actual.evaluation ≤ bound.evaluation)
    (hb : actual.broadcast ≤ bound.broadcast)
    (hi : actual.inclusion ≤ bound.inclusion) :
    total actual ≤ total bound := by
  unfold total
  omega

/-- Strict inequality is the conservative native race convention:
    a same-height competing payout has no guaranteed ordering. -/
theorem strict_sound (actual bound : Latency) (window : Nat)
    (hd : actual.dataReady ≤ bound.dataReady)
    (he : actual.evaluation ≤ bound.evaluation)
    (hb : actual.broadcast ≤ bound.broadcast)
    (hi : actual.inclusion ≤ bound.inclusion)
    (hc : strictCheck bound window = true) :
    total actual < window := by
  have h : total bound < window := of_decide_eq_true hc
  exact Nat.lt_of_le_of_lt (total_le actual bound hd he hb hi) h

/-- Inclusive convention for the synthetic Arena challenge deadline.
    It must never be substituted for a native confirmation race. -/
theorem inclusive_sound (actual bound : Latency) (window : Nat)
    (hd : actual.dataReady ≤ bound.dataReady)
    (he : actual.evaluation ≤ bound.evaluation)
    (hb : actual.broadcast ≤ bound.broadcast)
    (hi : actual.inclusion ≤ bound.inclusion)
    (hc : inclusiveCheck bound window = true) :
    total actual ≤ window := by
  have h : total bound ≤ window := of_decide_eq_true hc
  exact Nat.le_trans (total_le actual bound hd he hb hi) h

/-- Count distinct authenticated signer identities, not messages or processes.
    Signers must have disjoint honest/compromised classifications.
    This does not prove signature enforcement or key independence. -/
theorem quorum_contains_honest (threshold compromisedBudget honest corrupt : Nat)
    (hSigned : threshold ≤ honest + corrupt)
    (hCorrupt : corrupt ≤ compromisedBudget)
    (hThreshold : compromisedBudget < threshold) :
    0 < honest := by omega

/-- Nonnegative integer weights are unnormalized mass. Worlds can represent
    arbitrary joint failures; no factorization or statistical premise is used. -/
structure World where
  weight : Nat
  setupFailed : Bool
  disputeFailed : Bool
  deriving Repr

def mass (event : World → Bool) : List World → Nat
  | [] => 0
  | w :: ws => (if event w then w.weight else 0) + mass event ws

/-- A finite weighted union bound valid for arbitrary dependence. -/
theorem union_mass (p q : World → Bool) (ws : List World) :
    mass (fun w => p w || q w) ws ≤ mass p ws + mass q ws := by
  induction ws with
  | nil => simp [mass]
  | cons w ws ih =>
    cases hp : p w <;> cases hq : q w <;>
      simp [mass, hp, hq] <;> omega

/-- A separate coverage theorem must establish that every bad outcome is
    contained in these events before their mass can bound realized loss. -/
theorem mass_mono (p q : World → Bool) (ws : List World)
    (h : ∀ w, p w = true → q w = true) :
    mass p ws ≤ mass q ws := by
  induction ws with
  | nil => simp [mass]
  | cons w ws ih =>
    cases hp : p w
    · cases hq : q w <;> simp [mass, hp, hq] <;> omega
    · have hq := h w hp
      simp [mass, hp, hq] <;> omega

theorem covered_bad_mass (bad p q : World → Bool) (ws : List World)
    (cover : ∀ w, bad w = true → (p w || q w) = true) :
    mass bad ws ≤ mass p ws + mass q ws :=
  Nat.le_trans (mass_mono bad (fun w => p w || q w) ws cover)
    (union_mass p q ws)

/- Synthetic fixtures. Neither a native receipt nor measured probabilities. -/
def exampleBudget : Latency := ⟨1, 2, 1, 2⟩
example : strictCheck exampleBudget 7 = true := by decide
example : strictCheck exampleBudget 6 = false := by decide
example : inclusiveCheck exampleBudget 6 = true := by decide
example : inclusiveCheck exampleBudget 5 = false := by decide

def correlated : List World := [⟨8, false, false⟩, ⟨2, true, true⟩]
example : mass (fun _ => true) correlated = 10 := by decide
example : mass World.setupFailed correlated = 2 := by decide
example : mass World.disputeFailed correlated = 2 := by decide
example : mass (fun w => w.setupFailed || w.disputeFailed) correlated = 2 := by decide

#print axioms strict_sound
#print axioms inclusive_sound
#print axioms quorum_contains_honest
#print axioms covered_bad_mass

end LeanBitVM
