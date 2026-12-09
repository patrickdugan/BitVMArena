import Lean

/-! Conditional terminal-policy assurance after loss of ECC trust.
The implementation-to-model coverage and guard-soundness premises are external. -/
namespace PQRace

inductive Guard where
  | pqBound | fixedBound | proofBound | eccBound | proofOnly | unknown
  deriving DecidableEq, Repr

abbrev Route := List Guard

def survives : Guard → Bool
  | .pqBound | .fixedBound | .proofBound => true
  | _ => false

def routePass : Route → Bool
  | [] => false
  | g :: gs => survives g || routePass gs

def allRoutes : List Route → Bool
  | [] => true
  | r :: rs => routePass r && allRoutes rs

structure Inventory where
  complete : Bool
  routes : List Route

def certified (i : Inventory) : Prop :=
  i.complete = true ∧ i.routes ≠ [] ∧ allRoutes i.routes = true

theorem routePass_sound (r : Route) :
    routePass r = true → ∃ g, g ∈ r ∧ survives g = true := by
  induction r with
  | nil => simp [routePass]
  | cons g gs ih =>
    intro h
    cases hg : survives g with
    | false =>
      have ht : routePass gs = true := by simpa [routePass, hg] using h
      obtain ⟨w, hw, hs⟩ := ih ht
      exact ⟨w, by simp [hw], hs⟩
    | true => exact ⟨g, by simp, hg⟩

theorem allRoutes_sound (rs : List Route) :
    allRoutes rs = true → ∀ r ∈ rs, routePass r = true := by
  induction rs with
  | nil => simp
  | cons hd tl ih =>
    intro h r hm
    have hp : routePass hd = true ∧ allRoutes tl = true := by
      simpa [allRoutes] using h
    rcases List.mem_cons.mp hm with he | ht
    · subst r
      exact hp.1
    · exact ih hp.2 r ht

structure Settlement where
  fundedTarget : Nat
  beneficiary : Nat
  amount : Nat
  successor : Nat
  deriving DecidableEq, Repr

/-- Policy is fixed by the evaluator; it may permit more than one exact
    outcome. Every accepted route must be listed, each guard on it enforced,
    and surviving guards must imply this policy. These are semantic premises,
    not consequences of the inventory's Boolean completeness flag. -/
theorem terminal_conforms (i : Inventory) (policy : Settlement → Prop)
    (accept : Route → Settlement → Prop) (holds : Guard → Settlement → Prop)
    (hc : certified i)
    (coverage : ∀ r x, accept r x → r ∈ i.routes)
    (enforced : ∀ r x, accept r x → ∀ g ∈ r, holds g x)
    (sound : ∀ g x, survives g = true → holds g x → policy x)
    (r : Route) (x : Settlement) (ha : accept r x) : policy x := by
  have hr := allRoutes_sound i.routes hc.2.2 r (coverage r x ha)
  obtain ⟨g, hm, hs⟩ := routePass_sound r hr
  exact sound g x hs (enforced r x ha g hm)

example : certified ⟨true, [[.pqBound, .eccBound], [.fixedBound]]⟩ := by
  simp [certified, allRoutes, routePass, survives]
example : ¬ certified ⟨true, [[.pqBound], [.eccBound]]⟩ := by
  simp [certified, allRoutes, routePass, survives]
example : ¬ certified ⟨true, [[.proofOnly]]⟩ := by
  simp [certified, allRoutes, routePass, survives]
example : ¬ certified ⟨false, [[.pqBound]]⟩ := by
  simp [certified]
example : ¬ certified ⟨true, []⟩ := by
  simp [certified]

#print axioms routePass_sound
#print axioms allRoutes_sound
#print axioms terminal_conforms
end PQRace
