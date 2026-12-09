import TrustShield.Auth

namespace TrustShield



/-!
In this file, Claude generated the general structure and formatting. Carlton filled in the
    Verdict values, the MonitorInput field types, delivered, the
    verdicts and threshold condition in verdictOf, and the assumptions
    and claims of all three theorems, with corrections from Claude's
    feedback.
-/


/-! ## Verdicts -/

inductive Verdict where
  | verifiedLegitimate
  | suspicious
  | quarantined                     -- the three verdicts
  deriving DecidableEq, Repr

/-! ## Everything the monitor receives from Python -/

structure MonitorInput where
  auth     : AuthEvidence          -- the type you made in Auth.lean
  score    : Nat            -- phishing score, 0..1000
  timedOut : Bool            -- true/false from the deadline supervisor
  deriving Repr

/-- Only quarantined mail stays out of the inbox. -/
def delivered : Verdict → Bool
  | .quarantined => false
  | _   => true

/-- The decision rule. θ is the threshold. -/
def verdictOf (θ : Nat) (i : MonitorInput) : Verdict :=
  if i.timedOut then .quarantined
  else if authPasses i.auth then
    (if i.score < θ then .verifiedLegitimate else .suspicious)
  else
    (if i.score >= θ then .quarantined else .suspicious)


/-!
Theorems:
-/

 /-! If the email timed out, the verdict is quarantined. -/
theorem timeout_quarantines (θ : Nat) (i : MonitorInput)
    (h : i.timedOut = true) :
    verdictOf θ i = .quarantined := by
  unfold verdictOf
  simp [h]

/-! If authentication fails, the verdict is never verified legitimate. -/
theorem evidence_consistency (θ : Nat) (i : MonitorInput)
    (h : authPasses i.auth = false) :
    verdictOf θ i ≠ .verifiedLegitimate := by
  intro hv
  unfold verdictOf at hv
  split at hv
  · cases hv
  · split at hv
    · rename_i hp
      rw [h] at hp
      cases hp
    · split at hv <;> cases hv

/-! If authentication fails and the score is at or above the threshold, the email is never delivered. -/

theorem no_unsafe_delivery (θ : Nat) (i : MonitorInput)
    (hauth : authPasses i.auth = false) (hscore : θ <= i.score) :
    delivered (verdictOf θ i) = false := by
  unfold verdictOf
  cases ht : i.timedOut <;> simp [hauth, hscore, delivered]
end TrustShield
