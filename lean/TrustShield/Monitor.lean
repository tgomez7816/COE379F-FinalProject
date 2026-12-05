/-
  TrustShield safety monitor: the executable policy and its specification.

  DRAFT TYPES FOR CARLTON TO CONFIRM. The Python bridge (trustshield/monitor.py)
  depends on the names and argument order of `decide` below.

  Scores are natural numbers in per-mille (0..1000), not floats, so the
  comparisons are exact and decidable: 0.873 from the classifier becomes 873.
-/
namespace TrustShield

/-- One authentication mechanism's result, already normalised by the Python layer. -/
inductive AuthResult where
  | pass | fail | none
  deriving Repr, DecidableEq, Inhabited

/-- Typed authentication evidence for one email. -/
structure Evidence where
  spf        : AuthResult
  dkim       : AuthResult
  dmarc      : AuthResult
  consistent : Bool   -- From / Reply-To / Return-Path domains agree
  deriving Repr, DecidableEq

inductive Verdict where
  | verified     -- inbox, marked "verified legitimate"
  | deliver      -- inbox, no verification claim
  | quarantine
  deriving Repr, DecidableEq, Inhabited

def Verdict.toInbox : Verdict → Bool
  | .quarantine => false
  | _           => true

def Evidence.anyFail (e : Evidence) : Bool :=
  e.spf == .fail || e.dkim == .fail || e.dmarc == .fail

def Evidence.allPass (e : Evidence) : Bool :=
  e.spf == .pass && e.dkim == .pass && e.dmarc == .pass && e.consistent

/-- The policy.
    θ  : content threshold, quarantine any email scoring at least θ.
    θf : stricter threshold applied to email that fails any authentication check. -/
def decide (θ θf : Nat) (e : Evidence) (score : Nat) : Verdict :=
  if θ ≤ score then .quarantine
  else if e.dmarc == .fail then .quarantine
  else if e.anyFail && θf ≤ score then .quarantine
  else if e.allPass then .verified
  else .deliver

/-! ## Safety property 1: No Unsafe Delivery
An email that fails authentication and whose phishing score reaches θ is never
delivered to the inbox. -/
theorem no_unsafe_delivery (θ θf : Nat) (e : Evidence) (score : Nat)
    (_hfail : e.anyFail = true) (hscore : θ ≤ score) :
    (decide θ θf e score).toInbox = false := by
  simp [decide, hscore, Verdict.toInbox]

/-- Stronger version actually enforced: the lower threshold θf already suffices. -/
theorem no_unsafe_delivery_strict (θ θf : Nat) (e : Evidence) (score : Nat)
    (hfail : e.anyFail = true) (hscore : θf ≤ score) :
    (decide θ θf e score).toInbox = false := by
  unfold decide
  split
  · rfl
  · split
    · rfl
    · simp [hfail, hscore, Verdict.toInbox]

/-- A DMARC failure is always quarantined, whatever the classifier says. -/
theorem dmarc_fail_quarantined (θ θf : Nat) (e : Evidence) (score : Nat)
    (h : e.dmarc = .fail) : decide θ θf e score = .quarantine := by
  unfold decide
  split
  · rfl
  · simp [h]

/-! ## Safety property 2: Evidence Consistency
A "verified legitimate" verdict requires every check to pass. -/
theorem verified_requires_allPass (θ θf : Nat) (e : Evidence) (score : Nat)
    (h : decide θ θf e score = .verified) : e.allPass = true := by
  unfold decide at h
  split at h
  · cases h
  · split at h
    · cases h
    · split at h
      · cases h
      · split at h
        · assumption
        · cases h

theorem allPass_not_anyFail (e : Evidence) (h : e.allPass = true) : e.anyFail = false := by
  cases e with
  | mk spf dkim dmarc c =>
    cases spf <;> cases dkim <;> cases dmarc <;> simp_all [Evidence.allPass, Evidence.anyFail]

/-- The proposal's wording: no "verified legitimate" verdict for mail that fails any check. -/
theorem evidence_consistency (θ θf : Nat) (e : Evidence) (score : Nat)
    (hfail : e.anyFail = true) : decide θ θf e score ≠ .verified := by
  intro h
  have := allPass_not_anyFail e (verified_requires_allPass θ θf e score h)
  rw [hfail] at this
  cases this

/-- Missing evidence ("none") can never yield a verified verdict either. -/
theorem missing_evidence_not_verified (θ θf : Nat) (e : Evidence) (score : Nat)
    (h : e.spf = .none ∨ e.dkim = .none ∨ e.dmarc = .none) :
    decide θ θf e score ≠ .verified := by
  intro hv
  have hp := verified_requires_allPass θ θf e score hv
  rcases h with h | h | h <;> simp [Evidence.allPass, h] at hp

/-! ## Liveness: Eventual Decision (exactly one verdict within T ticks)

`decide` is a total, non-recursive Lean function, so whenever the classifier and
the authentication checks finish, exactly one verdict exists. They might not
finish (a hung model, a pathological email), so the deadline supervisor is
modelled as a state machine over discrete clock ticks. -/

theorem decide_unique (θ θf : Nat) (e : Evidence) (score : Nat) :
    ∃ v, decide θ θf e score = v ∧ ∀ w, decide θ θf e score = w → w = v :=
  ⟨_, rfl, fun _ h => h.symm⟩

inductive Event where
  | tick                     -- one clock unit elapses
  | result (v : Verdict)     -- the monitor returned a verdict
  deriving Repr

structure Sup where
  elapsed : Nat
  verdict : Option Verdict
  deriving Repr

def Sup.init : Sup := ⟨0, none⟩

def Sup.step (T : Nat) (s : Sup) : Event → Sup
  | .result v => if s.verdict.isSome then s else { s with verdict := some v }
  | .tick =>
      if s.verdict.isNone && T ≤ s.elapsed + 1
      then { elapsed := s.elapsed + 1, verdict := some .quarantine }
      else { s with elapsed := s.elapsed + 1 }

def Sup.run (T : Nat) (s : Sup) (evs : List Event) : Sup := evs.foldl (Sup.step T) s

def ticks : List Event → Nat
  | [] => 0
  | .tick :: es => ticks es + 1
  | .result _ :: es => ticks es

/-- Once committed, a verdict never changes (no email gets two verdicts). -/
theorem step_stable (T : Nat) (s : Sup) (v : Verdict) (ev : Event)
    (h : s.verdict = some v) : (s.step T ev).verdict = some v := by
  cases ev with
  | result w => simp [Sup.step, h]
  | tick => simp [Sup.step, h]

theorem run_stable (T : Nat) (evs : List Event) :
    ∀ (s : Sup) (v : Verdict), s.verdict = some v → (Sup.run T s evs).verdict = some v := by
  induction evs with
  | nil => intro s v h; simpa [Sup.run] using h
  | cons ev es ih =>
    intro s v h
    exact ih (s.step T ev) v (step_stable T s v ev h)

theorem run_elapsed (T : Nat) (evs : List Event) :
    ∀ s : Sup, (Sup.run T s evs).elapsed = s.elapsed + ticks evs := by
  induction evs with
  | nil => intro s; simp [Sup.run, ticks]
  | cons ev es ih =>
    intro s
    have : Sup.run T s (ev :: es) = Sup.run T (s.step T ev) es := rfl
    rw [this, ih]
    cases ev with
    | result w =>
      simp only [Sup.step, ticks]
      split <;> rfl
    | tick =>
      simp only [Sup.step, ticks]
      split <;> simp <;> omega

/-- Invariant: once the deadline has passed, a verdict exists. -/
def Inv (T : Nat) (s : Sup) : Prop := T ≤ s.elapsed → s.verdict.isSome = true

theorem step_inv (T : Nat) (s : Sup) (ev : Event) (h : Inv T s) : Inv T (s.step T ev) := by
  unfold Inv at *
  cases ev with
  | result w =>
    simp only [Sup.step]
    split
    · exact h
    · intro _; rfl
  | tick =>
    simp only [Sup.step]
    split
    · intro _; rfl
    · rename_i hc
      intro hT
      cases hv : s.verdict with
      | some v => rfl
      | none =>
        simp [hv] at hc
        simp at hT
        omega

theorem run_inv (T : Nat) (evs : List Event) :
    ∀ s : Sup, Inv T s → Inv T (Sup.run T s evs) := by
  induction evs with
  | nil => intro s h; simpa [Sup.run] using h
  | cons ev es ih => intro s h; exact ih _ (step_inv T s ev h)

/-- LIVENESS: whatever happens (results late, never, or in any order), after T
    clock ticks the email has a verdict, and by `run_stable` it has exactly one. -/
theorem eventual_decision (T : Nat) (hT : 0 < T) (evs : List Event)
    (hticks : T ≤ ticks evs) : (Sup.run T Sup.init evs).verdict.isSome = true := by
  have hinv : Inv T (Sup.run T Sup.init evs) :=
    run_inv T evs Sup.init (by intro h; simp [Sup.init] at h; omega)
  apply hinv
  rw [run_elapsed]
  simp [Sup.init]
  exact hticks

/-- A timeout commits quarantine: the fail-safe default, never the inbox. -/
theorem timeout_is_quarantine (T : Nat) (s : Sup) (hnone : s.verdict = none)
    (hT : T ≤ s.elapsed + 1) : (s.step T .tick).verdict = some .quarantine := by
  simp [Sup.step, hnone, hT]

/-- End to end: if the monitor's verdict (computed by `decide`) is the first
    result to arrive, it is what gets committed, so properties 1 and 2 carry over;
    otherwise the timeout path commits quarantine. Either way the committed verdict
    is never an unsafe delivery. -/
theorem committed_safe (θ θf T : Nat) (e : Evidence) (score : Nat)
    (hfail : e.anyFail = true) (hscore : θ ≤ score) (pre : List Event)
    (hpre : ∀ ev ∈ pre, ev = .tick) :
    ∀ v, (Sup.run T Sup.init (pre ++ [.result (decide θ θf e score)])).verdict = some v →
      v.toInbox = false := by
  intro v hv
  -- Before the result arrives only ticks happen, so the state is either still
  -- pending or already holds the timeout verdict (quarantine).
  have key : ∀ (l : List Event) (s : Sup), (∀ ev ∈ l, ev = .tick) →
      (s.verdict = none ∨ s.verdict = some .quarantine) →
      ((Sup.run T s l).verdict = none ∨ (Sup.run T s l).verdict = some .quarantine) := by
    intro l
    induction l with
    | nil => intro s _ h; simpa [Sup.run] using h
    | cons ev es ih =>
      intro s hall h
      have hev : ev = .tick := hall ev (by simp)
      subst hev
      apply ih (s.step T .tick) (fun x hx => hall x (by simp [hx]))
      rcases h with h | h
      · simp only [Sup.step, h]
        split
        · right; rfl
        · left; rfl
      · right; simp [Sup.step, h]
  have hmid := key pre Sup.init hpre (Or.inl rfl)
  have hsplit : Sup.run T Sup.init (pre ++ [.result (decide θ θf e score)]) =
      (Sup.run T Sup.init pre).step T (.result (decide θ θf e score)) := by
    simp [Sup.run, List.foldl_append]
  rw [hsplit] at hv
  rcases hmid with h | h
  · simp [Sup.step, h] at hv
    rw [← hv]
    exact no_unsafe_delivery θ θf e score hfail hscore
  · simp [Sup.step, h] at hv
    rw [← hv]
    rfl

end TrustShield
