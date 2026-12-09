import TrustShield.Monitor



/-! Claude provided a template for this file, including the
    structure and comments, and Carlton filled in the evaluating stage, the verdict type that
    decided carries, every transition in step, both cases of run, and
    the blanks in each theorem's statement with the help of Claude. The theorems
    and their proof steps were AI generated. -/


namespace TrustShield

/-! ## Pipeline stages -/

inductive Stage where
  | received
  | evaluating
  | decided (v : Verdict)
  deriving DecidableEq, Repr

/-- One transition. Decided is terminal: it stays Decided. -/
def step (θ : Nat) (i : MonitorInput) : Stage → Stage
  | .received   => .evaluating
  | .evaluating => .decided (verdictOf θ i)
  | .decided v  => .decided v

/-- Apply n transitions, one at a time. -/
def run (θ : Nat) (i : MonitorInput) : Nat → Stage → Stage
  | 0,     s => s
  | n + 1, s => run θ i n (step θ i s)


/-! ## Pipeline theorems -/

/-- From Received, the email is Decided after exactly two steps. -/
theorem decided_within_two (θ : Nat) (i : MonitorInput) :
    run θ i 2 .received = .decided (verdictOf θ i) := rfl

/-- Once Decided, the verdict never changes, however many steps run. -/
theorem decided_stable (θ : Nat) (i : MonitorInput) (v : Verdict) :
    ∀ n, run θ i n (.decided v) = .decided v := by
  intro n
  induction n with
  | zero => rfl
  | succ n ih => simpa [run, step] using ih


/-- From any stage, two steps are enough to reach Decided. -/
theorem eventual_decision (θ : Nat) (i : MonitorInput) (s : Stage) :
    ∃ v, run θ i 2 s = .decided v := by
  cases s with
  | received   => exact ⟨verdictOf θ i, rfl⟩
  | evaluating => exact ⟨verdictOf θ i, rfl⟩
  | decided v  => exact ⟨v, rfl⟩

/-- A timed-out email ends Decided with quarantined after two steps. -/
theorem timeout_decides_quarantined (θ : Nat) (i : MonitorInput)
    (h : i.timedOut = true) :
    run θ i 2 .received = .decided .quarantined := by
  show Stage.decided (verdictOf θ i) = Stage.decided .quarantined
  rw [timeout_quarantines θ i h]


end TrustShield
