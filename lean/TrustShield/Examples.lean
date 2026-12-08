import TrustShield.Pipeline

/-! ## Edge-case checks (θ = 700)
    AI use: Carlton chose the eight verdictOf scenarios and their
    expected verdicts, and Claude added the comment labels and formatting, and wrote the
    two pipeline (run) checks. -/

namespace TrustShield

-- Clean email: all pass, low score
example : verdictOf 700 ⟨⟨.pass, .pass, .pass⟩, 120, false⟩ = .verifiedLegitimate := by decide

-- Boundary: all pass, score exactly θ (must be below θ to verify)
example : verdictOf 700 ⟨⟨.pass, .pass, .pass⟩, 700, false⟩ = .suspicious := by decide

-- Boundary: DKIM fails, score exactly θ (θ ≤ score → quarantine)
example : verdictOf 700 ⟨⟨.pass, .fail, .pass⟩, 700, false⟩ = .quarantined := by decide

-- One check fails, low score
example : verdictOf 700 ⟨⟨.pass, .fail, .pass⟩, 120, false⟩ = .suspicious := by decide

-- Two checks fail, score just below θ
example : verdictOf 700 ⟨⟨.pass, .fail, .fail⟩, 650, false⟩ = .suspicious := by decide

-- Compromised real account: all pass, high score
example : verdictOf 700 ⟨⟨.pass, .pass, .pass⟩, 950, false⟩ = .suspicious := by decide

-- Softfail and missing DMARC count as failures
example : verdictOf 700 ⟨⟨.softfail, .pass, .none⟩, 0, false⟩ = .suspicious := by decide

-- Timeout overrides a perfectly clean email
example : verdictOf 700 ⟨⟨.pass, .pass, .pass⟩, 0, true⟩ = .quarantined := by decide

-- Pipeline: after 1 step, the email is Evaluating (no verdict yet)
example : run 700 ⟨⟨.fail, .fail, .fail⟩, 900, false⟩ 1 .received = .evaluating := by decide

-- Pipeline: after 2 steps, the email is Decided with exactly one verdict
example : run 700 ⟨⟨.fail, .fail, .fail⟩, 900, false⟩ 2 .received = .decided .quarantined := by decide

end TrustShield
