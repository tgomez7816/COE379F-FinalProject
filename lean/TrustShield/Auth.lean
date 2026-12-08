namespace TrustShield

/-! AI use: Claude provided a template for this file (structure,
    comments, SPFResult.isPass as a model, and the start of
    authPasses). Carlton filled in all result types, the remaining
    structure fields, DKIMResult.isPass, DMARCResult.isPass, and
    completed authPasses.
-/


/-! ## SPF, DKIM, DMARC result types -/

inductive SPFResult where
  | pass
  | fail
  | softfail
  | neutral
  | none
  | temperror
  | permerror
  deriving DecidableEq, Repr

inductive DKIMResult where
  | pass
  | fail
  | none
  | temperror
  | permerror
  deriving DecidableEq, Repr

inductive DMARCResult where
  | pass
  | fail
  | none
  | temperror
  | permerror
  deriving DecidableEq, Repr

/-! ## One email's authentication evidence -/

structure AuthEvidence where
  spf   : SPFResult
  dkim  : DKIMResult
  dmarc : DMARCResult
  deriving DecidableEq, Repr

/-! ## Pass checks -/

def SPFResult.isPass : SPFResult → Bool
  | .pass => true
  | _     => false

def DKIMResult.isPass : DKIMResult → Bool
  | .pass => true
  | _     => false

def DMARCResult.isPass : DMARCResult → Bool
  | .pass => true
  | _     => false

/-- Policy: authenticated only if all three pass. -/
def authPasses (a : AuthEvidence) : Bool :=
  a.spf.isPass && a.dkim.isPass && a.dmarc.isPass

end TrustShield
