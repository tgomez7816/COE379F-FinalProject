import TrustShield

open TrustShield

/-! Claude wrote main. Carlton wrote everything else.-/


/-! ## Turning text into Lean values -/

def parseSPF : String → Option SPFResult
  | "pass"      => some .pass
  | "fail"      => some .fail
  | "softfail"  => some .softfail
  | "neutral"   => some .neutral
  | "none"      => some .none
  | "temperror" => some .temperror
  | "permerror" => some .permerror
  | _           => none

def parseDKIM : String → Option DKIMResult
  | "pass" => some .pass
  | "fail" => some .fail
  | "temperror" => some .temperror
  | "permerror" => some .permerror
  | "none"      => some .none
  | _           => none

def parseDMARC : String → Option DMARCResult
  | "pass" => some .pass
  | "fail" => some .fail
  | "temperror" => some .temperror
  | "permerror" => some .permerror
  | "none"      => some .none
  | _           => none

def parseBool : String → Option Bool
  | "true"  => true
  | "false" => false
  | _       => none

/-! ## Turning a verdict into text for Python -/

def verdictName : Verdict → String
  | .verifiedLegitimate => "verified_legitimate"
  | .suspicious         => "suspicious"
  | .quarantined        => "quarantined"

/-! ## Entry point: called as  <spf> <dkim> <dmarc> <score> <theta> <timedOut> -/

def main (args : List String) : IO UInt32 := do
  match args with
  | [spf, dkim, dmarc, score, theta, tmo] =>
    match parseSPF spf, parseDKIM dkim, parseDMARC dmarc,
          score.toNat?, theta.toNat?, parseBool tmo with
    | some s, some d, some m, some sc, some t, some b =>
      IO.println (verdictName (verdictOf t ⟨⟨s, d, m⟩, sc, b⟩))
      return 0
    | _, _, _, _, _, _ =>
      IO.eprintln "error: could not parse input"
      return 1
  | _ =>
    IO.eprintln "usage: <spf> <dkim> <dmarc> <score> <theta> <timedOut>"
    return 1
