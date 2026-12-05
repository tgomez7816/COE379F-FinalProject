/-
  Executable wrapper around TrustShield.decide, called by the Python pipeline.

  Protocol: one request per line on stdin, one verdict per line on stdout.
    request : <spf> <dkim> <dmarc> <consistent> <score> <theta> <theta_fail>
      spf/dkim/dmarc : pass | fail | none
      consistent     : true | false
      score, thetas  : natural numbers in per-mille (0..1000)
    reply   : verified | deliver | quarantine | error:<reason>
  A malformed request returns error:..., which Python maps to quarantine.
-/
import TrustShield.Monitor
open TrustShield

def parseAuth : String → Option AuthResult
  | "pass" => some .pass
  | "fail" => some .fail
  | "none" => some .none
  | _      => Option.none

def parseBool : String → Option Bool
  | "true"  => some true
  | "false" => some false
  | _       => Option.none

def verdictName : Verdict → String
  | .verified => "verified"
  | .deliver => "deliver"
  | .quarantine => "quarantine"

def handle (line : String) : String :=
  match (line.trim.splitOn " ").filter (· ≠ "") with
  | [s, k, d, c, sc, t, tf] =>
    match parseAuth s, parseAuth k, parseAuth d, parseBool c,
          sc.toNat?, t.toNat?, tf.toNat? with
    | some s, some k, some d, some c, some sc, some t, some tf =>
      verdictName (decide t tf ⟨s, k, d, c⟩ sc)
    | _, _, _, _, _, _, _ => "error:bad-field"
  | _ => "error:arity"

partial def loop (stdin : IO.FS.Stream) (stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  if line.isEmpty then return
  if line.trim.isEmpty then loop stdin stdout
  else
    stdout.putStrLn (handle line)
    stdout.flush
    loop stdin stdout

def main : IO Unit := do
  loop (← IO.getStdin) (← IO.getStdout)
