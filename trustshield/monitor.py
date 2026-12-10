"""Bridge to Carlton's Lean safety monitor.

Every verdict is computed by the compiled Lean program (lean/Main.lean, which calls
TrustShield.verdictOf in lean/TrustShield/Monitor.lean), the same function the
proofs are about. Python only prepares the inputs and reads the answer back.

Interface (from the Formal Methods Specification Document):

    trustshield_monitor <spf> <dkim> <dmarc> <score> <theta> <timedOut>
      -> prints verified_legitimate | suspicious | quarantined
      -> unrecognised input exits with code 1, which Python treats as quarantine

`verdict_reference` is a line-for-line Python copy of verdictOf. It does NOT make
decisions when the Lean program is built. It exists so that
tests/test_monitor_equivalence.py can check the Lean program against it on every
input class, and so the demo still runs on a machine without Lean (the audit record
then says backend="python-reference").
"""
from __future__ import annotations

import os
import shutil
import subprocess
import warnings
from dataclasses import dataclass
from pathlib import Path

from .auth import Evidence

THETA = 700   # provisional threshold (per-mille). Choose the final value on the validation split.

VERDICTS = ("verified_legitimate", "suspicious", "quarantined")
DELIVERED = {"verified_legitimate": True, "suspicious": True, "quarantined": False}  # Lean `delivered`

REPO_ROOT = Path(__file__).resolve().parent.parent
# On Windows, lake build produces trustshield_monitor.exe.
_EXE = ".exe" if os.name == "nt" else ""
DEFAULT_BINARY = REPO_ROOT / "lean" / ".lake" / "build" / "bin" / f"trustshield_monitor{_EXE}"


def to_permille(score: float) -> int:
    """Classifier probability -> integer score the Lean rule compares exactly."""
    if score != score:  # NaN: treat as maximally suspicious
        return 1000
    return max(0, min(1000, int(round(score * 1000))))


def verdict_reference(theta: int, spf: str, dkim: str, dmarc: str,
                      score: int, timed_out: bool) -> str:
    """Python mirror of TrustShield.verdictOf. Keep in lock-step with Monitor.lean."""
    auth_passes = spf == "pass" and dkim == "pass" and dmarc == "pass"
    if timed_out:
        return "quarantined"
    if auth_passes:
        return "verified_legitimate" if score < theta else "suspicious"
    return "quarantined" if score >= theta else "suspicious"


def explain(theta: int, ev: Evidence, score: int, timed_out: bool, verdict: str) -> str:
    """Which row of the decision table fired. Explanatory only; the verdict comes from Lean."""
    if timed_out:
        return "deadline supervisor: timed out, default-deny"
    if ev.all_pass:
        return (f"SPF, DKIM, DMARC pass and score {score} < theta {theta}" if score < theta
                else f"authenticated sender but score {score} >= theta {theta}: delivered with warning")
    return (f"authentication not all pass and score {score} >= theta {theta}" if score >= theta
            else f"authentication not all pass, score {score} < theta {theta}: delivered with warning")


@dataclass
class MonitorDecision:
    verdict: str            # verified_legitimate | suspicious | quarantined
    delivered: bool
    rule: str               # human-readable reason, for the audit log
    backend: str            # "lean" or "python-reference"
    score_permille: int
    theta: int
    timed_out: bool


class LeanMonitor:
    """Calls the compiled Lean program once per email."""

    def __init__(self, binary: str | os.PathLike | None = None, theta: int = THETA,
                 allow_fallback: bool = True, call_timeout_s: float = 5.0):
        self.theta = theta
        self.call_timeout_s = call_timeout_s
        path = Path(binary) if binary else DEFAULT_BINARY
        if not path.exists() and path.with_suffix(".exe").exists():
            path = path.with_suffix(".exe")
        self.binary = str(path) if path.exists() else shutil.which("trustshield_monitor")
        if self.binary is None:
            if not allow_fallback:
                raise FileNotFoundError(f"Lean monitor not built: {path} (run `lake build` in lean/)")
            warnings.warn(f"Lean monitor not found at {path}; using the Python reference copy. "
                          "Run `lake build` in lean/ so the proved Lean code makes decisions.",
                          RuntimeWarning, stacklevel=2)

    @property
    def backend(self) -> str:
        return "lean" if self.binary else "python-reference"

    def query(self, spf: str, dkim: str, dmarc: str, score: int, timed_out: bool,
              theta: int | None = None) -> str:
        t = self.theta if theta is None else theta
        if not self.binary:
            return verdict_reference(t, spf, dkim, dmarc, score, timed_out)
        try:
            out = subprocess.run(
                [self.binary, spf, dkim, dmarc, str(score), str(t),
                 "true" if timed_out else "false"],
                capture_output=True, text=True, timeout=self.call_timeout_s)
        except (OSError, subprocess.TimeoutExpired):
            return "quarantined"  # monitor unavailable: fail safe
        reply = out.stdout.strip()
        if out.returncode != 0 or reply not in VERDICTS:
            return "quarantined"  # exit code 1 = unrecognised input (per the spec)
        return reply

    def decide(self, ev: Evidence, score: float | None, timed_out: bool = False) -> MonitorDecision:
        s = 1000 if score is None else to_permille(score)
        verdict = self.query(ev.spf, ev.dkim, ev.dmarc, s, timed_out)
        return MonitorDecision(verdict, DELIVERED[verdict],
                               explain(self.theta, ev, s, timed_out, verdict),
                               self.backend, s, self.theta, timed_out)

    def close(self) -> None:  # kept for API compatibility; nothing stays open
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
