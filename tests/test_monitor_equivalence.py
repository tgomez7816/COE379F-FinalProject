"""The compiled Lean monitor and the Python reference agree on every input class.

Carlton's types give 7 SPF x 5 DKIM x 5 DMARC = 175 authentication combinations,
and timedOut adds a factor of 2. For each, we test every score at which verdictOf
can change its answer (0, theta - 1, theta, theta + 1, 1000) under several
thresholds, including the extremes 0 and 1000. Between those scores the rule is
constant, so this covers every distinct behaviour of verdictOf.

These tests call the real program, lean/.lake/build/bin/trustshield_monitor,
exactly as the pipeline does. Build it first: cd lean && lake build
"""
import itertools

import pytest

from trustshield.auth import DKIM_VALUES, DMARC_VALUES, SPF_VALUES
from trustshield.monitor import DEFAULT_BINARY, DELIVERED, LeanMonitor, verdict_reference

THRESHOLDS = [700, 500, 1, 0, 1000]


def critical_scores(theta):
    return sorted(s for s in {0, 1000, theta - 1, theta, theta + 1} if 0 <= s <= 1000)


@pytest.fixture(scope="module")
def lean():
    if not DEFAULT_BINARY.exists():
        pytest.skip("Lean monitor not built (cd lean && lake build)")
    return LeanMonitor(allow_fallback=False)


def test_lean_matches_reference_on_every_input_class(lean):
    checked = 0
    for theta in THRESHOLDS:
        for spf, dkim, dmarc in itertools.product(SPF_VALUES, DKIM_VALUES, DMARC_VALUES):
            for timed_out in (False, True):
                scores = critical_scores(theta) if not timed_out else [0, 1000]
                for s in scores:
                    got = lean.query(spf, dkim, dmarc, s, timed_out, theta)
                    want = verdict_reference(theta, spf, dkim, dmarc, s, timed_out)
                    assert got == want, (spf, dkim, dmarc, s, theta, timed_out, got, want)
                    checked += 1
    assert checked > 4000


def test_reference_satisfies_carltons_theorems():
    """The three Monitor.lean properties, re-checked on the Python copy as a sanity net."""
    for spf, dkim, dmarc in itertools.product(SPF_VALUES, DKIM_VALUES, DMARC_VALUES):
        passes = spf == dkim == dmarc == "pass"
        for s in range(0, 1001, 25):
            for timed_out in (False, True):
                v = verdict_reference(700, spf, dkim, dmarc, s, timed_out)
                if timed_out:                                   # timeout_quarantines
                    assert v == "quarantined"
                if not passes:                                  # evidence_consistency
                    assert v != "verified_legitimate"
                if not passes and s >= 700:                     # no_unsafe_delivery
                    assert DELIVERED[v] is False


@pytest.mark.parametrize("args", [
    ["bogus", "pass", "pass", "100", "700", "false"],   # unknown SPF value
    ["pass", "pass", "pass", "abc", "700", "false"],    # score not a number
    ["pass", "pass", "pass", "100", "700"],             # missing argument
])
def test_unrecognised_input_fails_safe(lean, args):
    import subprocess
    out = subprocess.run([lean.binary, *args], capture_output=True, text=True)
    assert out.returncode == 1           # Main.lean's documented error exit
    assert lean.query("bogus", "pass", "pass", 100, False) == "quarantined"
