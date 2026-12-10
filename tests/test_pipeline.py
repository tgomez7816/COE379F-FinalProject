import json
import time
from pathlib import Path

import pytest

from trustshield.audit import verify_chain
from trustshield.auth import extract_evidence, normalize, SPF_VALUES, DKIM_VALUES, org_domain
from trustshield.classifier import ClassifierOutput, HeuristicClassifier
from trustshield.monitor import to_permille
from trustshield.parser import parse_bytes
from trustshield.pipeline import TrustShield

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def make_email(auth="", reply_to="", body="Hello, see you at lunch."):
    headers = "From: Alice <alice@example.com>\nTo: bob@example.org\nSubject: Hi\n"
    if auth:
        headers = f"Authentication-Results: mx.example.org; {auth}\n" + headers
    if reply_to:
        headers += f"Reply-To: {reply_to}\n"
    return (headers + "\n" + body).encode()


# ---------- parser and evidence

def test_parse_basic():
    e = parse_bytes(make_email(body="Visit https://example.com/x now"))
    assert e.from_addr == "alice@example.com" and e.from_domain == "example.com"
    assert e.urls == ["https://example.com/x"]


def test_auth_results_keep_full_detail():
    ev = extract_evidence(parse_bytes(make_email("spf=softfail smtp.mailfrom=x; dkim=pass; dmarc=permerror")))
    assert (ev.spf, ev.dkim, ev.dmarc) == ("softfail", "pass", "permerror")


def test_values_without_a_lean_constructor_become_none():
    assert normalize("neutral", DKIM_VALUES) == "none"     # DKIM has no neutral in Auth.lean
    assert normalize("neutral", SPF_VALUES) == "neutral"   # SPF does
    assert normalize("hardfail", SPF_VALUES) == "fail"


def test_missing_headers_are_none_not_pass():
    ev = extract_evidence(parse_bytes(make_email()))
    assert (ev.spf, ev.dkim, ev.dmarc) == ("none", "none", "none")


def test_reply_to_mismatch_detected():
    assert not extract_evidence(parse_bytes(make_email(reply_to="x@evil.net"))).headers_consistent
    assert extract_evidence(parse_bytes(make_email(reply_to="a@mail.example.com"))).headers_consistent


def test_org_domain():
    assert org_domain("mail.bbc.co.uk") == "bbc.co.uk"
    assert org_domain("a.b.example.com") == "example.com"


def test_permille_rounding_and_nan():
    assert to_permille(0.6999) == 700 and to_permille(-1) == 0 and to_permille(float("nan")) == 1000


# ---------- pipeline, supervisor, audit

class FixedScore:
    name = "fixed"

    def __init__(self, score, delay=0.0, boom=False):
        self.score, self.delay, self.boom = score, delay, boom

    def predict(self, email):
        if self.boom:
            raise RuntimeError("model crashed")
        time.sleep(self.delay)
        return ClassifierOutput(self.score, model_name=self.name)


ALL_PASS = "spf=pass; dkim=pass; dmarc=pass"


def test_all_pass_low_score_is_verified():
    with TrustShield(FixedScore(0.1), audit_path=None) as ts:
        r = ts.process(make_email(ALL_PASS))
    assert r.verdict == "verified_legitimate" and r.destination == "inbox"


def test_all_pass_high_score_is_suspicious():
    with TrustShield(FixedScore(0.95), audit_path=None) as ts:
        r = ts.process(make_email(ALL_PASS))
    assert r.verdict == "suspicious" and r.destination == "inbox"


def test_failed_auth_high_score_is_quarantined():
    with TrustShield(FixedScore(0.95), audit_path=None) as ts:
        r = ts.process(make_email("spf=fail; dkim=none; dmarc=none"))
    assert r.verdict == "quarantined" and r.destination == "quarantine"


def test_failed_auth_low_score_is_never_verified():
    with TrustShield(FixedScore(0.05), audit_path=None) as ts:
        r = ts.process(make_email("spf=pass; dkim=pass; dmarc=fail"))
    assert r.verdict == "suspicious"


def test_timeout_is_decided_by_lean_as_quarantined():
    with TrustShield(FixedScore(0.0, delay=2.0), timeout_s=0.2, audit_path=None) as ts:
        r = ts.process(make_email(ALL_PASS))
    assert r.timed_out and r.verdict == "quarantined"
    assert r.backend in ("lean", "python-reference")


def test_crash_is_treated_as_timeout():
    with TrustShield(FixedScore(0.0, boom=True), audit_path=None) as ts:
        r = ts.process(make_email(ALL_PASS))
    assert r.verdict == "quarantined" and "model crashed" in r.error


def test_exactly_one_verdict_and_chain(tmp_path):
    log = tmp_path / "audit.jsonl"
    raw = make_email(ALL_PASS)
    with TrustShield(FixedScore(0.1), audit_path=str(log)) as ts:
        ts.process(raw)
        ts.process(make_email(body="different"))
        with pytest.raises(ValueError):
            ts.process(raw)  # second verdict for the same email is refused
    assert len(log.read_text().splitlines()) == 2
    assert verify_chain(log)[0]
    lines = log.read_text().splitlines()
    rec = json.loads(lines[0]); rec["body"]["verdict"] = "suspicious"; lines[0] = json.dumps(rec)
    log.write_text("\n".join(lines) + "\n")
    assert not verify_chain(log)[0]  # tampering is detected


@pytest.mark.parametrize("name,verdict", [
    ("synthetic_legit_all_pass.eml", "verified_legitimate"),
    ("phish_spf_fail_high_score_disk_quota.eml", "quarantined"),
    ("phish_auth_pass_high_score.eml", "suspicious"),
    ("phish_dmarc_permerror_low_score_prime.eml", "suspicious"),
    ("phish_spf_fail_low_score.eml", "suspicious"),
    ("ham_easy_mailing_list.eml", "suspicious"),
    ("phish_auth_pass_low_score_google_share.eml", "verified_legitimate"),  # known limitation
])
def test_samples_end_to_end(name, verdict):
    with TrustShield(HeuristicClassifier(), audit_path=None) as ts:
        assert ts.process((SAMPLES / name).read_bytes(), name).verdict == verdict
