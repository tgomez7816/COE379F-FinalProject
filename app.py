"""TrustShield live demo.  Run:  streamlit run app.py"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

import streamlit as st

from trustshield.audit import verify_chain
from trustshield.classifier import load_classifier
from trustshield.monitor import THETA, LeanMonitor
from trustshield.pipeline import TrustShield

ROOT = Path(__file__).parent
SAMPLES = ROOT / "samples"
AUDIT = ROOT / "audit" / "demo.jsonl"

st.set_page_config(page_title="TrustShield", page_icon="🛡️", layout="wide")


class FrozenModel:
    """Demo only: a classifier that hangs, to show the deadline supervisor."""

    def __init__(self, inner, seconds: float):
        self.inner, self.seconds, self.name = inner, seconds, f"{inner.name} (frozen)"

    def predict(self, email):
        import time
        time.sleep(self.seconds)
        return self.inner.predict(email)


@st.cache_resource
def get_system(theta: int, timeout: float, model: str, frozen: bool) -> TrustShield:
    clf = load_classifier(model or None)
    if frozen:
        clf = FrozenModel(clf, timeout + 2.0)
    return TrustShield(classifier=clf,
                       monitor=LeanMonitor(theta=theta),
                       timeout_s=timeout, audit_path=str(AUDIT))


with st.sidebar:
    st.header("Policy")
    theta = st.slider("θ: content threshold", 0, 1000, THETA, 10,
                      help="Quarantine any email whose phishing score (per-mille) is ≥ θ.")
    timeout = st.number_input("Deadline (seconds)", 0.1, 60.0, 2.0)
    frozen = st.checkbox("Simulate a frozen model",
                         help="The classifier hangs past the deadline; Lean is asked with timedOut = true.")
    model = st.text_input("Fine-tuned model folder (blank = heuristic stub)", "")
    st.divider()
    st.subheader("Proved in Lean")
    st.markdown(
        "- **No unsafe delivery**: auth fails ∧ score ≥ θ ⇒ not delivered\n"
        "- **Evidence consistency**: auth fails ⇒ never *verified legitimate*\n"
        "- **Default-deny**: timed out ⇒ quarantined\n"
        "- **Eventual decision**: decided within 2 steps, never changes")

ts = get_system(theta, timeout, model, frozen)

st.title("🛡️ TrustShield")
st.caption(f"Safety monitor backend: **{ts.monitor.backend}** · classifier: **{ts.classifier.name}**")

samples = sorted(p.name for p in SAMPLES.glob("*.eml")) if SAMPLES.exists() else []
c1, c2 = st.columns(2)
choice = c1.selectbox("Sample email", ["(none)"] + samples)
upload = c2.file_uploader("…or upload an .eml file", type=["eml", "txt"])
pasted = st.text_area("…or paste a raw email (headers and body)", height=120)

raw, name = None, None
if upload is not None:
    raw, name = upload.getvalue(), upload.name
elif pasted.strip():
    raw, name = pasted.encode(), "pasted"
elif choice != "(none)":
    raw, name = (SAMPLES / choice).read_bytes(), choice

if raw is not None and st.button("Analyze", type="primary"):
    import hashlib
    seen = ts.audit.has(hashlib.sha256(raw).hexdigest()[:16])
    # A repeat analysis still runs the full supervised path, but writes no second record.
    st.session_state["res"] = ts.process(raw, name, commit=not seen)
    st.session_state["note"] = ("This email already has a committed verdict in the audit log; "
                                "this re-run was not written again.") if seen else None

res = st.session_state.get("res")
if res:
    if st.session_state.get("note"):
        st.info(st.session_state["note"])
    colour = {"verified_legitimate": "green", "suspicious": "orange", "quarantined": "red"}[res.verdict]
    label = {"verified_legitimate": "INBOX · verified legitimate",
             "suspicious": "INBOX · suspicious (warning banner)",
             "quarantined": "QUARANTINED"}[res.verdict]
    st.markdown(f"## :{colour}[{label}]")
    st.write(f"**Rule:** {res.rule}  ·  **Decided by:** {res.backend}  ·  {res.elapsed_ms:.1f} ms")

    a = res.analysis
    if a:
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Phishing score", f"{a.classifier.score:.3f}")
        for col, key in ((m2, "spf"), (m3, "dkim"), (m4, "dmarc")):
            col.metric(key.upper(), getattr(a.evidence, key))
        st.write(f"Headers consistent (From / Reply-To / Return-Path): "
                 f"**{a.evidence.headers_consistent}** · evidence from `{a.evidence.source}`")

        left, right = st.columns([3, 2])
        with left:
            st.subheader(a.email.subject or "(no subject)")
            st.caption(f"From: {a.email.from_display} <{a.email.from_addr}>")
            body = html.escape(a.email.body_text[:4000])
            for term in sorted(a.classifier.highlights, key=len, reverse=True):
                body = re.sub(f"({re.escape(html.escape(term))})", r"<mark>\1</mark>",
                              body, flags=re.IGNORECASE)
            st.markdown(f"<div style='white-space:pre-wrap;font-size:0.9em'>{body}</div>",
                        unsafe_allow_html=True)
        with right:
            st.subheader("Features")
            st.json(a.classifier.features)
            if a.email.urls:
                st.subheader("URLs")
                st.write(a.email.urls[:15])

if AUDIT.exists():
    with st.expander("Audit log"):
        ok, msg = verify_chain(AUDIT)
        (st.success if ok else st.error)(f"Hash chain: {msg}")
        lines = AUDIT.read_text().splitlines()[-10:]
        st.code("\n".join(json.dumps(json.loads(x)["body"])[:400] for x in lines), language="json")
