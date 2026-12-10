"""End-to-end pipeline and deadline supervisor.

    raw email -> parse -> (classifier score, authentication evidence)   [under a deadline]
              -> Lean safety monitor (verdictOf) -> verdict -> audit record

The deadline supervisor reaches Lean only as the Boolean `timedOut` flag, as in
Carlton's Pipeline.lean model. If parsing, the classifier or anything else fails to
finish within the deadline (or raises), the Lean program is still asked for the
verdict, with timedOut = true; theorem `timeout_quarantines` guarantees the answer
is `quarantined`. A committed verdict is never replaced: the audit log refuses a
second record for the same email.
"""
from __future__ import annotations

import hashlib
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .audit import AuditLog
from .auth import Evidence, extract_evidence
from .classifier import Classifier, ClassifierOutput, HeuristicClassifier
from .monitor import LeanMonitor
from .parser import ParsedEmail, parse_bytes

DEFAULT_TIMEOUT_S = 5.0
NO_EVIDENCE = Evidence("none", "none", "none", False, source="none",
                       detail="not available: deadline passed or pipeline error")


@dataclass
class Analysis:
    email: ParsedEmail
    evidence: Evidence
    classifier: ClassifierOutput


@dataclass
class Result:
    email_id: str
    name: str
    verdict: str                     # verified_legitimate | suspicious | quarantined
    destination: str                 # inbox | quarantine
    rule: str
    backend: str
    score_permille: int
    elapsed_ms: float
    timed_out: bool = False
    error: str | None = None
    analysis: Analysis | None = field(default=None, repr=False)

    def audit_body(self) -> dict:
        a = self.analysis
        return {
            "email_id": self.email_id,
            "name": self.name,
            "committed_at": datetime.now(timezone.utc).isoformat(),
            "verdict": self.verdict,
            "destination": self.destination,
            "rule": self.rule,
            "monitor_backend": self.backend,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "timed_out": self.timed_out,
            "error": self.error,
            "score_permille": self.score_permille,
            "subject": a.email.subject[:200] if a else None,
            "from": a.email.from_addr if a else None,
            "score": a.classifier.score if a else None,
            "classifier": a.classifier.model_name if a else None,
            "highlights": a.classifier.highlights if a else None,
            "evidence": a.evidence.to_dict() if a else None,
        }


class TrustShield:
    def __init__(self, classifier: Classifier | None = None, monitor: LeanMonitor | None = None,
                 timeout_s: float = DEFAULT_TIMEOUT_S, audit_path: str | None = None,
                 workers: int = 4):
        self.classifier = classifier or HeuristicClassifier()
        self.monitor = monitor or LeanMonitor()
        self.timeout_s = timeout_s
        self.audit = AuditLog(audit_path)
        self._pool = ThreadPoolExecutor(max_workers=workers)

    def analyze(self, raw: bytes) -> Analysis:
        email = parse_bytes(raw)
        return Analysis(email, extract_evidence(email), self.classifier.predict(email))

    def process(self, raw: bytes, name: str = "", commit: bool = True) -> Result:
        """Decide one email. commit=False re-runs the decision without a second audit record."""
        email_id = hashlib.sha256(raw).hexdigest()[:16]
        t0 = time.perf_counter()
        fut = self._pool.submit(self.analyze, raw)
        analysis, timed_out, error = None, False, None
        try:
            analysis = fut.result(timeout=self.timeout_s)
        except FutureTimeout:
            fut.cancel()  # a running thread cannot be killed; its late result is discarded
            timed_out = True
        except Exception as exc:  # parser/classifier crash: treated as no answer in time
            timed_out = True
            error = f"{type(exc).__name__}: {exc}"

        if analysis is not None:
            d = self.monitor.decide(analysis.evidence, analysis.classifier.score, timed_out=False)
        else:
            d = self.monitor.decide(NO_EVIDENCE, None, timed_out=True)
            if error:
                d.rule = f"pipeline error, default-deny ({error})"
            else:
                d.rule = f"deadline supervisor: no result within {self.timeout_s}s, default-deny"

        res = Result(email_id, name, d.verdict, "inbox" if d.delivered else "quarantine",
                     d.rule, d.backend, d.score_permille, (time.perf_counter() - t0) * 1000,
                     timed_out=timed_out, error=error, analysis=analysis)
        if commit:
            self.audit.commit(res.audit_body())
        return res

    def close(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
        self.monitor.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def result_dict(r: Result) -> dict:
    d = asdict(r)
    d.pop("analysis", None)
    return d
