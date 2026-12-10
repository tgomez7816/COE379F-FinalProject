"""Content classifier interface (owned by the AI Classifier team).

The pipeline only depends on the `Classifier` protocol below:

    predict(email: ParsedEmail) -> ClassifierOutput   # score in [0, 1], 1 = phishing

Two implementations ship here:

* HeuristicClassifier - a placeholder built from the hand-crafted features in the
  proposal (urgency language, URL reputation heuristics, homoglyph domains,
  link-text mismatch). It lets the whole pipeline run before the model is trained,
  and remains a useful baseline for the evaluation report.
* TransformerClassifier - loads the fine-tuned model from a Hugging Face model
  folder. Taylor and Tanuj: keep the label convention (index 1 = phishing) or set
  `phishing_label` when constructing it.
"""
from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlparse

from .parser import ParsedEmail


@dataclass
class ClassifierOutput:
    score: float                                         # P(phishing), 0..1
    highlights: list[str] = field(default_factory=list)  # suspicious tokens/phrases
    features: dict[str, float] = field(default_factory=dict)
    model_name: str = ""


class Classifier(Protocol):
    name: str

    def predict(self, email: ParsedEmail) -> ClassifierOutput: ...


# ---------------------------------------------------------------- features

URGENCY_TERMS = [
    "urgent", "immediately", "verify your", "confirm your", "account suspended",
    "suspended", "unusual activity", "unusual sign-in", "within 24 hours", "within 48 hours",
    "final notice", "action required", "password expire", "your password", "click here",
    "log in", "login", "sign in", "update your", "validate", "locked", "restricted",
    "invoice", "payment", "wire transfer", "gift card", "mailbox", "storage is full",
    "quota", "security alert", "limited time", "deactivat",
]

IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rebrand.ly",
              "cutt.ly", "shorturl.at", "rb.gy"}


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def looks_homoglyph(host: str) -> bool:
    """Punycode labels or non-ASCII characters that normalise to ASCII look-alikes."""
    if "xn--" in host:
        return True
    if any(ord(c) > 127 for c in host):
        folded = unicodedata.normalize("NFKD", host).encode("ascii", "ignore").decode()
        return folded != host
    return False


def extract_features(e: ParsedEmail) -> tuple[dict[str, float], list[str]]:
    text = f"{e.subject}\n{e.body_text}".lower()
    hits = [t for t in URGENCY_TERMS if t in text]
    hosts = [h for h in (_host(u) for u in e.urls) if h]

    mismatched = 0
    for href, label in e.anchors:
        label_host = _host(label if label.startswith("http") else "http://" + label) \
            if re.match(r"^(https?://)?[\w.-]+\.[a-z]{2,}(/|$)", label.strip(), re.I) else ""
        if label_host and _host(href) and label_host.split(".")[-2:] != _host(href).split(".")[-2:]:
            mismatched += 1

    brands = ["paypal", "microsoft", "office 365", "apple", "amazon", "netflix", "docusign",
              "wells fargo", "chase", "bank of america", "outlook", "dhl", "fedex", "usps"]
    disp = (e.from_display + " " + e.subject).lower()
    brand_spoof = any(b in disp and b.split()[0] not in e.from_domain for b in brands)

    feats = {
        "urgency_hits": float(len(hits)),
        "n_urls": float(len(e.urls)),
        "ip_url": float(any(IP_HOST_RE.match(h) for h in hosts)),
        "shortener_url": float(any(h in SHORTENERS for h in hosts)),
        "homoglyph_domain": float(any(looks_homoglyph(h) for h in hosts + [e.from_domain])),
        "link_text_mismatch": float(mismatched),
        "brand_display_spoof": float(brand_spoof),
        "has_attachment_html": float(any(a.lower().endswith((".htm", ".html", ".shtml"))
                                         for a in e.attachments)),
    }
    return feats, hits


class HeuristicClassifier:
    """Placeholder until the fine-tuned transformer is ready. Weights are hand-set."""
    name = "heuristic-v0"
    WEIGHTS = {
        # n_urls carries no weight: SpamAssassin newsletters contain more links than phishing.
        "urgency_hits": 0.85, "n_urls": 0.0, "ip_url": 1.5, "shortener_url": 0.8,
        "homoglyph_domain": 2.0, "link_text_mismatch": 1.2, "brand_display_spoof": 1.6,
        "has_attachment_html": 1.8,
    }
    BIAS = -2.4

    def predict(self, email: ParsedEmail) -> ClassifierOutput:
        feats, hits = extract_features(email)
        z = self.BIAS + sum(self.WEIGHTS[k] * min(v, 6.0) for k, v in feats.items())
        return ClassifierOutput(score=1 / (1 + math.exp(-z)), highlights=hits,
                                features=feats, model_name=self.name)


class TransformerClassifier:
    """Wraps a fine-tuned sequence-classification model (e.g. DistilBERT) from a folder."""

    def __init__(self, model_dir: str, phishing_label: int = 1, max_length: int = 512):
        from transformers import AutoModelForSequenceClassification, AutoTokenizer  # lazy
        import torch

        self._torch = torch
        self.tok = AutoTokenizer.from_pretrained(model_dir)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_dir).eval()
        self.phishing_label = phishing_label
        self.max_length = max_length
        self.name = f"transformer:{model_dir}"

    def predict(self, email: ParsedEmail) -> ClassifierOutput:
        text = f"{email.subject}\n\n{email.body_text}"
        enc = self.tok(text, truncation=True, max_length=self.max_length, return_tensors="pt")
        with self._torch.no_grad():
            probs = self._torch.softmax(self.model(**enc).logits, dim=-1)[0]
        feats, hits = extract_features(email)
        return ClassifierOutput(score=float(probs[self.phishing_label]), highlights=hits,
                                features=feats, model_name=self.name)


def load_classifier(model_dir: str | None) -> Classifier:
    return TransformerClassifier(model_dir) if model_dir else HeuristicClassifier()
