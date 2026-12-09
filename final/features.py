"""Taylor - Feature Extraction module for the final project.

This creates the typed feature vector that goes to the AI classifier, formal safety monitor (Lean), and the pipeline integration.
Every feature is a typed claim so that they can be referenced in Lean consistently."""

from dataclasses import dataclass, asdict #needed to power EmailFeatures container
from urllib.parse import urlparse #needed for parsing URLs for reputation rules
import re #regular expressions for urgency phrases and domain extraction
import unicodedata #needed for homoglyph detection
import json #needed for handoff -> serializes the feature vector and interchangeable format

#typed feature container
@dataclass
class EmailFeatures: #defines shape of output, each is typed claim (required for Lean)
    url_reputation_score: float
    sender_recipient_mismatch: bool
    urgency_score: float
    homoglyph_domain: bool
    n_urls: int
    n_external_links: int

#shared constants/lookup tables
#place for all domain info
SUSPICIOUS_TLDS: set[str] = set() #modularity > hardcode, easy tuning against data
URL_SHORTENERS: set[str] = set()
BRAND_KEYWORDS: set[str] = set()
LEGIT_DOMAINS: set[str] = set()
URGENCY_PATTERNS: list[str] = []
URGENCY_RE = re.compile("|".join(URGENCY_PATTERNS), re.IGNORECASE)

#URL reputation heuristics
#condenses all URLs in an email into a 0-1 suspicion score, with url counts
def url_rep_score(urls:list[str]) -> tuple[float, int, int]: #score 0-1 -> higher score = higher suspicion
    if not urls:
            return 0.0, 0, 0
    total, n_ext = 0.0, 0
    for u in urls:
        score = 0.0
        try: #parsing url
            p = urlparse(u if "//" in u else "//" + u)
            host = (p.hostname or "").lower() #missing hostname
        except ValueError:
            score += 0.6 #malformed URL penalty
            host = ""
        if host in URL_SHORTENERS:
            score += 0.4 #hides true destination
        tld = host.rsplit(".", 1)[-1] if "." in host else "" #takes last dot label
        if tld in SUSPICIOUS_TLDS:
            score += 0.3 #checks suspicicous TLDs (.xyz, .tk)
        if re.search(r"\d+\.\d+\.\d+\.\d+", host):
            score += 0.5 #raw IP address as host
        if any(b in host for b in BRAND_KEYWORDS) and not host.endswith(
                ("paypal.com", "apple.com", "amazon.com", "microsoft.com", #common brand impersonations
                 "google.com", "chase.com", "wellsfargo.com", "netflix.com")):
            score += 0.5 #brand keyword in unofficial domain
        if u.startswith("http://"):
            score += 0.1 #no TLS
        if "-" in host: # - common in lookalike domains
            score += 0.1
        total += min(score, 1.0)
    return min(total / len(urls), 1.0), len(urls), len(urls)

#sender/recipient mismatch detection

#urgency language scoring

#Homoglyph-domain detection

#public entry point

#self test/smoke test