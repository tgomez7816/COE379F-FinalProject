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

#sender/recipient mismatch detection

#urgency language scoring

#Homoglyph-domain detection

#public entry point

#self test/smoke test