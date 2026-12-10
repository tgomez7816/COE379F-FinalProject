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
                ("paypal.com", "apple.com", "amazon.com", "microsoft.com", #common brand impersonations (AI suggested)
                 "google.com", "chase.com", "wellsfargo.com", "netflix.com")):
            score += 0.5 #brand keyword in unofficial domain
        if u.startswith("http://"):
            score += 0.1 #no TLS
        if "-" in host: # - common in lookalike domains
            score += 0.1
        total += min(score, 1.0)
    return min(total / len(urls), 1.0), len(urls), len(urls)

#sender/recipient mismatch detection -> header consistency clain BUT not same as SPF/DKIM/DMARC results
def sender_recipient_mismatch(from_header: str, return_path: str) -> bool: #true when display 'From' != sender/return-path
    def domain(addr: str) -> str: 
        m = re.search(r"@([\w.\-]+)", addr or "")
        return m.group(1).lower() if m else ""
    from_dom = domain(from_header) #display 'From'
    env_dom = domain(return_path) #sender
    return bool(from_dom and env_dom and from_dom != env_dom)

#urgency language scoring
URGENCY_PATTERNS = [ #common urgency/threat phrases used in phishing (AI suggested)
    r"\burgent(ly)?\b", r"\bimmediately\b", r"\bwithin\s+\d+\s+(hours?|minutes?)\b",
    r"\bact\s+now\b", r"\bexpire[ds]?\b", r"\bsuspend(ed|s)?\b",
    r"\bverify\s+your\s+(account|identity)\b", r"\bfinal\s+(warning|notice)\b",
    r"\baccount\s+(locked|blocked|disabled)\b", r"\bclick\s+here\b",
    r"\bsecurity\s+alert\b", r"\bunauthorized\s+(login|access)\b",
    r"\bavoid\s+(suspension|deactivation)\b", r"\b24\s*hours\b",
]
URGENCY_RE = re.compile("|".join(URGENCY_PATTERNS), re.IGNORECASE) 

def urgency_score(body: str, subject: str = "") -> float: #density of urgency phrases, normalized by text length
    text = f"{subject}\n{body}"
    hits = len(URGENCY_RE.findall(text)) #gets all matches from urgency patterns
    words = max(len(text.split()), 1)
    return min(hits / (words / 50.0) / 3.0, 1.0) #saturates ~3 hits/50 words

#homoglyph-domain detection
LEGIT_DOMAINS = {"paypal.com", "apple.com", "amazon.com", "microsoft.com", #common legitimate domains (AI suggested)
                 "google.com", "chase.com", "wellsfargo.com", "netflix.com",
                 "outlook.com", "gmail.com"}

def _skeleton(domain: str) -> str: #NFKD-fold confusables to a skeleton
    d = unicodedata.normalize("NFKD", domain).encode("ascii", "ignore").decode() #breaks characters into base components -> convert to bytes, drop what can't be ASCII -> back to str
    table = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", #transition table, maps confusing characters to visual equivalent
                           "7": "t", "4": "a", "8": "b"})
    d = d.replace("vv", "w") #two character error fix
    return d.lower().translate(table)

def homog_domain(from_header: str, urls: list[str]) -> bool: #returns True if any observed domain is a lookalike of a known brand domain
    candidates = []
    m = re.search(r"@([\w.\-]+)", from_header or "") #gets domain from sender address
    if m:
        candidates.append(m.group(1).lower())
    for u in urls:
        try:
            h = urlparse(u if "//" in u else "//" + u).hostname #adds // so urlparse can work
            if h:
                candidates.append(h.lower())
        except ValueError: #malformed urls are skipped
            pass
    for c in candidates:
        sk = _skeleton(c) #computes the canonical skeleton
        for legit in LEGIT_DOMAINS:
            if c == legit: #if exactly = -> no flag for legitimate cite
                continue
            if sk == _skeleton(legit) or _leven_close(sk, legit): #checks for canonical confusables and typosquatting
                return True
    return False

def _leven_close(a: str, b: str, tol: int = 2) -> bool:
    if abs(len(a) - len(b)) > tol: #early exit for strings with length differences > tol
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1] <= tol

#public entry point
#takes all features into a single object
def extract_features(email: dict) -> EmailFeatures: #email: parsed email dict with keys 'body', 'subject', 'from', 'return_path', 'urls'
    url_score, n_urls, n_ext = url_rep_score(email.get("urls", [])) #unpacks url_rep_score tuple
    return EmailFeatures(
        url_reputation_score=url_score, #complete url suspicion score
        sender_recipient_mismatch=sender_recipient_mismatch( #sender/recipient mismatch check
            email.get("from", ""), email.get("return_path", "")),
        urgency_score=urgency_score(email.get("body", ""), #urgency density score
                                    email.get("subject", "")),
        homoglyph_domain=homog_domain( #lookalike domain check
            email.get("from", ""), email.get("urls", [])),
        n_urls=n_urls,
        n_external_links=n_ext,
    )

#self test (AI suggested)
if __name__ == "__main__":
    sample_email = {
        "subject": "URGENT: Your account has been suspended!",
        "from": "PayPal Security <security@paypa1-verify.com>",
        "return_path": "bounce@mailer-random-site.xyz",
        "body": (
            "Dear customer,\n\n"
            "We detected unauthorized access to your account. "
            "Your account has been suspended. To avoid suspension "
            "permanently, you must verify your identity within 24 hours "
            "by clicking here: http://paypa1-verify.com/login\n\n"
            "Act now — this is your final warning!\n"
        ),
        "urls": [
            "http://paypa1-verify.com/login",
            "http://192.168.44.7/confirm",
            "https://bit.ly/3xYzAbc",
        ],
    }

    features = extract_features(sample_email)
    print(features)
