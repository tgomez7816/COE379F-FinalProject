"""Authentication checks: turn headers into typed evidence for the Lean monitor.

The corpora are historical, so we cannot re-run live SPF/DKIM/DMARC lookups
(DNS records have changed or vanished). Instead we read the results that the
receiving mail server recorded in the Authentication-Results header
(RFC 8601) and, as a fallback for SPF, the Received-SPF header (RFC 7208).

Each result is kept at the full detail of the Lean types in
lean/TrustShield/Auth.lean, so the Lean program (not Python) decides what
counts as passing:

    SPFResult   : pass | fail | softfail | neutral | none | temperror | permerror
    DKIMResult  : pass | fail | none | temperror | permerror
    DMARCResult : pass | fail | none | temperror | permerror

A token the server wrote that the Lean type has no constructor for (for example
DKIM "neutral" or DMARC "bestguesspass") becomes "none". Missing headers are
also "none". In Lean, `authPasses` requires all three to be `pass`, so neither
can ever make an email look authenticated.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from .parser import ParsedEmail, domain_of

SPF_VALUES = ("pass", "fail", "softfail", "neutral", "none", "temperror", "permerror")
DKIM_VALUES = ("pass", "fail", "none", "temperror", "permerror")
DMARC_VALUES = ("pass", "fail", "none", "temperror", "permerror")

# Spellings seen in real headers that map onto a Lean constructor.
_ALIASES = {"hardfail": "fail"}


def normalize(token: str | None, allowed: tuple[str, ...]) -> str:
    """Map a header token to one of the Lean constructor names; anything else is 'none'."""
    if not token:
        return "none"
    t = _ALIASES.get(token.strip().lower(), token.strip().lower())
    return t if t in allowed else "none"


@dataclass(frozen=True)
class Evidence:
    spf: str
    dkim: str
    dmarc: str
    # Context for the audit record and the demo only; the Lean monitor never sees it.
    headers_consistent: bool = True  # From / Reply-To / Return-Path organisational domains agree
    source: str = ""                 # which header the results came from
    detail: str = ""

    def __post_init__(self):
        for value, allowed, name in ((self.spf, SPF_VALUES, "spf"),
                                     (self.dkim, DKIM_VALUES, "dkim"),
                                     (self.dmarc, DMARC_VALUES, "dmarc")):
            if value not in allowed:
                raise ValueError(f"{name}={value!r} is not a Lean {name.upper()} result")

    @property
    def all_pass(self) -> bool:
        """Python view of Lean's authPasses, for display only."""
        return self.spf == self.dkim == self.dmarc == "pass"

    def to_dict(self) -> dict:
        return asdict(self)


def _first(pattern: str, text: str) -> str | None:
    m = re.search(pattern, text, re.IGNORECASE)
    return m.group(1) if m else None


def _dkim_from(text: str) -> str:
    # A message can carry several DKIM signatures; one valid signature is enough.
    results = [normalize(t, DKIM_VALUES)
               for t in re.findall(r"\bdkim\s*=\s*([a-z]+)", text, re.IGNORECASE)]
    for preferred in ("pass", "fail", "permerror", "temperror"):
        if preferred in results:
            return preferred
    return "none"


# Second-level suffixes where the organisational domain has three labels.
_MULTI_SUFFIXES = {"co.uk", "ac.uk", "gov.uk", "org.uk", "com.au", "net.au", "co.jp",
                   "co.in", "com.br", "com.cn", "co.nz", "co.za", "com.mx", "com.tr"}


def org_domain(domain: str) -> str:
    """Approximate organisational domain (no full Public Suffix List, by design: no network)."""
    labels = [p for p in domain.lower().strip(".").split(".") if p]
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def headers_consistent(p: ParsedEmail) -> bool:
    """True when Reply-To and Return-Path (where present) share the From: organisational domain."""
    base = org_domain(p.from_domain)
    if not base:
        return False
    for other in (p.reply_to, p.return_path):
        d = domain_of(other)
        if d and org_domain(d) != base:
            return False
    return True


def extract_evidence(p: ParsedEmail) -> Evidence:
    consistent = headers_consistent(p)
    if p.auth_results_headers:
        # The topmost header was added by the final receiving server: trust that one,
        # since anything further down could have been forged by the sender.
        top = p.auth_results_headers[0]
        return Evidence(
            spf=normalize(_first(r"\bspf\s*=\s*([a-z]+)", top), SPF_VALUES),
            dkim=_dkim_from(top),
            dmarc=normalize(_first(r"\bdmarc\s*=\s*([a-z]+)", top), DMARC_VALUES),
            headers_consistent=consistent,
            source="Authentication-Results",
            detail=top[:300],
        )
    if p.received_spf_headers:
        top = p.received_spf_headers[0]
        return Evidence(
            spf=normalize(_first(r"^\s*([a-z]+)", top), SPF_VALUES),
            dkim="none", dmarc="none",
            headers_consistent=consistent,
            source="Received-SPF",
            detail=top[:300],
        )
    return Evidence("none", "none", "none", consistent,
                    source="none", detail="no authentication headers present")
