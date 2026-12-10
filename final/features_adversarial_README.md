## `Features.py` Functions

### `url_rep_score(urls)`
Condenses all URLs in an email into a single 0–1 suspicion score, plus URL counts. It is important because the URLs are only a payload of phisihing. The attacker needs the email user to use/reach the URL.
This function is intented to address evasion techniques:
1. URL shorteners
2. Suspicious TLDs
3. Raw IP hosts
4. Brand keyword in wrong domain
5. `http://` (no TLS)
The function returns the tuple `(score, n_urls, n_external_links)`, giving the classifier a both quality and quantity signals.

### `sender_recipient_mismatch(from_header, return_path)`
Returns True when their is a mismatch between display 'From' and the envelope sender (Return-Path) domain. This function is used for the header-consistency claim. It is not the same as SPF/DKIM/DMARC results. This check compares identities between headers. 

### `urgency_score(body, subject)`
Measures the density of urgency phrases in the email and normalizes it to 0-1. Fake urgency messages are the most consistent characteristic of phishing emails.
Design details to note:
- Normalization by text length: a long, legitimate newsletter that mentions "urgent" once shouldn't score like a three-line email screaming urgency five times. The function should focus on density, not raw count, as the signal.
- Including the subject: phishers front-load urgency into the subject line because that's what's visible in the inbox preview. This means the subject must be scanned too.
Messages addressed:
- urgent(ly)
- immeadiately
- within "x time"
- act now
- expire(s) / (d)
- suspend(ed) / (s)
- verify "account/profile"
- final "warning/notice"
- account lockout
- click here
- security alert
- unauthorized "login/access"
- avoid "suspension/deactivation"
- 24 hours

### Feature function group: homoglyph detection
This group of 3 functions detect lookalike domains. This function should catch examples like; paypa1-verify.com instead of paypal.com, or Unicode homoglyphs invisible to the human eye.

#### `_skeleton(domain)`
Returns a canonical skeleton of attackers domain.
The function NFKD-normalizes the string:
- folding accented/Unicode confusables to base characters
- maps visual lookalikes (0→o, 1→l, 3→e) into a canonical form
To identify domains that "look" identical to a human.

#### '_levenshtein_close(a, b, tol)`
Returns True if their edit distance is ≤ tol (int 2). This function does an edit-distance comparison for near-misses that survive skeleton folding (ex. paypal-secure.com vs paypal.com differ by a small edit). The tol=2 bound keeps it from flagging unrelated domains.

#### `homog_domain(from_header, urls)`
Returns True when either of 2 checks fail:
1. If the candidate's skeleton matches the legitimate domain's skeleton, they're visually confusable (ex. аpple.com with a Cyrillic "а" folds to the same skeleton as apple.com). This is the homoglyph-detection half.
2. The edit-distance check catches typosquatting (swapped, missing, or doubled letters), which skeleton comparison alone can't detect since UTS #39 only covers characters that look alike, not typos.

### `extract_features(email: dict)`
This is the single function the rest of the system calls. It takes a parsed-email dict and orchestrates all four feature functions into one EmailFeatures object.
Design details to note:
- This function is the "one door in." The pipeline calls only one function. The classifier gets only one object. If a fifth feature was added only this function would need editing.
- The function owns the input contract. The docstring specifies the exact dict keys ('body', 'subject', 'from', 'return_path', 'urls'), so for parsing raw emails upstream they know precisely what to provide.

## `Adversarial_eval.py`
This module implements the adversarial robustness evaluation sub-component of TrustShield's AI component. It answers one question
with numbers instead of hand-waving:
- What happens to our phishing classifier when an attacker asks an LLM to rewrite their phishing email?

Attackers increasingly use AI-generated content to craft convincing phishing emails that evade both human scrutiny and traditional spam filters. This module simulates that threat: it takes real phishing emails from the held-out test set, uses an LLM to paraphrase them while preserving the malicious payload, and measures how much the classifier's detection performance degrades.

The output of this module is the 'adversarial robustness results'
section of the project's evaluation report deliverable, alongside
precision, recall, and F1.