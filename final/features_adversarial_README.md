## Feature Functions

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