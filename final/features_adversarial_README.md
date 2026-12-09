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

