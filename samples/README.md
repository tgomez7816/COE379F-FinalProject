# Demo samples

Expected verdicts with the heuristic placeholder classifier and θ = 700.
All files except `synthetic_legit_all_pass.eml` are unmodified emails from the
public corpora (SpamAssassin 2003 ham, Nazario 2024 phishing).

| File | SPF / DKIM / DMARC | Score | Verdict | What it shows |
|---|---|---|---|---|
| `synthetic_legit_all_pass.eml` | pass / pass / pass | 0.08 | verified_legitimate | The clean path. Synthetic, written for the demo |
| `phish_spf_fail_high_score_disk_quota.eml` | fail / none / none | 0.73 | **quarantined** | No Unsafe Delivery: failed auth and score ≥ θ |
| `phish_auth_pass_high_score.eml` | pass / pass / pass | 0.98 | suspicious | Authenticated sender, but the content looks like phishing |
| `phish_dmarc_permerror_low_score_prime.eml` | pass / pass / permerror | 0.18 | suspicious | Failed auth is never verified (Evidence Consistency) |
| `phish_spf_fail_low_score.eml` | fail / pass / pass | 0.08 | suspicious | Same property with an SPF failure |
| `ham_easy_mailing_list.eml`, `ham_hard_newsletter.eml` | none / none / none | 0.08 | suspicious | 2003 mail has no auth headers, so it can't be verified |
| `phish_auth_pass_low_score_google_share.eml` | pass / pass / pass | 0.08 | verified_legitimate | **Known limitation**: real Google Drive share abuse passes every check, and a weak classifier misses it |

To demo the timeout path, tick "Simulate a frozen model" in the Streamlit sidebar.
Any email then comes back `quarantined` (theorem `timeout_quarantines`).
