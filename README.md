# TrustShield

Final project for COE 379L Fall 2026: phishing detection with a machine-learning
classifier, where every final verdict is made by a safety monitor written and proved
correct in Lean 4.

```
raw email ─► parser ─┬─► content classifier ─────── phishing score ──┐
                     └─► authentication headers ─── SPF/DKIM/DMARC ──┼─► Lean monitor (verdictOf) ─► verdict ─► audit log
        deadline supervisor ──────────────────────── timedOut flag ──┘     verified_legitimate | suspicious | quarantined
```

## Team and Contributions

| Member | Role | Main files |
|---|---|---|
| Taylor Gomez | AI classifier: features, adversarial evaluation | `final/features.py`, `final/adversarial_eval.py` ([README](final/features_adversarial_README.md)) |
| Tanuj Tekkale | AI classifier: DistilBERT training, threshold selection, and test evaluation; adversarial evaluator setup and fixture report | `scripts/train_classifier.py`, `reports/`, `final/adversarial_eval.py`, `environment.yml` |
| Carlton Parker | Formal verification | `lean/` ([specification](Formal%20Methods%20Specification%20Document.pdf)) |
| Samarth Bhatt | Prototype integration: pipeline, Python–Lean bridge, demo, tests | `trustshield/`, `app.py`, `tests/`, `scripts/prepare_data.py`, `scripts/download_data.sh`, `samples/` |

The project proposal is [COE 379L_ Final Project Proposal.pdf](COE%20379L_%20Final%20Project%20Proposal.pdf).

## Quick start

```bash
pip install -r requirements.txt

# Lean (one-off): install elan, which fetches the version pinned in lean/lean-toolchain
curl -sSfL https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y
source ~/.elan/env
cd lean && lake build && cd ..        # checks every proof, builds lean/.lake/build/bin/trustshield_monitor

python -m pytest -q                   # 26 tests, incl. Lean-vs-Python comparison (~20 s)
python -m trustshield classify samples/
streamlit run app.py                  # live demo
```

For a reproducible Conda environment, run `conda env create -f environment.yml` and
`conda activate trustshield`. The default classifier is a lightweight heuristic baseline,
so the sample workflow runs before training or downloading model weights.

Full dataset and end-to-end evaluation:

```bash
bash scripts/download_data.sh         # SpamAssassin ham + Nazario phishing into data/raw/
python scripts/prepare_data.py        # dedup, clean, 70/15/15 split into data/splits/
python -m trustshield evaluate --phish data/splits/test/phish --ham data/splits/test/ham
```

Train the DistilBERT classifier on CPU or GPU and evaluate the selected checkpoint on the
held-out test split:

```bash
python scripts/train_classifier.py --data data/splits --out models/distilbert-phishing
python -m trustshield classify --model models/distilbert-phishing samples/
```

Training selects the classification threshold on `val.csv`; the CLI uses that threshold
automatically when the model is selected. It writes validation and test metrics beside the
model. Base weights are downloaded from Hugging Face the first time the
training command runs. To keep CPU training practical, the script defaults to two epochs,
batch size 8, and a 256-token limit; these can be adjusted with command-line options.

Adversarial evaluation uses a local Ollama model by default (`qwen3:8b`). Start Ollama with
that model pulled, then run the evaluation; no OpenAI API key is needed. Set
`OLLAMA_BASE_URL` or `OLLAMA_MODEL` to use a different local endpoint or model:

```bash
mkdir -p /data2/tanuj/ollama-models
export OLLAMA_MODELS=/data2/tanuj/ollama-models
ollama serve
# in another terminal
ollama pull qwen3:8b
python final/adversarial_eval.py --test-dir data/splits/test --model-dir models/distilbert-phishing
```

The workspace currently has Ollama 0.4.1, which should be upgraded before using current
Qwen models. The root filesystem has limited free space, so the command above stores model
weights on `/data2` instead.

For an offline, deterministic smoke run, `reports/adversarial_fixtures.jsonl` contains 25
Qwen3:8b paraphrase fixtures. The corresponding 25-phishing-email result is in
`reports/adversarial_report.json`. This workspace cannot connect to its installed Ollama
instance, so the report records `local_llm_connected: false` and `evaluation_mode:
simulated_qwen_fixture_replay`. Reproduce the fixture metrics with:

```bash
python final/adversarial_eval.py --test-dir data/splits/test --model-dir models/distilbert-phishing \
  --limit 25 --n-variants 1 --fixtures reports/adversarial_fixtures.jsonl \
  --out reports/adversarial_report.json
```

A live Ollama run requires a current Ollama installation, a running server, and the configured model.

In this fixture replay, the mean phishing score changed from 0.9967 to 0.9594, a mean drop of
0.0373; 1 of 25 emails detected at baseline fell below the threshold (4% evasion). These are
results for the prepared fixture set, not a live Ollama run.

`lake build` must be re-run after any change to `lean/`. On Windows the program is
`trustshield_monitor.exe`, which the pipeline finds automatically. Build output (`lean/.lake/`) is not
committed: a stale binary gives wrong answers silently.

## Repository layout

| Path | Contents |
|---|---|
| `lean/TrustShield/Auth.lean` | SPF, DKIM, DMARC result types; `authPasses` |
| `lean/TrustShield/Monitor.lean` | `Verdict`, `MonitorInput`, the rule `verdictOf`, safety theorems |
| `lean/TrustShield/Pipeline.lean` | Pipeline state model, liveness theorems |
| `lean/TrustShield/Examples.lean` | Ten edge-case checks |
| `lean/Main.lean` | The program Python calls |
| `trustshield/parser.py` | `.eml`/mbox → subject, body, URLs, links, authentication headers |
| `trustshield/auth.py` | Authentication-Results / Received-SPF → Lean's result values |
| `trustshield/classifier.py` | Classifier interface, heuristic placeholder, transformer loader |
| `trustshield/monitor.py` | Calls the Lean program; Python reference copy used only by tests |
| `trustshield/pipeline.py` | End-to-end pipeline and deadline supervisor |
| `trustshield/audit.py` | Hash-chained audit log |
| `trustshield/cli.py`, `app.py` | Command line and Streamlit demo |
| `tests/` | Pipeline tests and the Lean-vs-Python comparison |
| `scripts/download_data.sh`, `scripts/prepare_data.py` | Data download, deduplication, train/validation/test split |
| `scripts/train_classifier.py` | DistilBERT fine-tuning; picks the threshold on validation, reports test metrics |
| `reports/classifier_test_metrics.json` | Test metrics of the fine-tuned classifier |
| `reports/adversarial_fixtures.jsonl` | 25 prepared paraphrase fixtures for adversarial smoke evaluation |
| `reports/adversarial_report.json` | Adversarial smoke metrics and Ollama connection status |
| `environment.yml`, `requirements.txt` | Conda and pip environments |
| `samples/` | Demo emails, one for each verdict ([list](samples/README.md)) |
| `final/features.py` | Hand-crafted features: URL reputation, sender mismatch, urgency, homoglyph domains |
| `final/adversarial_eval.py` | Paraphrase-attack robustness evaluation of the classifier |
| `Formal Methods Specification Document.pdf` | Formal specification and proof summary |

## Decision rule (`verdictOf`, lean/TrustShield/Monitor.lean)

Scores and the threshold θ are integers from 0 to 1000 (probability × 1000). Authenticated
means SPF, DKIM and DMARC all return `pass`. Default θ = 700, to be tuned on the validation split.

| Condition (checked in order) | Verdict | Delivered |
|---|---|---|
| Timed out | quarantined | no |
| Authenticated, score < θ | verified_legitimate | yes |
| Authenticated, score ≥ θ | suspicious | yes, with warning |
| Not authenticated, score ≥ θ | quarantined | no |
| Not authenticated, score < θ | suspicious | yes, with warning |

## Proved properties

All checked by `lake build`. Details in the [Formal Methods Specification Document](Formal%20Methods%20Specification%20Document.pdf).

| Property | Theorem | Guarantee, for every θ and every email |
|---|---|---|
| Evidence Consistency | `evidence_consistency` | Failed authentication is never verified_legitimate |
| No Unsafe Delivery | `no_unsafe_delivery` | Failed authentication with score ≥ θ is never delivered |
| Default-deny | `timeout_quarantines` | A timeout always gives quarantined |
| Eventual Decision | `decided_within_two`, `eventual_decision` | Every email is decided within 2 transitions |
| Exactly one verdict | `decided_stable` | A decided verdict never changes |
| Timeout in the pipeline | `timeout_decides_quarantined` | A timed-out email ends decided as quarantined |

## How Python uses the Lean monitor

The verdict always comes from the compiled Lean program, never from Python:

```
lean/.lake/build/bin/trustshield_monitor <spf> <dkim> <dmarc> <score> <theta> <timedOut>
  → verified_legitimate | suspicious | quarantined     (exit code 1 on unrecognised input)
```

* **Evidence.** `auth.py` reads the top `Authentication-Results` header (added by the receiving
  server) and keeps each result at the detail of Lean's types, e.g. `softfail` or `permerror`.
  Lean, not Python, decides what counts as passing. Missing headers and values Lean has no
  constructor for become `none`. Results are read as recorded, with no live DNS lookups, because
  the corpus emails are years old.
* **Deadline supervisor.** Parsing and classification run under a deadline (default 5 s).
  If they time out or crash, Python still asks Lean, with `timedOut = true`, so
  `timeout_quarantines` decides the outcome.
* **Fail-safe bridge.** A non-zero exit, unexpected output or an unavailable program is treated
  as `quarantined`. If the program is not built, the audit log records
  `"monitor_backend": "python-reference"`.
* **Not proved, covered by tests:** header parsing, score rounding, the command-line
  interface, and the Python timer's match with Pipeline.lean's model.
  `tests/test_monitor_equivalence.py` runs the Lean program against a Python copy of `verdictOf` on
  all 175 SPF × DKIM × DMARC combinations, both `timedOut` values and every score where the
  verdict can change, under five thresholds (over 4,000 cases).
* **Audit log.** Every verdict is written once to a hash-chained JSON Lines file. Editing,
  deleting or reordering a record breaks the chain (`python -m trustshield verify-audit <file>`).

## Results

### Fine-tuned classifier (DistilBERT)

From [reports/classifier_test_metrics.json](reports/classifier_test_metrics.json): one epoch on CPU,
128-token limit, threshold 0.85 chosen on the validation split, evaluated on the held-out test split.

| Test emails | Accuracy | Precision | Recall | F1 | TP | FP | FN | TN |
|---|---|---|---|---|---|---|---|---|
| 827 | 0.996 | 0.986 | 1.000 | 0.993 | 211 | 3 | 0 | 613 |

The trained weights are generated locally under `models/` and are not checked in.

**Caveat.** The legitimate emails are from 2003 and the phishing emails from 2022–2025, so part
of this score may come from telling the two eras apart (topics, formatting, vocabulary) rather
than from detecting phishing. Results on a same-era dataset would likely be lower.

### End-to-end verdicts with the heuristic baseline (θ = 700)

Measured on an earlier 523-email test split (114 phishing, 409 ham), so these counts are not
directly comparable with the 827-email split above. They show how the Lean rule's three verdicts
behave with a weak classifier.

| Verdict | Phishing | Ham |
|---|---|---|
| quarantined | 6 | 0 |
| suspicious | 71 | 409 |
| verified_legitimate | 37 | 0 |

* Quarantine as the positive class: precision 1.00, recall 0.05.
* Any warning (quarantined or suspicious) as the positive class: recall 0.68, precision 0.16.

### Findings to note in the report

* **The datasets differ in their headers.** The 2003 SpamAssassin ham has no
  Authentication-Results headers, but 99.7% of the 2024 Nazario phishing does. So no ham can be
  `verified_legitimate`, and all of it is `suspicious`. A classifier given header features
  could also learn "has auth header ⇒ phishing". The classifier should use subject and body
  text only.
* **Most phishing passes authentication.** About half of the 2024 phishing emails pass SPF,
  DKIM and DMARC, for example real Google Drive share notifications. Authentication proves who
  sent an email, not that it is safe.
* **Known limitation.** An authenticated email that the classifier scores below θ is
  `verified_legitimate`. With the placeholder classifier this happened to 37 test phishing
  emails (see `samples/phish_auth_pass_low_score_google_share.eml`). A stronger classifier
  reduces this. The proofs bound what the system can do with any score, but cannot make a
  score correct.

## Data sources

* SpamAssassin public corpus, 2003 ham: <https://spamassassin.apache.org/old/publiccorpus/>
* Nazario phishing corpus, 2022–2025: <https://monkey.org/~jose/phishing/>

## References

* RFC 7208, Sender Policy Framework (SPF). RFC 6376, DomainKeys Identified Mail (DKIM).
  RFC 7489, DMARC. RFC 8601, the Authentication-Results header.
* Lean 4 and Lake: <https://lean-lang.org>
* COE 379L course notes, Units 1–3: <https://coe-379l-fa26.readthedocs.io>

## AI use

Integration code (`trustshield/`, `app.py`, `scripts/`) was written with the help of
Claude (Anthropic). It was reviewed and run by Samarth Bhatt. AI use in the Lean files is noted at
the top of each file. All else was written by group members.
