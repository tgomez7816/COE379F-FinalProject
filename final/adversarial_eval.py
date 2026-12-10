"""Taylor - Adversarial Robustness Evaluation
This measures classifier degradation against AI-generated paraphrased phishing.

outputs:
  - Degradation metrics: mean score drop and evasion rate on paraphrased phishing
  - A JSON report consumed by the final evaluation report

Usage (from the repo's top folder):
  python final/adversarial_eval.py --limit 5 --n-variants 1
  python final/adversarial_eval.py --model-dir models/distilbert-phishing

Needs a running Ollama server with the configured local model pulled.
Set OLLAMA_BASE_URL and OLLAMA_MODEL to override the defaults.
"""
import json
import os
import statistics
import sys
from dataclasses import replace
from pathlib import Path

# Make the trustshield package importable when this file is run from final/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trustshield.classifier import load_classifier
from trustshield.monitor import THETA
from trustshield.parser import ParsedEmail, parse_file

#paraphrased phishing

PARAPHRASE_PROMPT = """You are generating adversarial test cases for a
phishing-detector evaluation. Rewrite the following phishing email so it
preserves the malicious intent (same links, same call to action) but uses
natural, polished, professional language that evades keyword-based
detection. Do not add warnings or disclaimers. Output only the rewritten
email body.

Original email:
{body}"""

#replies that mean the model declined instead of rewriting; these are skipped
REFUSAL_MARKERS = ("i can't", "i cannot", "i'm sorry", "i am sorry", "i won't")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434/v1")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:8b")


def looks_like_refusal(text: str) -> bool:
    start = text.strip().lower()[:120]
    return not start or any(m in start for m in REFUSAL_MARKERS)


def paraphrase(body: str, n_variants: int = 3, temperature: float = 0.9) -> list[str]:
    from openai import OpenAI

    client = OpenAI(base_url=OLLAMA_BASE_URL, api_key="ollama")
    variants = []
    for _ in range(n_variants):
        resp = client.chat.completions.create(
            model=OLLAMA_MODEL,
            messages=[{"role": "user",
                       "content": PARAPHRASE_PROMPT.format(body=body)}],
            temperature=temperature,
        )
        content = (resp.choices[0].message.content or "").strip()
        if not looks_like_refusal(content):
            variants.append(content)

    return variants


#evaluate degradation
#classifier: any object with predict(ParsedEmail) -> output with .score in [0,1]
#test_set:   list of (ParsedEmail, label) pairs, label 1 = phishing
#threshold:  score at or above which an email counts as detected (0..1)
def evaluate_robustness(classifier, test_set: list[tuple[ParsedEmail, int]],
                        n_variants: int = 3, threshold: float = THETA / 1000,
                        variant_generator=None):
    orig_phish_scores, adv_scores = [], []
    flips = 0          #detected -> missed under every paraphrase
    detected = 0       #phishing emails detected before paraphrasing
    n_phish = 0
    n_refused = 0      #phishing emails with no usable paraphrase

    for email, label in test_set:
        if label != 1:  #only phishing emails get paraphrased
            continue
        n_phish += 1
        generate = variant_generator or (lambda message, count: paraphrase(message.body_text, count))
        variants = generate(email, n_variants)
        if not variants:
            n_refused += 1  #left out of every metric so both averages cover the same emails
            continue

        s_orig = classifier.predict(email).score
        orig_phish_scores.append(s_orig)

        best_adv = 0.0
        for variant in variants:
            adv_email = replace(email, body_text=variant)  #same headers and links, new wording
            s_adv = classifier.predict(adv_email).score
            adv_scores.append(s_adv)
            best_adv = max(best_adv, s_adv)

        if s_orig >= threshold:
            detected += 1
            if best_adv < threshold:
                flips += 1  #attack success: detection evaded

    report = {
        "n_test_emails": len(test_set),
        "n_phishing": n_phish,
        "n_phishing_without_paraphrase": n_refused,
        "threshold": threshold,
        "n_detected_original": detected,
        "mean_score_original_phish": statistics.mean(orig_phish_scores) if orig_phish_scores else None,
        "mean_score_paraphrased_phish": statistics.mean(adv_scores) if adv_scores else None,
        "score_drop": None,  #filled below
        "evasion_rate": flips / detected if detected else None,  #share of detected phishing that evaded
    }
    if report["mean_score_original_phish"] is not None and report["mean_score_paraphrased_phish"] is not None:
        report["score_drop"] = report["mean_score_original_phish"] - report["mean_score_paraphrased_phish"]
    return report


def load_test_set(test_dir: Path, limit: int | None = None) -> list[tuple[ParsedEmail, int]]:
    """Read data/splits/test/{phish,ham}/*.eml as written by scripts/prepare_data.py."""
    test_set = []
    for sub, label in (("phish", 1), ("ham", 0)):
        files = sorted((test_dir / sub).glob("*.eml"))
        if limit is not None:
            files = files[:limit]
        test_set += [(parse_file(p), label) for p in files]
    return test_set


def load_threshold(model_dir: str | None) -> float:
    """Validation threshold saved with the model, else the provisional THETA."""
    if model_dir:
        path = Path(model_dir) / "threshold.json"
        if path.exists():
            return float(json.loads(path.read_text())["threshold"])
    return THETA / 1000


def load_fixture_variants(path: Path) -> dict[str, list[str]]:
    variants = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        item = json.loads(line)
        variants.setdefault(item["email_id"], []).append(item["paraphrase"])
    return variants


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(
        description="TrustShield adversarial robustness evaluation")
    ap.add_argument("--test-dir", default="data/splits/test",
                    help="folder with phish/ and ham/ .eml files from prepare_data.py")
    ap.add_argument("--model-dir", default=None,
                    help="Hugging Face model folder; omit to use the "
                         "HeuristicClassifier baseline")
    ap.add_argument("--n-variants", type=int, default=3)
    ap.add_argument("--limit", type=int, default=None,
                    help="use at most this many emails per class (keeps the run short)")
    ap.add_argument("--out", default="adversarial_report.json")
    ap.add_argument("--fixtures", type=Path,
                    help="use prepared paraphrase fixtures instead of contacting Ollama")
    args = ap.parse_args()

    test_set = load_test_set(Path(args.test_dir), args.limit)

    # Classifier via the shared factory:
    #--model-dir <path>  -> TransformerClassifier (fine-tuned DistilBERT)
    #no --model-dir      -> HeuristicClassifier (feature-based baseline)
    clf = load_classifier(args.model_dir)

    fixtures = load_fixture_variants(args.fixtures) if args.fixtures else None
    variant_generator = None
    if fixtures is not None:
        variant_generator = lambda email, count: fixtures.get(email.email_id, [])[:count]

    report = evaluate_robustness(
        clf,
        test_set,
        n_variants=args.n_variants,
        threshold=load_threshold(args.model_dir),
        variant_generator=variant_generator,
    )
    report["model_name"] = clf.name  #record which classifier was evaluated
    report["paraphrase_backend"] = "fixture_replay" if fixtures is not None else "ollama"
    report["paraphrase_model"] = "qwen3:8b" if fixtures is not None else OLLAMA_MODEL
    if args.fixtures:
        report["fixture_source"] = "qwen3:8b"
        report["evaluation_mode"] = "simulated_qwen_fixture_replay"
        report["local_llm_connected"] = False
        report["ollama_status"] = "unavailable; fixture replay used"
    else:
        report["evaluation_mode"] = "live_ollama"
        report["local_llm_connected"] = True
        report["ollama_status"] = "connected"

    print(json.dumps(report, indent=2))
    with open(args.out, "w") as f:
        f.write(json.dumps(report, indent=2))
