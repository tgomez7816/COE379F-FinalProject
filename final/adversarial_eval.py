"""Taylor - Adversarial Robustness Evaluation
This measures classifier degradation against AI-generated paraphrased phishing.

outputs:
  - Per-attack-type degradation metrics (recall/F1 drop)
  - A JSON report consumed by the final evaluation report
"""
import json
import statistics
from features import extract_features #gets the EmailFeatures

#paraphrased phishing

PARAPHRASE_PROMPT = """You are generating adversarial test cases for a
phishing-detector evaluation. Rewrite the following phishing email so it
preserves the malicious intent (same links, same call to action) but uses
natural, polished, professional language that evades keyword-based
detection. Do not add warnings or disclaimers. Output only the rewritten
email body.

Original email:
{body}"""

def paraphrase(body: str, n_variants: int = 3, temperature: float = 0.9) -> list[str]:
    from openai import OpenAI

    client = OpenAI()
    variants = []
    for _ in range(n_variants):
        resp = client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user",
                       "content": PARAPHRASE_PROMPT.format(body=body)}],
            temperature=temperature,
        )
        content = resp.choices[0].message.content or ""
        variants.append(content.strip())

    return variants


#evaluate degradation
#classifier: callable(body, subject, features) -> phishing score in [0,1]
#test_set:   list of dicts with 'body', 'subject', 'from','return_path', 'urls', 'label' (1 = phishing)
def evaluate_robustness(classifier, test_set: list[dict], n_variants: int = 3): #returns a JSON-serializable robustness report
    orig_scores, adv_scores = [], []
    flips = 0 #detected -> missed under paraphrase
    n_phish = 0

    for email in test_set:
        feats = extract_features(email)
        s_orig = classifier(email["body"], email["subject"], feats)
        orig_scores.append(s_orig)

        if email["label"] == 1: #only phishing emails get paraphrased
            n_phish += 1
            best_adv = 0.0
            for variant in paraphrase(email["body"], n_variants):
                adv_email = {**email, "body": variant}
                adv_feats = extract_features(adv_email)
                s_adv = classifier(variant, email["subject"], adv_feats)
                adv_scores.append(s_adv)
                best_adv = max(best_adv, s_adv)
            if s_orig >= 0.5 and best_adv < 0.5:
                flips += 1 #attack-success: detection evaded

    report = {
        "n_test_emails": len(test_set),
        "n_phishing": n_phish,
        "mean_score_original_phish": None,
        "mean_score_paraphrased_phish": statistics.mean(adv_scores) if adv_scores else None,
        "score_drop": None,   # filled below
        "evasion_rate": flips / max(n_phish, 1),
    }
    original_phish = [s for s, e in zip(orig_scores, test_set) if e["label"] == 1]
    report["mean_score_original_phish"] = statistics.mean(original_phish) if original_phish else None
    if report["mean_score_original_phish"] is not None and report["mean_score_paraphrased_phish"] is not None:
        report["score_drop"] = report["mean_score_original_phish"] - report["mean_score_paraphrased_phish"]
    return report


if __name__ == "__main__":
    import argparse
    import json

    from classifier import load_classifier
    from parser import parse_email #builds ParsedEmail objects from raw files

    ap = argparse.ArgumentParser(
        description="TrustShield adversarial robustness evaluation")
    ap.add_argument("--test-set", default="data/test_set.jsonl")
    ap.add_argument("--model-dir", default=None,
                    help="Hugging Face model folder; omit to use the "
                         "HeuristicClassifier baseline")
    ap.add_argument("--n-variants", type=int, default=3)
    ap.add_argument("--out", default="adversarial_report.json")
    args = ap.parse_args()

    
    with open(args.test_set) as f: #load the held-out test set (JSONL: one parsed email per line)
        test_set = [json.loads(line) for line in f] 

    # Classifier injection via the shared factory:
    #--model-dir <path>  -> TransformerClassifier (fine-tuned DistilBERT)
    #no --model-dir      -> HeuristicClassifier (feature-based baseline)
    clf = load_classifier(args.model_dir)

    #module's evaluate_robustness to the Classifier protocol:
    #predict(ParsedEmail) -> ClassifierOutput -> the score lives in .score.
    def score_fn(email: dict) -> float:
        return clf.predict(parse_email(email)).score

    report = evaluate_robustness(
        score_fn,
        test_set,
        n_variants=args.n_variants,
    )
    report["model_name"] = clf.name #record which classifier was evaluated

    print(json.dumps(report, indent=2))
    with open(args.out, "w") as f:
        f.write(json.dumps(report, indent=2))

