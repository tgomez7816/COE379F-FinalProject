"""Taylor - Adversarial Robustness Evaluation
This measures classifier degradation against AI-generated paraphrased phishing.

outputs:
  - Per-attack-type degradation metrics (recall/F1 drop)
  - A JSON report consumed by the final evaluation report
"""
import json
import statistics
from openai import OpenAI #common LLM enpoint
from features import extract_features #gets the EmailFeatures

client = OpenAI()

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
        "mean_score_original_phish": statistics.mean(
            s for s, e in zip(orig_scores, test_set) if e["label"] == 1),
        "mean_score_paraphrased_phish": statistics.mean(adv_scores),
        "score_drop": None,   # filled below
        "evasion_rate": flips / max(n_phish, 1),
    }
    report["score_drop"] = (report["mean_score_original_phish"]
                            - report["mean_score_paraphrased_phish"])
    return report


if __name__ == "__main__":
    with open("data/test_set.jsonl") as f:
        test_set = [json.loads(line) for line in f]
    #classifier injected
    #from classifier import make_classifier
    #report = evaluate_robustness(make_classifier(), test_set)
    #print(json.dumps(report, indent=2))
