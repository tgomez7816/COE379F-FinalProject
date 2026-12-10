"""Deduplicate, clean and split the corpora into train / validation / test.

    python scripts/prepare_data.py --raw data/raw --out data/splits

Writes, for each split:
    data/splits/<split>/{phish,ham}/<id>.eml   raw emails (for the end-to-end evaluation,
                                               which needs the original headers)
    data/splits/<split>.csv                    id,label,source,subject,text for the classifier

Cleaning (text CSV only, raw emails are left untouched):
  * removes corpus artefacts a model could memorise instead of learning phishing:
    the honeypot recipient (jose@monkey.org / monkey.org), SpamAssassin mailing-list
    footers, and "Message-Id"-like tokens;
  * duplicates are detected on normalised subject + body, so the same lure sent to the
    honeypot twice cannot land in both train and test.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import random
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trustshield.parser import iter_source, parse_bytes

ARTEFACTS = [
    re.compile(r"\bjose(@monkey\.org)?\b", re.I),
    re.compile(r"\bmonkey\.org\b", re.I),
    re.compile(r"_{20,}.*?mailing list.*", re.I | re.S),   # Mailman footers (to end of body)
    re.compile(r"^-- \n.*", re.M | re.S),                   # signature blocks
    re.compile(r"<[^>@\s]+@[^>\s]+>"),                      # message-id style tokens
]


def clean(text: str) -> str:
    for pat in ARTEFACTS:
        text = pat.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def key(subject: str, text: str) -> str:
    norm = re.sub(r"\W+", " ", (subject + " " + text).lower())[:2000]
    return hashlib.sha1(norm.encode()).hexdigest()


def collect(raw_dir: Path):
    for f in sorted(raw_dir.glob("phishing-*.mbox")):
        for name, raw in iter_source(f):
            yield 1, f.stem, name, raw
    for d in sorted(p for p in raw_dir.iterdir() if p.is_dir() and "ham" in p.name):
        for name, raw in iter_source(d):
            yield 0, d.name, name, raw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default="data/raw")
    ap.add_argument("--out", default="data/splits")
    ap.add_argument("--seed", type=int, default=379)
    ap.add_argument("--fractions", default="0.7,0.15,0.15")
    args = ap.parse_args()

    seen, rows, stats = set(), [], Counter()
    for label, source, name, raw in collect(Path(args.raw)):
        try:
            e = parse_bytes(raw)
        except Exception:
            stats["parse_error"] += 1
            continue
        text = clean(e.body_text)
        if len(text) < 20:
            stats["too_short"] += 1
            continue
        k = key(e.subject, text)
        if k in seen:
            stats["duplicate"] += 1
            continue
        seen.add(k)
        rows.append((label, source, e.email_id, clean(e.subject), text, raw))
        stats[f"kept_{'phish' if label else 'ham'}"] += 1

    rng = random.Random(args.seed)
    f_tr, f_va, _ = (float(x) for x in args.fractions.split(","))
    out = Path(args.out)
    for label in (0, 1):  # stratified split
        group = [r for r in rows if r[0] == label]
        rng.shuffle(group)
        n_tr, n_va = int(len(group) * f_tr), int(len(group) * f_va)
        parts = {"train": group[:n_tr], "val": group[n_tr:n_tr + n_va], "test": group[n_tr + n_va:]}
        for split, items in parts.items():
            d = out / split / ("phish" if label else "ham")
            d.mkdir(parents=True, exist_ok=True)
            csv_path = out / f"{split}.csv"
            new = not csv_path.exists() or label == 0
            with csv_path.open("w" if new else "a", newline="") as fh:
                w = csv.writer(fh)
                if new:
                    w.writerow(["id", "label", "source", "subject", "text"])
                for lab, src, eid, subj, text, raw in items:
                    (d / f"{eid}.eml").write_bytes(raw)
                    w.writerow([eid, lab, src, subj, text])
            stats[f"{split}_{'phish' if label else 'ham'}"] = len(items)
    for k, v in sorted(stats.items()):
        print(f"{k:>14}: {v}")


if __name__ == "__main__":
    main()
