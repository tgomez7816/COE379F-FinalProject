"""Command line interface.

    python -m trustshield classify PATH [PATH ...]       # .eml files, mbox files or folders
    python -m trustshield evaluate --phish P --ham H     # end-to-end metrics on labelled data
    python -m trustshield verify-audit audit/audit.jsonl
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path

from .audit import verify_chain
from .classifier import load_classifier
from .monitor import THETA, LeanMonitor
from .parser import iter_source
from .pipeline import DEFAULT_TIMEOUT_S, TrustShield, result_dict


def _system(args) -> TrustShield:
    theta = args.theta
    if theta is None and args.model:
        threshold_path = Path(args.model) / "threshold.json"
        if threshold_path.exists():
            theta = round(json.loads(threshold_path.read_text())["threshold"] * 1000)
    return TrustShield(
        classifier=load_classifier(args.model),
        monitor=LeanMonitor(args.monitor, theta=THETA if theta is None else theta),
        timeout_s=args.timeout, audit_path=args.audit)


def cmd_classify(args) -> int:
    with _system(args) as ts:
        print(f"monitor backend: {ts.monitor.backend}", file=sys.stderr)
        for path in args.paths:
            for name, raw in iter_source(path):
                try:
                    r = ts.process(raw, name)
                except ValueError as e:  # duplicate email already has a verdict
                    print(f"skip {name}: {e}", file=sys.stderr)
                    continue
                if args.json:
                    print(json.dumps(result_dict(r)))
                else:
                    a = r.analysis
                    score = f"{a.classifier.score:.3f}" if a else "  -  "
                    ev = f"{a.evidence.spf}/{a.evidence.dkim}/{a.evidence.dmarc}" if a else "-"
                    print(f"{r.verdict:<19} score={score} auth={ev:<20} {name[:40]:<40} {r.rule}")
    return 0


def _sample(path, limit, rng):
    items = list(iter_source(path))
    rng.shuffle(items)
    return items[:limit] if limit else items


def cmd_evaluate(args) -> int:
    rng = random.Random(args.seed)
    data = [(n, r, 1) for n, r in _sample(args.phish, args.limit, rng)] + \
           [(n, r, 0) for n, r in _sample(args.ham, args.limit, rng)]
    cm = Counter()
    flag = Counter()  # "caught" = anything except verified_legitimate (quarantined or warned)
    verdicts = Counter()
    auth_source = Counter()
    timeouts = 0
    with _system(args) as ts:
        for name, raw, label in data:
            try:
                r = ts.process(raw, name)
            except ValueError:
                continue
            pred = 1 if r.destination == "quarantine" else 0
            cm[(label, pred)] += 1
            flag[(label, int(r.verdict != "verified_legitimate"))] += 1
            verdicts[(label, r.verdict)] += 1
            timeouts += r.timed_out
            if r.analysis:
                auth_source[(label, r.analysis.evidence.source)] += 1
    tp, fp, fn, tn = cm[(1, 1)], cm[(0, 1)], cm[(1, 0)], cm[(0, 0)]
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    def prf(c):
        tp, fp, fn = c[(1, 1)], c[(0, 1)], c[(1, 0)]
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn) if tp + fn else 0.0
        return {"tp": tp, "fp": fp, "fn": fn, "tn": c[(0, 0)], "precision": round(p, 4),
                "recall": round(r, 4), "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0}

    report = {
        "positive_means": "quarantined (below); flagged = quarantined or suspicious",
        "n": tp + fp + fn + tn, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4), "recall": round(rec, 4), "f1": round(f1, 4),
        "flagged": prf(flag),
        "timeouts": timeouts,
        "verdicts": {f"{'phish' if l else 'ham'}:{v}": c for (l, v), c in sorted(verdicts.items())},
        "auth_header_source": {f"{'phish' if l else 'ham'}:{s}": c
                               for (l, s), c in sorted(auth_source.items())},
    }
    print(json.dumps(report, indent=2))
    return 0


def cmd_verify(args) -> int:
    ok, msg = verify_chain(args.path)
    print(msg)
    return 0 if ok else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="trustshield")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--model", help="fine-tuned transformer folder (default: heuristic stub)")
    common.add_argument("--monitor", help="path to the Lean monitor binary")
    common.add_argument("--theta", type=int, help="per-mille; defaults to the model's validation threshold or %(default)s" % {"default": THETA})
    common.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_S, help="seconds per email")
    common.add_argument("--audit", default="audit/audit.jsonl", help="audit log path ('' to disable)")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("classify", parents=[common])
    c.add_argument("paths", nargs="+")
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_classify)

    e = sub.add_parser("evaluate", parents=[common])
    e.add_argument("--phish", required=True)
    e.add_argument("--ham", required=True)
    e.add_argument("--limit", type=int, default=0, help="max emails per class (0 = all)")
    e.add_argument("--seed", type=int, default=379)
    e.set_defaults(func=cmd_evaluate)

    v = sub.add_parser("verify-audit")
    v.add_argument("path")
    v.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    if getattr(args, "audit", None) == "":
        args.audit = None
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
