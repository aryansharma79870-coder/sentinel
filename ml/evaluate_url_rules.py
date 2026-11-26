"""Measure Sentinel's offline URL engine on the real PhiUSIIL dataset.

    cd backend
    venv\\Scripts\\python.exe ..\\ml\\evaluate_url_rules.py --split train --n 5000   # tune here
    venv\\Scripts\\python.exe ..\\ml\\evaluate_url_rules.py --split test  --n 5000   # report once

Splits reproduce ml/train_url_model.py exactly (grouped by registered domain,
SEED 42, 70/15/15). The deployed ML model was refit on train+validation, so ONLY
the ``test`` split is unbiased for the ML numbers. The rules were never trained on
this data, so rules-only numbers are valid on any split. Convention used here:
tune weights on ``train``, then run ``test`` once and quote it.

Measured with: address-structure + brand rules, lexical features, typosquat check
and (for "rules + ML") the deployed classifier. No network, no reputation feeds.

Caveats when quoting results:
* The dataset's legitimate class is ~135k HOME PAGES, so the false-positive rate
  is for home pages, not deep links.
* Real phishing here skews toward older campaigns.
* Live checks (page content, TLS, redirects, Safe Browsing, WHOIS) are NOT measured
  because they need the network and the pages no longer exist.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import random
import sys
import zipfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("POSTGRES_URL", "sqlite://")

from app.services import url_deep                                            # noqa: E402
from app.services.url_analysis import score_url_detailed, typosquat_check    # noqa: E402
from app.services.url_features import extract_url_features                   # noqa: E402
from app.services.url_ml import predict_url_risk                             # noqa: E402

SEED, TRAIN, VAL = 42, 0.70, 0.15   # must match ml/train_url_model.py


def assign_split(group: str) -> str:
    bucket = int(hashlib.sha256(f"{SEED}:{group}".encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
    return "train" if bucket < TRAIN else "validation" if bucket < TRAIN + VAL else "test"


def load(split: str, n_per_class: int, seed: int):
    zf = zipfile.ZipFile(ROOT / "ml" / "data" / "phiUSIIL_raw.zip")
    name = next(i.filename for i in zf.infolist() if i.filename.lower().endswith(".csv"))
    rows = {"1": [], "0": []}
    with zf.open(name) as fh:
        for row in csv.DictReader(io.TextIOWrapper(fh, encoding="utf-8-sig", errors="replace")):
            rows[row["label"]].append(row["URL"])
    rng = random.Random(seed)
    out = {}
    for label, urls in rows.items():
        rng.shuffle(urls)
        picked = []
        for u in urls:
            group = extract_url_features(u).get("registered_domain") or u
            if split == "all" or assign_split(group) == split:
                picked.append(u)
                if len(picked) >= n_per_class:
                    break
        out[label] = picked
    return out["1"], out["0"]


def analyse(url: str, with_ml: bool):
    structure = url_deep.analyze_structure(url)
    host = (url.split("//", 1)[-1].split("/", 1)[0]).split(":")[0].lower()
    return score_url_detailed(
        url=url, safe_browsing={},
        typosquat=typosquat_check(host) if host else {"is_typosquat": False},
        domain_age_days=None,
        lexical_analysis=extract_url_features(url),
        structure=structure,
        ml_analysis=predict_url_risk(url) if with_ml else None,
    )


def metrics(scores_legit, scores_phish, threshold):
    tp = sum(s >= threshold for s in scores_phish)
    fp = sum(s >= threshold for s in scores_legit)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / len(scores_phish)
    return {
        "threshold": threshold,
        "phishing_caught": round(recall, 4),
        "legit_homepages_flagged": round(fp / len(scores_legit), 4),
        "precision": round(precision, 4),
        "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0.0,
        "tp": tp, "fp": fp, "fn": len(scores_phish) - tp, "tn": len(scores_legit) - fp,
    }


def run(legit, phish, with_ml):
    sig_l, sig_p, sc_l, sc_p = Counter(), Counter(), [], []
    for urls, scores, sig in ((legit, sc_l, sig_l), (phish, sc_p, sig_p)):
        for u in urls:
            r = analyse(u, with_ml)
            scores.append(r["score"])
            for s in r["signals"]:
                if s["points"] > 0:
                    sig[s["id"]] += 1
    return sc_l, sc_p, sig_l, sig_p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=5000, help="URLs per class")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--split", choices=("train", "validation", "test", "all"), default="train")
    args = ap.parse_args()

    legit, phish = load(args.split, args.n, args.seed)
    print(f"Split '{args.split}': {len(phish)} phishing + {len(legit)} legitimate URLs\n")

    report = {"split": args.split, "sample": {"phishing": len(phish), "legitimate": len(legit)}}
    for label, with_ml in (("rules_only", False), ("rules_plus_ml", True)):
        sc_l, sc_p, sig_l, sig_p = run(legit, phish, with_ml)
        report[label] = {
            "alert_moderate_25": metrics(sc_l, sc_p, 25),
            "alert_high_55": metrics(sc_l, sc_p, 55),
            "mean_score": {"phishing": round(sum(sc_p) / len(sc_p), 1), "legitimate": round(sum(sc_l) / len(sc_l), 1)},
            "signals": sorted(
                ({"signal": k, "phishing_hits": sig_p[k], "legit_hits": sig_l[k],
                  "precision": round(sig_p[k] / (sig_p[k] + sig_l[k]), 3)} for k in set(sig_p) | set(sig_l)),
                key=lambda d: -(d["phishing_hits"] + d["legit_hits"])),
        }
        print(f"== {label.replace('_', ' ')} ==")
        for key in ("alert_moderate_25", "alert_high_55"):
            m = report[label][key]
            print(f"  {key:<18} caught {m['phishing_caught']:>6.1%} of phishing | flagged {m['legit_homepages_flagged']:>6.2%} of legit "
                  f"home pages | precision {m['precision']:.1%} | F1 {m['f1']:.3f}")
        print(f"  mean score: phishing {report[label]['mean_score']['phishing']}, legitimate {report[label]['mean_score']['legitimate']}\n")

    print("Per-signal (rules + ML)         phish   legit  precision")
    for s in report["rules_plus_ml"]["signals"][:18]:
        print(f"  {s['signal']:<26} {s['phishing_hits']:>6} {s['legit_hits']:>7}   {s['precision']:.0%}")

    out = ROOT / "ml" / f"rules_eval_{args.split}.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nFull report: {out}")


if __name__ == "__main__":
    main()
