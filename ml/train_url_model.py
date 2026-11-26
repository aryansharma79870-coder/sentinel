"""Train and evaluate Sentinel's URL phishing classifier.

Design decisions that matter for the dissertation:

* The deployed model is trained and served on **scheme + host only**. PhiUSIIL's
  legitimate class contains only home pages, so raw-URL features let the model
  learn "has a path = phishing". The full-URL variant is kept as an ablation to
  demonstrate that bias, not shipped.
* Features are produced by ``app.services.url_features.extract_url_features``
  and the URL is normalized with ``scoring_url`` -- the same functions the
  running API uses -- so there is no train/serve skew.
* The PhiUSIIL dataset also ships 54 page-content features. Those are
  deliberately ignored: Sentinel must classify a URL before visiting it.
* The split is grouped by registered domain, so the same site never appears in
  both training and test data. A random row split would inflate the score.
* A transparent lexical rule baseline is evaluated alongside the learned
  models. It mirrors the kind of signals Sentinel's rule engine already uses,
  and is explicitly labelled a simplified baseline, not the full engine.

Dataset: Prasad, A. & Chandra, S. (2024). PhiUSIIL Phishing URL (Website)
[Dataset]. UCI Machine Learning Repository. DOI 10.1016/j.cose.2023.103545.
Licensed CC BY 4.0. Class labels: 1 = legitimate, 0 = phishing.

Usage (from the repository root):

    backend\\venv\\Scripts\\python.exe ml\\train_url_model.py --download --rebuild-features
    backend\\venv\\Scripts\\python.exe ml\\train_url_model.py --sample 4000  # smoke test
    backend\\venv\\Scripts\\python.exe ml\\train_url_model.py --no-ablate  # deployed model only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import time
import urllib.request
import warnings
import zipfile
from datetime import datetime, timezone
from pathlib import Path

# scipy >= 1.15 dropped the legacy ``iprint`` solver option that scikit-learn
# 1.5 still passes. The warning is noisy and harmless; the fit is unaffected.
warnings.filterwarnings("ignore", message="Unknown solver options: iprint")

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

import joblib  # noqa: E402
import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.base import clone  # noqa: E402
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.inspection import permutation_importance  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
    roc_curve,
)
from sklearn.pipeline import Pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from app.services.url_features import extract_url_features, scoring_url  # noqa: E402

DATA_DIR = ROOT / "ml" / "data"
RAW_ZIP = DATA_DIR / "phiUSIIL_raw.zip"
FEATURE_CACHE = DATA_DIR / "phiUSIIL_features.csv.gz"  # legacy, full-URL
METRICS_PATH = ROOT / "ml" / "metrics.json"
META_PATH = ROOT / "ml" / "model_meta.json"
RESULTS_PATH = ROOT / "ml" / "RESULTS.md"
PLOT_DIR = ROOT / "ml" / "plots"
ARTIFACT_PATH = BACKEND / "app" / "services" / "url_model.joblib"

DATASET_URL = "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"
DATASET_ZIP_SHA256 = "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a"
CSV_MEMBER = "PhiUSIIL_Phishing_URL_Dataset.csv"

# Features deliberately kept out of the model.
#
# * registered_domain is the grouping key, not a model input.
# * dot_count and subdomain_count are excluded after exploratory analysis: in
#   PhiUSIIL, 130,938 of 134,850 legitimate hosts begin with "www.", so these
#   two features mostly encode "this URL looks like a home page on a popular
#   site". Keeping them makes the model flag ordinary subdomains such as
#   docs.python.org. They are dataset artifacts, not security signals.
BASE_EXCLUDED = {"registered_domain", "dot_count", "subdomain_count"}

# scoring_url() strips path and query for the deployed model, so these columns
# would always be zero. They are kept for the full-URL ablation, which exists
# precisely to show what the path leak is worth.
HOST_ONLY_EXCLUDED = {"path_length", "query_length"}


def model_feature_names(mode: str) -> list[str]:
    excluded = set(BASE_EXCLUDED)
    if mode == "host":
        excluded |= HOST_ONLY_EXCLUDED
    return [
        name
        for name in extract_url_features("https://example.com/").keys()
        if name not in excluded
    ]

SEED = 42
TRAIN_FRACTION = 0.70
VALIDATION_FRACTION = 0.15  # test gets the remaining 15%


# ---------------------------------------------------------------------------
# Dataset handling
# ---------------------------------------------------------------------------

def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def download_dataset() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if RAW_ZIP.exists():
        print(f"[data] already present: {RAW_ZIP}")
        return

    print(f"[data] downloading {DATASET_URL}")
    tmp = RAW_ZIP.with_suffix(".zip.part")
    urllib.request.urlretrieve(DATASET_URL, tmp)
    tmp.replace(RAW_ZIP)
    print(f"[data] saved {RAW_ZIP.stat().st_size / 1024 / 1024:.1f} MB")

    actual = sha256_of(RAW_ZIP)
    if actual != DATASET_ZIP_SHA256:
        print(
            "[data] WARNING: archive hash changed. The UCI copy may have been "
            f"updated (expected {DATASET_ZIP_SHA256}, got {actual})."
        )


def build_feature_frame(limit: int | None = None, mode: str = "host") -> pd.DataFrame:
    """Extract Sentinel's lexical features for every URL in the archive.

    ``mode='host'`` scores scheme + authority only (the deployed model).
    ``mode='full'`` keeps the whole URL and is only used for the ablation that
    demonstrates the dataset's path bias.
    """
    if not RAW_ZIP.exists():
        raise SystemExit(f"Dataset missing: {RAW_ZIP}. Run with --download first.")

    started = time.time()
    frames = []
    seen = 0
    skipped = 0
    label_counts = {0: 0, 1: 0}
    feature_names = model_feature_names(mode)

    with zipfile.ZipFile(RAW_ZIP) as archive:
        with archive.open(CSV_MEMBER) as handle:
            reader = pd.read_csv(
                handle,
                usecols=["URL", "label"],
                chunksize=25_000,
                dtype={"URL": "string", "label": "int8"},
            )
            for chunk in reader:
                records = []
                for url, label in zip(chunk["URL"], chunk["label"]):
                    if limit is not None and seen >= limit:
                        break
                    seen += 1
                    url = str(url)
                    try:
                        features = extract_url_features(
                            scoring_url(url) if mode == "host" else url
                        )
                    except Exception:
                        skipped += 1
                        continue
                    label_counts[int(label)] += 1
                    record = {name: features.get(name, 0) for name in feature_names}
                    domain = features.get("registered_domain") or ""
                    record["registered_domain"] = domain
                    # Group by site, not by individual URL, so the same host
                    # cannot appear in two splits.
                    record["group_key"] = domain or url
                    # UCI: 1 = legitimate, 0 = phishing.
                    record["phishing"] = 1 - int(label)
                    records.append(record)

                if records:
                    frames.append(pd.DataFrame.from_records(records))
                print(
                    f"[features] {seen:,} URLs processed "
                    f"({time.time() - started:.0f}s, skipped={skipped})",
                    flush=True,
                )
                if limit is not None and seen >= limit:
                    break

    if not frames:
        raise SystemExit("No usable rows were extracted from the dataset.")

    frame = pd.concat(frames, ignore_index=True)
    frame[feature_names] = frame[feature_names].astype("float64")
    frame.attrs["skipped"] = skipped
    print(
        f"[features] built {len(frame):,} rows in {time.time() - started:.0f}s "
        f"(legitimate={label_counts[1]:,}, phishing={label_counts[0]:,})"
    )
    return frame


def feature_cache_path(mode: str) -> Path:
    return DATA_DIR / f"phiUSIIL_features_{mode}.csv.gz"


def load_feature_frame(
    rebuild: bool, limit: int | None, mode: str
) -> tuple[pd.DataFrame, bool]:
    """Return (features, used_cache). Caches extraction so reruns are fast."""
    cache = feature_cache_path(mode)

    if limit is not None:
        return build_feature_frame(limit=limit, mode=mode), False

    if cache.exists() and not rebuild:
        print(f"[data] loading cached features: {cache}")
        frame = pd.read_csv(cache)
        frame.attrs["skipped"] = 0
        return frame, True

    frame = build_feature_frame(mode=mode)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    frame.to_csv(cache, index=False, compression="gzip")
    print(f"[data] cached features: {cache} "
          f"({cache.stat().st_size / 1024 / 1024:.1f} MB)")
    return frame, False


# ---------------------------------------------------------------------------
# Splitting
# ---------------------------------------------------------------------------

def assign_split(group: str) -> str:
    """Deterministic, group-preserving 70/15/15 split.

    Hashing the site name keeps every URL from one registered domain in the
    same split, which is what prevents optimistic leakage.
    """
    digest = hashlib.sha256(f"{SEED}:{group}".encode("utf-8")).hexdigest()
    bucket = int(digest[:8], 16) / 0xFFFFFFFF
    if bucket < TRAIN_FRACTION:
        return "train"
    if bucket < TRAIN_FRACTION + VALIDATION_FRACTION:
        return "validation"
    return "test"


def split_frame(frame: pd.DataFrame) -> dict[str, pd.DataFrame]:
    frame = frame.copy()
    frame["split"] = frame["group_key"].map(assign_split)

    train_groups = set(frame.loc[frame.split == "train", "group_key"])
    validation_groups = set(frame.loc[frame.split == "validation", "group_key"])
    test_groups = set(frame.loc[frame.split == "test", "group_key"])
    assert not (train_groups & validation_groups), "group leaked into validation"
    assert not (train_groups & test_groups), "group leaked into test"
    assert not (validation_groups & test_groups), "group leaked into both held-out sets"

    splits = {name: frame[frame.split == name].reset_index(drop=True)
              for name in ("train", "validation", "test")}
    for name, part in splits.items():
        rate = part["phishing"].mean()
        print(f"[split] {name:<10} rows={len(part):>7,}  sites="
              f"{part['group_key'].nunique():>6,}  phishing={rate:.1%}")
    return splits


# ---------------------------------------------------------------------------
# Models and metrics
# ---------------------------------------------------------------------------

def build_models() -> dict[str, object]:
    return {
        "logistic_regression": Pipeline([
            ("scale", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1000, random_state=SEED)),
        ]),
        # Depth and leaf limits keep the artifact small enough to ship.
        "random_forest": RandomForestClassifier(
            n_estimators=150,
            max_depth=16,
            min_samples_leaf=10,
            max_features="sqrt",
            n_jobs=-1,
            random_state=SEED,
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=400,
            learning_rate=0.08,
            max_leaf_nodes=63,
            early_stopping=True,
            validation_fraction=0.1,
            n_iter_no_change=20,
            random_state=SEED,
        ),
    }


def positive_probabilities(model, features: pd.DataFrame) -> np.ndarray:
    probabilities = model.predict_proba(features)
    classes = list(model.classes_)
    if 1 not in classes:
        raise SystemExit("Model has no malicious class (label 1).")
    return probabilities[:, classes.index(1)]


def classification_metrics(
    y_true: np.ndarray,
    probabilities: np.ndarray | None,
    predictions: np.ndarray,
    threshold: float | None,
) -> dict:
    result = {
        "threshold": threshold,
        "accuracy": round(float(accuracy_score(y_true, predictions)), 4),
        "precision": round(float(precision_score(y_true, predictions, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, predictions, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, predictions, zero_division=0)), 4),
        "confusion_matrix": confusion_matrix(y_true, predictions).tolist(),
    }
    if probabilities is not None:
        result["roc_auc"] = round(float(roc_auc_score(y_true, probabilities)), 4)
        result["pr_auc"] = round(float(average_precision_score(y_true, probabilities)), 4)
        result["brier"] = round(float(np.mean((probabilities - y_true) ** 2)), 4)
    else:
        result["roc_auc"] = None
        result["pr_auc"] = None
        result["brier"] = None
    return result


def rule_baseline_predictions(features: pd.DataFrame) -> np.ndarray:
    """Simplified lexical rule baseline mirroring Sentinel's lexical signals.

    This is intentionally crude and is *not* the production rule engine; it
    gives the dissertation an interpretable reference point.
    """
    suspicious = (
        (features["https_used"] == 0)
        | (features["has_ip_address"] == 1)
        | (features["suspicious_word_count"] > 0)
        | (features["url_length"] > 75)
    )
    return suspicious.astype(int).to_numpy()


def best_f1_threshold(y_true: np.ndarray, probabilities: np.ndarray) -> tuple[float, float]:
    precision, recall, thresholds = precision_recall_curve(y_true, probabilities)
    f1 = 2 * precision * recall / np.clip(precision + recall, 1e-12, None)
    index = int(np.nanargmax(f1[:-1]))
    return float(thresholds[index]), float(f1[index])


def high_recall_threshold(
    y_true: np.ndarray, probabilities: np.ndarray, target_recall: float = 0.90
) -> dict | None:
    precision, recall, thresholds = precision_recall_curve(y_true, probabilities)
    eligible = np.where(recall[:-1] >= target_recall)[0]
    if len(eligible) == 0:
        return None
    index = int(eligible.max())
    return {
        "threshold": round(float(thresholds[index]), 4),
        "recall": round(float(recall[index]), 4),
        "precision": round(float(precision[index]), 4),
    }


def bootstrap_confidence_intervals(
    y_true: np.ndarray, probabilities: np.ndarray, threshold: float, rounds: int = 300
) -> dict:
    rng = np.random.default_rng(SEED)
    n = len(y_true)
    predictions = (probabilities >= threshold).astype(int)
    collected = {"accuracy": [], "precision": [], "recall": [], "f1": [], "roc_auc": []}

    for _ in range(rounds):
        sample = rng.integers(0, n, n)
        y_sample = y_true[sample]
        if len(np.unique(y_sample)) < 2:
            continue
        collected["accuracy"].append(accuracy_score(y_sample, predictions[sample]))
        collected["precision"].append(
            precision_score(y_sample, predictions[sample], zero_division=0)
        )
        collected["recall"].append(recall_score(y_sample, predictions[sample], zero_division=0))
        collected["f1"].append(f1_score(y_sample, predictions[sample], zero_division=0))
        collected["roc_auc"].append(roc_auc_score(y_sample, probabilities[sample]))

    intervals = {}
    for name, values in collected.items():
        low, high = np.percentile(values, [2.5, 97.5])
        intervals[name] = {
            "mean": round(float(np.mean(values)), 4),
            "ci95_low": round(float(low), 4),
            "ci95_high": round(float(high), 4),
        }
    return intervals


def artifact_size_mb(model) -> float:
    tmp = DATA_DIR / "_size_check.joblib"
    joblib.dump(model, tmp, compress=3)
    size = tmp.stat().st_size / 1024 / 1024
    tmp.unlink(missing_ok=True)
    return size


# ---------------------------------------------------------------------------
# Plots and reports
# ---------------------------------------------------------------------------

def save_plots(model, features: pd.DataFrame, y_true: np.ndarray,
               probabilities: np.ndarray, threshold: float,
               importances: pd.Series, model_name: str) -> None:
    PLOT_DIR.mkdir(parents=True, exist_ok=True)
    predictions = (probabilities >= threshold).astype(int)

    # Confusion matrix
    matrix = confusion_matrix(y_true, predictions)
    fig, ax = plt.subplots(figsize=(5, 4.2))
    image = ax.imshow(matrix, cmap="Blues")
    labels = ["Phishing", "Legitimate"]
    ax.set_xticks([0, 1], labels)
    ax.set_yticks([0, 1], labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(f"Confusion matrix ({model_name})")
    for row in range(2):
        for column in range(2):
            ax.text(column, row, f"{matrix[row, column]:,}", ha="center", va="center",
                    color="white" if matrix[row, column] > matrix.max() / 2 else "black")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(PLOT_DIR / "confusion_matrix.png", dpi=160)
    plt.close(fig)

    # ROC curve
    fpr, tpr, _ = roc_curve(y_true, probabilities)
    auc = roc_auc_score(y_true, probabilities)
    fig, ax = plt.subplots(figsize=(5, 4.2))
    ax.plot(fpr, tpr, color="#2563eb", linewidth=2, label=f"AUC = {auc:.4f}")
    ax.plot([0, 1], [0, 1], "--", color="#9ca3af", linewidth=1)
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title(f"ROC curve ({model_name})")
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(PLOT_DIR / "roc_curve.png", dpi=160)
    plt.close(fig)

    # Precision-recall curve
    precision, recall, _ = precision_recall_curve(y_true, probabilities)
    ap = average_precision_score(y_true, probabilities)
    fig, ax = plt.subplots(figsize=(5, 4.2))
    ax.plot(recall, precision, color="#059669", linewidth=2, label=f"AP = {ap:.4f}")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title(f"Precision-recall curve ({model_name})")
    ax.legend(loc="lower left")
    fig.tight_layout()
    fig.savefig(PLOT_DIR / "precision_recall_curve.png", dpi=160)
    plt.close(fig)

    # Permutation importances
    order = importances.sort_values(ascending=True)
    fig, ax = plt.subplots(figsize=(6, 4.8))
    order.plot(kind="barh", ax=ax, color="#7c3aed")
    ax.set_xlabel("Drop in ROC-AUC when shuffled")
    ax.set_title(f"Permutation importance ({model_name})")
    fig.tight_layout()
    fig.savefig(PLOT_DIR / "feature_importance.png", dpi=160)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Experiment driver
# ---------------------------------------------------------------------------

LEGITIMATE_PROBES = [
    "https://github.com/opencode-ai/opencode",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://www.google.com/search?q=sentinel",
    "https://www.amazon.com/dp/B08N5WRWNW",
]

PHISHING_PROBES = [
    "http://192.168.1.1/login/verify-account/secure",
    "http://paypal-secure-login.verify-account.tk/update",
    "https://appleid.apple.com.verify-session.gq/signin",
    "http://www.f0519141.xsph.ru/",
    "http://secure-bankofamerica.com.account-update.ml/confirm",
]


def select_model(results: dict, fitted: dict) -> str:
    """Pick by validation ROC-AUC, breaking near-ties toward the smaller artifact."""
    ranking = sorted(
        fitted,
        key=lambda name: results[name]["validation"].get("roc_auc") or 0.0,
        reverse=True,
    )
    selected = ranking[0]
    if len(ranking) > 1:
        runner_up = ranking[1]
        best_auc = results[selected]["validation"]["roc_auc"]
        second_auc = results[runner_up]["validation"]["roc_auc"]
        smaller = min(
            (selected, runner_up),
            key=lambda name: results[name]["artifact_size_mb"],
        )
        if (
            abs(best_auc - second_auc) <= 0.002
            and results[smaller]["artifact_size_mb"] * 2
            < results[selected]["artifact_size_mb"]
        ):
            selected = smaller
    return selected


def run_experiment(
    mode: str,
    rebuild: bool,
    sample: int | None,
    *,
    deploy: bool,
    with_plots: bool,
) -> dict:
    """Train and evaluate the rule baseline and three learned models.

    ``deploy=True`` additionally refits the selected model on train+validation,
    computes bootstrap intervals and permutation importance, saves the artifact
    and writes plots. The ablation run sets it to False.
    """
    started = time.time()
    frame, used_cache = load_feature_frame(rebuild, sample, mode)

    if frame["phishing"].nunique() < 2:
        raise SystemExit("Dataset needs both classes.")

    splits = split_frame(frame)
    feature_names = model_feature_names(mode)
    x_train = splits["train"][feature_names]
    y_train = splits["train"]["phishing"].to_numpy()
    x_validation = splits["validation"][feature_names]
    y_validation = splits["validation"]["phishing"].to_numpy()
    x_test = splits["test"][feature_names]
    y_test = splits["test"]["phishing"].to_numpy()

    results: dict[str, dict] = {}

    # Transparent rule baseline (no probabilities).
    rule_predictions = rule_baseline_predictions(x_test)
    results["rule_baseline"] = {
        "validation": None,
        "test": classification_metrics(y_test, None, rule_predictions, None),
        "artifact_size_mb": None,
        "fit_seconds": None,
    }
    print(f"[baseline:{mode}] test: {results['rule_baseline']['test']}")

    fitted: dict[str, object] = {}
    for name, model in build_models().items():
        print(f"[train:{mode}] {name} ...", flush=True)
        fit_started = time.time()
        model.fit(x_train, y_train)
        fitted[name] = model

        validation_probabilities = positive_probabilities(model, x_validation)
        threshold, threshold_f1 = best_f1_threshold(y_validation, validation_probabilities)
        validation_predictions = (validation_probabilities >= 0.5).astype(int)
        validation_metrics = classification_metrics(
            y_validation, validation_probabilities, validation_predictions, 0.5
        )
        validation_metrics["best_f1_threshold"] = round(threshold, 4)
        validation_metrics["best_f1_value"] = round(threshold_f1, 4)

        # Score every candidate once on the test set, using the threshold that
        # was chosen on validation only. This keeps the comparison table
        # complete and makes the held-out numbers directly comparable.
        candidate_probabilities = positive_probabilities(model, x_test)
        candidate_predictions = (candidate_probabilities >= threshold).astype(int)
        test_metrics = classification_metrics(
            y_test, candidate_probabilities, candidate_predictions, threshold
        )

        size = artifact_size_mb(model)
        results[name] = {
            "validation": validation_metrics,
            "test": test_metrics,
            "artifact_size_mb": round(size, 2),
            "fit_seconds": round(time.time() - fit_started, 1),
        }
        print(
            f"[train:{mode}] {name}: val ROC-AUC={validation_metrics.get('roc_auc')} "
            f"F1={validation_metrics['f1']} bestF1={threshold_f1:.4f} | "
            f"test accuracy={test_metrics['accuracy']:.4f} "
            f"F1={test_metrics['f1']:.4f} "
            f"size={size:.1f} MB ({time.time() - fit_started:.0f}s)"
        )

    selected = select_model(results, fitted)
    print(f"[select:{mode}] {selected}")

    threshold = results[selected]["validation"]["best_f1_threshold"]
    report = {
        "feature_mode": mode,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "name": "PhiUSIIL Phishing URL (Website)",
            "citation": "Prasad, A. & Chandra, S. (2024), DOI 10.1016/j.cose.2023.103545",
            "license": "CC BY 4.0",
            "url": DATASET_URL,
            "sha256": sha256_of(RAW_ZIP),
            "rows_used": int(len(frame)),
            "phishing_rows": int(frame["phishing"].sum()),
            "legitimate_rows": int((frame["phishing"] == 0).sum()),
            "skipped_rows": int(frame.attrs.get("skipped", 0)),
            "used_feature_cache": used_cache,
        },
        "split": {
            name: {
                "rows": int(len(part)),
                "sites": int(part["group_key"].nunique()),
                "phishing_rate": round(float(part["phishing"].mean()), 4),
            }
            for name, part in splits.items()
        },
        "models": results,
        "feature_names": feature_names,
        "selected_model": selected,
        "thresholds": {
            "default": 0.5,
            "selected": round(float(threshold), 4),
        },
        "selection_rule": (
            "Highest validation ROC-AUC; when the top two are within 0.002 "
            "ROC-AUC and the smaller model is at least 2x smaller, prefer the "
            "smaller artifact so the app stays reproducible and lightweight."
        ),
        "runtime_seconds": round(time.time() - started, 1),
    }

    if not deploy:
        return report

    # Refit the selected model on train + validation, then evaluate once on test.
    final_model = clone(fitted[selected])
    combined_x = pd.concat([x_train, x_validation], ignore_index=True)
    combined_y = np.concatenate([y_train, y_validation])
    print(f"[final:{mode}] refitting {selected} on train+validation ({len(combined_x):,} rows)")
    final_model.fit(combined_x, combined_y)

    test_probabilities = positive_probabilities(final_model, x_test)
    test_predictions = (test_probabilities >= threshold).astype(int)
    deployed_metrics = classification_metrics(
        y_test, test_probabilities, test_predictions, threshold
    )

    default_predictions = (test_probabilities >= 0.5).astype(int)
    default_metrics = classification_metrics(y_test, test_probabilities, default_predictions, 0.5)
    recall_point = high_recall_threshold(
        y_validation,
        positive_probabilities(fitted[selected], x_validation),
        target_recall=0.90,
    )

    results[selected]["artifact_size_mb"] = round(artifact_size_mb(final_model), 2)

    # Permutation importance on a bounded test sample keeps this fast.
    sample_size = min(5_000, len(x_test))
    sample_rows = x_test.sample(sample_size, random_state=SEED)
    sample_y = y_test[sample_rows.index.to_numpy()]
    importance = permutation_importance(
        final_model, sample_rows, sample_y, n_repeats=5, random_state=SEED,
        scoring="roc_auc", n_jobs=-1,
    )
    importance_series = pd.Series(importance.importances_mean, index=feature_names)

    ARTIFACT_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, ARTIFACT_PATH, compress=3)
    artifact_mb = ARTIFACT_PATH.stat().st_size / 1024 / 1024
    print(f"[artifact:{mode}] {ARTIFACT_PATH} ({artifact_mb:.1f} MB)")

    # Illustrative probes: clearly labelled as hand-picked, not ground truth.
    probes = {
        "legitimate": [
            {"url": url, "probability": round(float(positive_probabilities(
                final_model, pd.DataFrame([{n: extract_url_features(scoring_url(url)).get(n, 0)
                                           for n in feature_names}])
            )[0]), 4)}
            for url in LEGITIMATE_PROBES
        ],
        "phishing_like": [
            {"url": url, "probability": round(float(positive_probabilities(
                final_model, pd.DataFrame([{n: extract_url_features(scoring_url(url)).get(n, 0)
                                           for n in feature_names}])
            )[0]), 4)}
            for url in PHISHING_PROBES
        ],
    }

    if with_plots:
        save_plots(final_model, x_test, y_test, test_probabilities, threshold,
                   importance_series, selected)
        print(f"[plots:{mode}] {PLOT_DIR}")

    report.update(
        {
            "deployed": {
                "model": selected,
                "threshold": round(float(threshold), 4),
                "test": deployed_metrics,
                "test_at_default_threshold": default_metrics,
                "artifact_size_mb": round(artifact_mb, 2),
            },
            "operating_points": {
                "default_0_5": default_metrics,
                "best_f1": deployed_metrics,
                "recall_0_90": recall_point,
            },
            "bootstrap_95ci": bootstrap_confidence_intervals(
                y_test, test_probabilities, threshold
            ),
            "top_features": [
                [name, round(float(value), 4)]
                for name, value in importance_series.sort_values(ascending=False).head(10).items()
            ],
            "probes": probes,
            "artifact": {
                "path": str(ARTIFACT_PATH.relative_to(ROOT)).replace("\\", "/"),
                "size_mb": round(artifact_mb, 2),
            },
        }
    )

    META_PATH.write_text(
        json.dumps(
            {
                "feature_mode": mode,
                "feature_names": feature_names,
                "selected_model": selected,
                "threshold": round(float(threshold), 4),
                "dataset_sha256": report["dataset"]["sha256"],
                "sklearn_version": __import__("sklearn").__version__,
                "trained_at": report["generated_at"],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return report


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def metric_row(label: str, metrics: dict) -> str:
    auc = "—" if metrics["roc_auc"] is None else f"{metrics['roc_auc']:.4f}"
    pr_auc = "—" if metrics["pr_auc"] is None else f"{metrics['pr_auc']:.4f}"
    return (
        f"| {label} | {metrics['accuracy']:.4f} | {metrics['precision']:.4f} | "
        f"{metrics['recall']:.4f} | {metrics['f1']:.4f} | {auc} | {pr_auc} |"
    )


def write_results(primary: dict, ablation: dict | None) -> None:
    dataset = primary["dataset"]
    splits = primary["split"]
    models = primary["models"]
    selected = primary["selected_model"]
    deployed = primary["deployed"]
    threshold = primary["thresholds"]["selected"]

    lines = [
        "# URL classifier — measured results",
        "",
        f"Generated: {primary['generated_at']}",
        "",
        "## What is deployed and why",
        "",
        "Sentinel scores **scheme + host only** with the ML classifier, and two",
        "features present in the raw extractor are deliberately excluded.",
        "",
        "This is not an arbitrary choice; both decisions came from inspecting the",
        "dataset:",
        "",
        "1. **Path.** Every one of the",
        f"   {dataset['legitimate_rows']:,} legitimate rows is a home page with",
        "   no path. A raw-URL model therefore learns that *having a path* is",
        "   evidence of phishing. The ablation below shows it scoring almost",
        "   perfectly while flagging `https://github.com/opencode-ai/opencode` as",
        "   certain phishing.",
        "2. **`www.` and subdomains.** 130,938 of 134,850 legitimate hosts start",
        "   with `www.`, so `dot_count` and `subdomain_count` mostly encode *is this",
        "   a popular home page*. Keeping them makes the model flag",
        "   `docs.python.org`. The `www.` prefix is normalized away before scoring",
        "   and both counts are excluded from the model.",
        "",
        "Path-level heuristics (URL length, suspicious keywords) already exist in",
        "the rule engine, so the ML model deliberately looks at the host only.",
        "",
        "## Dataset",
        "",
        f"- **Source:** {dataset['name']} (UCI Machine Learning Repository, ID 967)",
        f"- **Citation:** {dataset['citation']}",
        f"- **License:** {dataset['license']}",
        f"- **Rows used:** {dataset['rows_used']:,} "
        f"(phishing {dataset['phishing_rows']:,} / legitimate {dataset['legitimate_rows']:,})",
        f"- **Archive SHA-256:** `{dataset['sha256']}`",
        f"- **Skipped malformed rows:** {dataset['skipped_rows']:,}",
        "",
        "All inputs come from Sentinel's own `extract_url_features` after",
        "`scoring_url` normalization, so training and serving are identical.",
        "",
        "Deployed model inputs: "
        + ", ".join(f"`{name}`" for name in primary["feature_names"])
        + ".",
        "",
        "## Split (grouped by registered domain)",
        "",
        "| Split | Rows | Sites | Phishing rate |",
        "|---|---:|---:|---:|",
    ]
    for name in ("train", "validation", "test"):
        part = splits[name]
        lines.append(
            f"| {name} | {part['rows']:,} | {part['sites']:,} | {part['phishing_rate']:.1%} |"
        )

    lines += [
        "",
        "Hashing the registered domain keeps every URL from one site in a single",
        "split. Without this, near-duplicate URLs would inflate the score.",
        "",
        "## Model comparison — deployed feature set (scheme + host)",
        "",
        "| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, metrics in models.items():
        lines.append(metric_row(name, metrics["test"]))

    lines += [
        "",
        "Each learned model was fit on the training split, its decision",
        "threshold was fitted on the validation split only, and the scores above",
        "come from a single pass over the held-out test split.",
        "",
        f"**Selected model:** `{selected}` at threshold **{threshold:.4f}**.",
        f"Selection rule: {primary['selection_rule']}",
        "",
        "### Deployed artifact (refit on train + validation)",
        "",
        "| Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |",
        "|---:|---:|---:|---:|---:|---:|",
        f"| {deployed['test']['accuracy']:.4f} | {deployed['test']['precision']:.4f} | "
        f"{deployed['test']['recall']:.4f} | {deployed['test']['f1']:.4f} | "
        f"{deployed['test']['roc_auc']:.4f} | {deployed['test']['pr_auc']:.4f} |",
        "",
        f"Confusion matrix (rows = actual, columns = predicted): "
        f"{deployed['test']['confusion_matrix']}",
        "",
        f"Artifact: `{primary['artifact']['path']}` "
        f"({primary['artifact']['size_mb']:.2f} MB, joblib, compression level 3).",
        "",
        "### 95% bootstrap confidence intervals (test set)",
        "",
        "| Metric | Mean | 95% CI |",
        "|---|---:|---|",
    ]
    for metric, values in primary["bootstrap_95ci"].items():
        lines.append(
            f"| {metric} | {values['mean']:.4f} | "
            f"[{values['ci95_low']:.4f}, {values['ci95_high']:.4f}] |"
        )

    lines += [
        "",
        "### Operating points",
        "",
        f"- Default 0.5: {primary['operating_points']['default_0_5']}",
        f"- Best validation F1: {primary['operating_points']['best_f1']}",
        f"- At least 90% recall: {primary['operating_points']['recall_0_90']}",
        "",
        "## Ablation — full-URL features (not deployed)",
        "",
    ]

    if ablation is None:
        lines += ["Ablation skipped (`--no-ablate`).", ""]
    else:
        lines += [
            "The same pipeline trained on the full URL, path and query included:",
            "",
            "| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |",
            "|---|---:|---:|---:|---:|---:|---:|",
        ]
        for name, metrics in ablation["models"].items():
            lines.append(metric_row(name, metrics["test"]))
        lines += [
            "",
            "These numbers are higher, and they are misleading. The dataset gives",
            "the model a shortcut: legitimate rows are home pages, phishing rows",
            "often are not. This is exactly why the deployed model ignores the path.",
            "",
        ]

    lines += [
        "## Illustrative probes (hand-picked, not ground truth)",
        "",
        "| Expected | URL | Model probability |",
        "|---|---|---:|",
    ]
    for probe in primary["probes"]["legitimate"]:
        lines.append(f"| Legitimate | `{probe['url']}` | {probe['probability']:.4f} |")
    for probe in primary["probes"]["phishing_like"]:
        lines.append(f"| Phishing-like | `{probe['url']}` | {probe['probability']:.4f} |")

    lines += [
        "",
        "These are spot checks chosen by hand. They show behaviour on inputs the",
        "dataset does not contain; they are not a statistically valid estimate.",
        "",
        "## Most influential features",
        "",
        "| Feature | Importance |",
        "|---|---:|",
    ]
    for name, value in primary["top_features"]:
        lines.append(f"| {name} | {value:.4f} |")

    lines += [
        "",
        "## Honest limitations",
        "",
        "1. **Lexical features only.** The model cannot see page content, TLS",
        "   certificates, hosting reputation, or redirects. It is a triage signal,",
        "   not a verdict.",
        "2. **Host-only scope.** Because path and query are discarded before",
        "   scoring, a phishing page hosted at a trustworthy domain",
        "   (`example.com/verify-login`) is invisible to this model. The rule",
        "   engine's keyword and length checks are the only coverage there.",
        "3. **Dataset bias.** PhiUSIIL's legitimate class is home pages only.",
        "   Scoring the host and excluding `dot_count`/`subdomain_count` removes",
        "   the worst artifacts, but the model still learns which domain *shapes*",
        "   look legitimate (short, few digits).",
        "4. **Temporal drift.** Phishing domains are short-lived and change shape.",
        "   A model trained on a 2024 snapshot will decay; retraining is required.",
        "5. **Grouped split, not a temporal split.** Grouping by site removes",
        "   same-host leakage, but a future-dated split would be a stronger test.",
        "6. **Thresholds are a policy choice.** 0.5 is reported as the default;",
        "   the app only adds points above 0.70 and 0.90 to its own score.",
        "",
        "## Reproduce",
        "",
        "```powershell",
        "backend\\venv\\Scripts\\python.exe ml\\train_url_model.py --download --rebuild-features",
        "```",
        "",
        "Figures for the deployed model: `ml/plots/confusion_matrix.png`,",
        "`roc_curve.png`, `precision_recall_curve.png`, `feature_importance.png`.",
        "Raw metrics: `ml/metrics.json` and `ml/metrics_full_url.json`.",
        "",
    ]
    RESULTS_PATH.write_text("\n".join(lines), encoding="utf-8")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download", action="store_true", help="download the UCI archive if missing")
    parser.add_argument("--rebuild-features", action="store_true", help="ignore the feature cache")
    parser.add_argument("--sample", type=int, default=None,
                        help="use only the first N usable URLs (smoke test)")
    parser.add_argument("--no-plots", action="store_true", help="skip figure generation")
    parser.add_argument("--no-ablate", action="store_true",
                        help="skip the full-URL ablation run")
    parser.add_argument("--mode", choices=["host", "full"], default="host",
                        help="feature set for the deployed model (default: host)")
    args = parser.parse_args()

    started = time.time()
    if args.download:
        download_dataset()

    primary = run_experiment(
        args.mode,
        rebuild=args.rebuild_features,
        sample=args.sample,
        deploy=True,
        with_plots=not args.no_plots,
    )
    METRICS_PATH.write_text(json.dumps(primary, indent=2), encoding="utf-8")

    ablation = None
    ablation_mode = "full" if args.mode == "host" else "host"
    if not args.no_ablate:
        ablation = run_experiment(
            ablation_mode,
            rebuild=args.rebuild_features,
            sample=args.sample,
            deploy=False,
            with_plots=False,
        )
        (ROOT / "ml" / "metrics_full_url.json").write_text(
            json.dumps(ablation, indent=2), encoding="utf-8"
        )

    write_results(primary, ablation if ablation_mode == "full" else None)

    deployed_test = primary["deployed"]["test"]
    print(f"[report] {RESULTS_PATH}")
    print(f"[metrics] {METRICS_PATH}")
    print(
        f"[done] {primary['selected_model']} test accuracy="
        f"{deployed_test['accuracy']:.4f} F1={deployed_test['f1']:.4f} "
        f"ROC-AUC={deployed_test['roc_auc']:.4f} in {time.time() - started:.0f}s"
    )


if __name__ == "__main__":
    main()


