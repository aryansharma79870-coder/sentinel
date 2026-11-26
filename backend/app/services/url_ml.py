"""
Machine-learning URL classifier for Sentinel.

The module loads a pre-trained scikit-learn artifact from
``url_model.joblib`` and scores a URL with it. Training happens offline in
``ml/train_url_model.py``; nothing is trained at request time.

The model is a probabilistic triage signal, not a verdict. If the artifact is
missing or cannot be loaded, the signal is reported as unavailable so the rest
of the scan continues normally.
"""

import logging
from pathlib import Path

import joblib

from app.services.url_features import extract_url_features, scoring_url

logger = logging.getLogger(__name__)

# Path to the trained model artifact.
MODEL_PATH = (
    Path(__file__).resolve().parent
    / "url_model.joblib"
)

_model = None
_load_error: str | None = None


def load_model():
    """
    Load the model once and reuse it for future scans.
    """

    global _model, _load_error

    if _model is None and _load_error is None:
        if not MODEL_PATH.exists():
            _load_error = "ML model artifact not found"
        else:
            try:
                _model = joblib.load(MODEL_PATH)
            except Exception as exc:  # pragma: no cover - corrupt artifact
                _load_error = f"ML model could not be loaded: {exc}"
                logger.warning(_load_error)

    return _model


def predict_url_risk(url: str) -> dict:
    """
    Return the ML prediction.

    If the model has not been trained yet, mark the ML signal as unavailable.
    """

    model = load_model()

    if model is None:
        return {
            "available": False,
            "reason": _load_error or "ML model not trained",
        }

    features = extract_url_features(scoring_url(url))

    # Keep only the numerical features expected by the model.
    model_features = {
        key: value
        for key, value in features.items()
        if key != "registered_domain"
    }

    # Align to the exact feature names the artifact was trained on. This keeps
    # training and serving in lockstep even if the feature order changes.
    expected = getattr(model, "feature_names_in_", None)

    if expected is not None:
        missing = [name for name in expected if name not in model_features]
        if missing:
            return {
                "available": False,
                "reason": f"feature mismatch: missing {missing}",
            }
        model_features = {name: model_features[name] for name in expected}

    # DataFrame preserves feature names and order.
    import pandas as pd

    X = pd.DataFrame([model_features])

    try:
        probability = model.predict_proba(X)[0]
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("ML prediction failed for %s: %s", url, exc)
        return {
            "available": False,
            "reason": "ML prediction failed",
        }

    # Locate the probability for the malicious class (label 1).
    classes = list(model.classes_)

    if 1 not in classes:
        return {
            "available": False,
            "reason": "malicious class missing from model",
        }

    malicious_probability = float(
        probability[classes.index(1)]
    )

    return {
        "available": True,
        "malicious_probability": round(
            malicious_probability, 4
        ),
        "model": type(model).__name__,
    }
