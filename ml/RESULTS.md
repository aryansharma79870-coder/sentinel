# URL classifier — measured results

Generated: 2026-11-16T11:26:42.513498+00:00

## What is deployed and why

Sentinel scores **scheme + host only** with the ML classifier, and two
features present in the raw extractor are deliberately excluded.

This is not an arbitrary choice; both decisions came from inspecting the
dataset:

1. **Path.** Every one of the
   134,850 legitimate rows is a home page with
   no path. A raw-URL model therefore learns that *having a path* is
   evidence of phishing. The ablation below shows it scoring almost
   perfectly while flagging `https://github.com/opencode-ai/opencode` as
   certain phishing.
2. **`www.` and subdomains.** 130,938 of 134,850 legitimate hosts start
   with `www.`, so `dot_count` and `subdomain_count` mostly encode *is this
   a popular home page*. Keeping them makes the model flag
   `docs.python.org`. The `www.` prefix is normalized away before scoring
   and both counts are excluded from the model.

Path-level heuristics (URL length, suspicious keywords) already exist in
the rule engine, so the ML model deliberately looks at the host only.

## Dataset

- **Source:** PhiUSIIL Phishing URL (Website) (UCI Machine Learning Repository, ID 967)
- **Citation:** Prasad, A. & Chandra, S. (2024), DOI 10.1016/j.cose.2023.103545
- **License:** CC BY 4.0
- **Rows used:** 235,795 (phishing 100,945 / legitimate 134,850)
- **Archive SHA-256:** `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`
- **Skipped malformed rows:** 0

All inputs come from Sentinel's own `extract_url_features` after
`scoring_url` normalization, so training and serving are identical.

Deployed model inputs: `url_length`, `hostname_length`, `hyphen_count`, `at_symbol_count`, `digit_count`, `https_used`, `has_ip_address`, `suspicious_word_count`, `has_suspicious_keyword`, `has_punycode`.

## Split (grouped by registered domain)

| Split | Rows | Sites | Phishing rate |
|---|---:|---:|---:|
| train | 172,015 | 123,062 | 45.2% |
| validation | 33,471 | 26,475 | 39.0% |
| test | 30,309 | 26,421 | 33.7% |

Hashing the registered domain keeps every URL from one site in a single
split. Without this, near-duplicate URLs would inflate the score.

## Model comparison — deployed feature set (scheme + host)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| rule_baseline | 0.8916 | 0.9959 | 0.6815 | 0.8092 | — | — |
| logistic_regression | 0.9165 | 0.9502 | 0.7938 | 0.8650 | 0.9140 | 0.9151 |
| random_forest | 0.9183 | 0.9234 | 0.8262 | 0.8721 | 0.9187 | 0.9184 |
| hist_gradient_boosting | 0.9256 | 0.9643 | 0.8093 | 0.8800 | 0.9174 | 0.9176 |

Each learned model was fit on the training split, its decision
threshold was fitted on the validation split only, and the scores above
come from a single pass over the held-out test split.

**Selected model:** `hist_gradient_boosting` at threshold **0.5690**.
Selection rule: Highest validation ROC-AUC; when the top two are within 0.002 ROC-AUC and the smaller model is at least 2x smaller, prefer the smaller artifact so the app stays reproducible and lightweight.

### Deployed artifact (refit on train + validation)

| Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
|---:|---:|---:|---:|---:|---:|
| 0.9250 | 0.9606 | 0.8108 | 0.8793 | 0.9161 | 0.9172 |

Confusion matrix (rows = actual, columns = predicted): [[19749, 340], [1934, 8286]]

Artifact: `backend/app/services/url_model.joblib` (0.29 MB, joblib, compression level 3).

### 95% bootstrap confidence intervals (test set)

| Metric | Mean | 95% CI |
|---|---:|---|
| accuracy | 0.9249 | [0.9221, 0.9280] |
| precision | 0.9607 | [0.9568, 0.9643] |
| recall | 0.8107 | [0.8030, 0.8186] |
| f1 | 0.8793 | [0.8745, 0.8845] |
| roc_auc | 0.9161 | [0.9117, 0.9206] |

### Operating points

- Default 0.5: {'threshold': 0.5, 'accuracy': 0.9231, 'precision': 0.952, 'recall': 0.813, 'f1': 0.877, 'confusion_matrix': [[19670, 419], [1911, 8309]], 'roc_auc': 0.9161, 'pr_auc': 0.9172, 'brier': 0.0689}
- Best validation F1: {'threshold': 0.569, 'accuracy': 0.925, 'precision': 0.9606, 'recall': 0.8108, 'f1': 0.8793, 'confusion_matrix': [[19749, 340], [1934, 8286]], 'roc_auc': 0.9161, 'pr_auc': 0.9172, 'brier': 0.0689}
- At least 90% recall: {'threshold': 0.1474, 'recall': 0.9032, 'precision': 0.683}

## Ablation — full-URL features (not deployed)

The same pipeline trained on the full URL, path and query included:

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|
| rule_baseline | 0.9084 | 0.9961 | 0.7311 | 0.8433 | — | — |
| logistic_regression | 0.9911 | 0.9910 | 0.9826 | 0.9868 | 0.9936 | 0.9940 |
| random_forest | 0.9942 | 0.9998 | 0.9829 | 0.9913 | 0.9948 | 0.9949 |
| hist_gradient_boosting | 0.9940 | 0.9998 | 0.9824 | 0.9910 | 0.9950 | 0.9949 |

These numbers are higher, and they are misleading. The dataset gives
the model a shortcut: legitimate rows are home pages, phishing rows
often are not. This is exactly why the deployed model ignores the path.

## Illustrative probes (hand-picked, not ground truth)

| Expected | URL | Model probability |
|---|---|---:|
| Legitimate | `https://github.com/opencode-ai/opencode` | 0.0645 |
| Legitimate | `https://en.wikipedia.org/wiki/Phishing` | 0.1120 |
| Legitimate | `https://docs.python.org/3/library/urllib.parse.html` | 0.1324 |
| Legitimate | `https://www.google.com/search?q=sentinel` | 0.0645 |
| Legitimate | `https://www.amazon.com/dp/B08N5WRWNW` | 0.0645 |
| Phishing-like | `http://192.168.1.1/login/verify-account/secure` | 0.9999 |
| Phishing-like | `http://paypal-secure-login.verify-account.tk/update` | 0.9999 |
| Phishing-like | `https://appleid.apple.com.verify-session.gq/signin` | 0.9995 |
| Phishing-like | `http://www.f0519141.xsph.ru/` | 0.9999 |
| Phishing-like | `http://secure-bankofamerica.com.account-update.ml/confirm` | 0.9999 |

These are spot checks chosen by hand. They show behaviour on inputs the
dataset does not contain; they are not a statistically valid estimate.

## Most influential features

| Feature | Importance |
|---|---:|
| https_used | 0.3198 |
| url_length | 0.0334 |
| digit_count | 0.0309 |
| hyphen_count | 0.0026 |
| suspicious_word_count | 0.0009 |
| has_punycode | 0.0000 |
| has_ip_address | 0.0000 |
| at_symbol_count | 0.0000 |
| has_suspicious_keyword | 0.0000 |
| hostname_length | -0.0001 |

## Honest limitations

1. **Lexical features only.** The model cannot see page content, TLS
   certificates, hosting reputation, or redirects. It is a triage signal,
   not a verdict.
2. **Host-only scope.** Because path and query are discarded before
   scoring, a phishing page hosted at a trustworthy domain
   (`example.com/verify-login`) is invisible to this model. The rule
   engine's keyword and length checks are the only coverage there.
3. **Dataset bias.** PhiUSIIL's legitimate class is home pages only.
   Scoring the host and excluding `dot_count`/`subdomain_count` removes
   the worst artifacts, but the model still learns which domain *shapes*
   look legitimate (short, few digits).
4. **Temporal drift.** Phishing domains are short-lived and change shape.
   A model trained on a 2024 snapshot will decay; retraining is required.
5. **Grouped split, not a temporal split.** Grouping by site removes
   same-host leakage, but a future-dated split would be a stronger test.
6. **Thresholds are a policy choice.** 0.5 is reported as the default;
   the app only adds points above 0.70 and 0.90 to its own score.

## Reproduce

```powershell
backend\venv\Scripts\python.exe ml\train_url_model.py --download --rebuild-features
```

Figures for the deployed model: `ml/plots/confusion_matrix.png`,
`roc_curve.png`, `precision_recall_curve.png`, `feature_importance.png`.
Raw metrics: `ml/metrics.json` and `ml/metrics_full_url.json`.
