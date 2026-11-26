"""
Tests for url_analysis.py.

Run with: pytest tests/test_url_analysis.py -v

Why these tests matter for your project: an evaluator can run this file
themselves and watch it pass -- that's stronger proof of reliability than
any claim in your report. Add a new test every time you add a new
detection rule, so regressions get caught automatically.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.services.url_analysis import levenshtein, typosquat_check, score_url_risk


def test_levenshtein_identical_strings():
    assert levenshtein("paypal", "paypal") == 0


def test_levenshtein_one_char_off():
    assert levenshtein("paypa1", "paypal") == 1


def test_typosquat_detects_obvious_impersonation():
    result = typosquat_check("paypa1.com")
    assert result["is_typosquat"] is True
    assert result["mimics"] == "paypal"


def test_typosquat_detects_hyphenated_impersonation():
    result = typosquat_check("paypa1-secure.info")
    assert result["is_typosquat"] is True
    assert result["mimics"] == "paypal"


def test_typosquat_does_not_flag_legitimate_domain():
    result = typosquat_check("google.com")
    assert result["is_typosquat"] is False


def test_typosquat_does_not_flag_unrelated_domain():
    result = typosquat_check("mycollegeproject.dev")
    assert result["is_typosquat"] is False


def test_score_url_risk_flags_known_bad_url_as_high_or_critical():
    score, level, reasoning = score_url_risk(
        url="https://secure-login-verify.info/account",
        safe_browsing={"available": True, "flagged": True},
        typosquat={"is_typosquat": False},
        domain_age_days=2,
    )
    assert level in ("high", "critical")
    assert score >= 55


def test_score_url_risk_gives_low_score_to_clean_url():
    score, level, reasoning = score_url_risk(
        url="https://www.wikipedia.org/wiki/Cybersecurity",
        safe_browsing={"available": True, "flagged": False},
        typosquat={"is_typosquat": False},
        domain_age_days=9000,
    )
    assert level == "low"
    assert score < 25
