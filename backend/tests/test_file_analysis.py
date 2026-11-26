"""
Tests for file_analysis.py. Run with: pytest tests/test_file_analysis.py -v
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from app.services.file_analysis import sha256_of_file, shannon_entropy, score_file_risk


def test_sha256_is_deterministic():
    data = b"hello sentinel"
    assert sha256_of_file(data) == sha256_of_file(data)


def test_sha256_differs_for_different_content():
    assert sha256_of_file(b"file a") != sha256_of_file(b"file b")


def test_entropy_of_repeated_byte_is_near_zero():
    # A file that's all the same byte has essentially no randomness/information
    data = bytes([65]) * 10000
    assert shannon_entropy(data) < 0.1


def test_entropy_of_random_looking_data_is_high():
    data = bytes(range(256)) * 40
    assert shannon_entropy(data) > 7.5


def test_score_file_risk_flags_malicious_virustotal_hit():
    score, level, reasoning = score_file_risk(
        entropy=4.0,
        vt_result={"known": True, "malicious_count": 45, "total_engines": 70},
    )
    assert level in ("high", "critical")
    assert "VirusTotal" in reasoning


def test_score_file_risk_flags_high_entropy_even_if_unknown_to_virustotal():
    score, level, reasoning = score_file_risk(
        entropy=7.9,
        vt_result={"known": False, "malicious_count": 0, "total_engines": 0},
    )
    assert score > 0
    assert "entropy" in reasoning


def test_score_file_risk_clean_file_scores_low():
    score, level, reasoning = score_file_risk(
        entropy=3.2,
        vt_result={"known": True, "malicious_count": 0, "total_engines": 70},
    )
    assert level == "low"
    assert score == 0.0
