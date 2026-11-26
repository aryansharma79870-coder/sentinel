"""Tests for plain-language explanations and the dashboard summary endpoint."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from app.services.explainer import explain_incident


def test_file_explanation_lists_findings_and_actions():
    evidence = {
        "latest_scan": {
            "entropy": 7.9,
            "virustotal": {"known": True, "malicious_count": 12, "total_engines": 70},
            "advanced_analysis": {
                "file_signature": {"type": "Windows PE executable"},
                "extension_check": {"mismatch": True},
                "yara": {"matches": ["Suspicious_PowerShell"]},
                "string_analysis": {"suspicious_strings": [{"category": "PowerShell"}]},
                "pe_analysis": {"suspicious_imports": [{"function": "VirtualAlloc"}]},
            },
        }
    }
    exp = explain_incident("malicious_file", "critical", 90, "invoice.pdf.exe", "x", evidence)
    assert exp["needs_attention"] is True
    assert "invoice.pdf.exe" in exp["what_happened"]
    joined = " ".join(exp["evidence_points"])
    assert "12 of 70" in joined and "VirtualAlloc" in joined
    assert any("Do not open" in a for a in exp["what_to_do"])


def test_url_explanation_uses_typosquat_evidence():
    evidence = {"latest_scan": {"typosquat": {"is_typosquat": True, "mimics": "paypal"},
                                "domain_age_days": 3}}
    exp = explain_incident("phishing_url", "high", 70, "http://paypa1.xyz", "", evidence)
    assert any("paypal" in p for p in exp["evidence_points"])
    assert any("3 days" in p for p in exp["evidence_points"])


def test_low_risk_does_not_need_attention():
    exp = explain_incident("malicious_file", "low", 5, "notes.txt", "no known indicators found", {})
    assert exp["needs_attention"] is False
    assert exp["what_to_do"] == ["No action needed. You can mark it resolved."]


def test_missing_evidence_falls_back_to_reasoning():
    exp = explain_incident("network_anomaly", "high", 75, "1.2.3.4:4444", "port 4444; odd", None)
    assert exp["evidence_points"] == ["port 4444", "odd"]
