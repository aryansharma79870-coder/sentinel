"""Regression tests for detector false positives and scan-input validation."""
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).parent.parent))

from app.api.auth import RegisterRequest
from app.api.scan import NetworkScanRequest, UrlScanRequest
from app.services.file_analysis import find_suspicious_strings
from app.services.url_analysis import typosquat_check


@pytest.mark.parametrize("domain", ["sbs.com", "bing.com", "chat.com", "sbb.in"])
def test_short_brand_lookalikes_are_not_typosquats(domain):
    assert typosquat_check(domain)["is_typosquat"] is False


@pytest.mark.parametrize(
    "domain,brand",
    [
        ("gooogle.com", "google"),
        ("paypa1.com", "paypal"),
        ("micros0ft.com", "microsoft"),
        ("app1e.com", "apple"),
    ],
)
def test_real_typosquats_still_detected(domain, brand):
    result = typosquat_check(domain)
    assert result["is_typosquat"] is True
    assert result["mimics"] == brand


@pytest.mark.parametrize(
    "text",
    ["-encrypt", "-encoding utf8", "my startup guide", "Startup company report"],
)
def test_benign_strings_not_flagged(text):
    assert find_suspicious_strings([text]) == []


@pytest.mark.parametrize(
    "text",
    [
        "powershell.exe -enc SQBFAFgA",
        "powershell -e SQBFAFgA",
        r"C:\Users\x\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\a.exe",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
    ],
)
def test_real_indicators_still_flagged(text):
    assert find_suspicious_strings([text])


def test_network_request_validates_ip_and_port():
    ok = NetworkScanRequest(destination_ip="198.51.100.24", destination_port=4444)
    assert ok.destination_ip == "198.51.100.24"
    with pytest.raises(ValidationError):
        NetworkScanRequest(destination_ip="not-an-ip", destination_port=80)
    with pytest.raises(ValidationError):
        NetworkScanRequest(destination_ip="10.0.0.1", destination_port=70000)
    with pytest.raises(ValidationError):
        NetworkScanRequest(destination_ip="10.0.0.1", destination_port=80, protocol="icmp")


def test_url_request_rejects_blank_and_huge_urls():
    with pytest.raises(ValidationError):
        UrlScanRequest(url="   ")
    with pytest.raises(ValidationError):
        UrlScanRequest(url="http://a.com/" + "x" * 3000)


def test_register_password_rules():
    with pytest.raises(ValidationError):
        RegisterRequest(email="a@example.com", password="short")
    with pytest.raises(ValidationError):
        RegisterRequest(email="a@example.com", password="x" * 73)
    assert RegisterRequest(email="a@example.com", password="longenough1")
