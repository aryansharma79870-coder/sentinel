import re
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
import whois

from app.core.config import settings

SUSPICIOUS_TLDS = {".info", ".xyz", ".top", ".click", ".loan", ".work", ".gq", ".tk"}

KNOWN_BRANDS = [
    "google", "paypal", "microsoft", "apple", "amazon", "netflix",
    "facebook", "instagram", "bankofamerica", "chase", "hdfcbank", "sbi",
]


async def check_safe_browsing(url: str) -> dict:
    if not settings.GOOGLE_SAFE_BROWSING_API_KEY:
        return {"available": False, "reason": "no api key configured"}

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={settings.GOOGLE_SAFE_BROWSING_API_KEY}"
    )
    body = {
        "client": {"clientId": "sentinel", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.post(endpoint, json=body)

    if resp.status_code != 200:
        return {"available": False, "reason": f"safe browsing error {resp.status_code}"}

    matches = resp.json().get("matches", [])
    return {"available": True, "flagged": len(matches) > 0, "matches": matches}


def levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev_row = range(len(b) + 1)
    for i, ca in enumerate(a):
        cur_row = [i + 1]
        for j, cb in enumerate(b):
            cur_row.append(min(prev_row[j + 1] + 1, cur_row[j] + 1, prev_row[j] + (ca != cb)))
        prev_row = cur_row
    return prev_row[-1]


def typosquat_check(domain: str) -> dict:
    first_label = domain.split(".")[0].lower()
    candidates = [first_label] + first_label.split("-")

    best_match = None
    for token in candidates:
        for brand in KNOWN_BRANDS:
            dist = levenshtein(token, brand)
            if 0 < dist <= 2 and len(token) >= len(brand) - 2:
                if best_match is None or dist < best_match["edit_distance"]:
                    best_match = {"is_typosquat": True, "mimics": brand, "edit_distance": dist}

    return best_match or {"is_typosquat": False}


def get_domain_age_days(domain: str, timeout_seconds: float = 3.0) -> int | None:
    """
    WHOIS lookups have no built-in timeout and can hang for 10+ seconds when
    a domain doesn't exist or a network blocks WHOIS's port 43 -- confirmed
    by testing. Runs the lookup in a background thread with a hard timeout
    so a slow WHOIS server degrades gracefully instead of freezing the scan.
    """
    import concurrent.futures

    def _lookup():
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if not creation:
            return None
        if creation.tzinfo is None:
            creation = creation.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - creation).days

    try:
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        future = executor.submit(_lookup)
        result = future.result(timeout=timeout_seconds)
        executor.shutdown(wait=False)
        return result
    except concurrent.futures.TimeoutError:
        executor.shutdown(wait=False)
        return None
    except Exception:
        return None


def score_url_risk(url: str, safe_browsing: dict, typosquat: dict, domain_age_days: int | None) -> tuple[float, str, str]:
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    score = 0.0
    reasons = []

    if safe_browsing.get("flagged"):
        score += 60
        reasons.append("listed in Google Safe Browsing threat feed")

    if typosquat.get("is_typosquat"):
        score += 25
        reasons.append(f"mimics known brand '{typosquat['mimics']}' (edit distance {typosquat['edit_distance']})")

    if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 10
        reasons.append("uses a TLD commonly abused for phishing")

    if domain_age_days is not None and domain_age_days < 30:
        score += 15
        reasons.append(f"domain registered only {domain_age_days} days ago")

    if not parsed.scheme == "https":
        score += 5
        reasons.append("no valid https encryption")

    score = min(round(score, 1), 100.0)

    if score >= 80:
        level = "critical"
    elif score >= 55:
        level = "high"
    elif score >= 25:
        level = "moderate"
    else:
        level = "low"

    reasoning = "; ".join(reasons) if reasons else "no known indicators found"
    return score, level, reasoning
