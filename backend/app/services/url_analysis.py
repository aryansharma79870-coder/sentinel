
"""
Sentinel URL Analysis Service
-----------------------------

Existing techniques preserved:
1. Google Safe Browsing
2. Typosquatting detection
3. WHOIS domain age
4. Suspicious TLD detection
5. HTTPS check
6. Risk scoring

New techniques integrated:
7. Lexical URL analysis
8. DNS intelligence
9. Machine-learning URL classification

Important:
- An unavailable signal is NOT treated as proof of safety.
- The ML model remains optional until it is trained.
- The existing score thresholds are preserved.
"""

import re
import ipaddress
import asyncio

from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
import whois

from app.core.config import settings

# ---------------------------------------------------------
# NEW: Import the three additional analysis modules
# ---------------------------------------------------------

from app.services import url_deep, url_fetch
from app.services.url_features import extract_url_features
from app.services.dns_analysis import analyze_dns
from app.services.url_ml import predict_url_risk


# ---------------------------------------------------------
# Existing configuration
# ---------------------------------------------------------

SUSPICIOUS_TLDS = {
    ".info", ".xyz", ".top", ".click",
    ".loan", ".work", ".gq", ".tk"
}

KNOWN_BRANDS = [
    "google", "paypal", "microsoft", "apple",
    "amazon", "netflix", "facebook", "instagram",
    "bankofamerica", "chase", "hdfcbank", "sbi",
]


# ---------------------------------------------------------
# Existing: Google Safe Browsing
# ---------------------------------------------------------

async def check_safe_browsing(url: str) -> dict:
    """
    Check whether Google Safe Browsing lists the URL.

    A no-match result does not guarantee that the URL is safe.
    """

    if not settings.GOOGLE_SAFE_BROWSING_API_KEY:
        return {
            "available": False,
            "reason": "no api key configured",
        }

    endpoint = (
        "https://safebrowsing.googleapis.com/v4/"
        "threatMatches:find"
    )

    body = {
        "client": {
            "clientId": "sentinel",
            "clientVersion": "1.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(
                endpoint,
                params={
                    "key": settings.GOOGLE_SAFE_BROWSING_API_KEY
                },
                json=body,
            )

        if resp.status_code != 200:
            return {
                "available": False,
                "reason": f"safe browsing error {resp.status_code}",
            }

        matches = resp.json().get("matches", [])

        return {
            "available": True,
            "flagged": len(matches) > 0,
            "matches": matches,
        }

    except Exception:
        return {
            "available": False,
            "reason": "safe browsing request failed",
        }


# ---------------------------------------------------------
# Existing: Levenshtein distance
# ---------------------------------------------------------

def levenshtein(a: str, b: str) -> int:
    """Calculate edit distance between two strings."""

    if len(a) < len(b):
        return levenshtein(b, a)

    if len(b) == 0:
        return len(a)

    prev_row = range(len(b) + 1)

    for i, ca in enumerate(a):
        cur_row = [i + 1]

        for j, cb in enumerate(b):
            cur_row.append(
                min(
                    prev_row[j + 1] + 1,
                    cur_row[j] + 1,
                    prev_row[j] + (ca != cb),
                )
            )

        prev_row = cur_row

    return prev_row[-1]


# ---------------------------------------------------------
# Existing: Typosquatting detection
# ---------------------------------------------------------

def typosquat_check(domain: str) -> dict:
    """
    Detect domains that resemble known brands.

    This is a heuristic signal, not definitive proof.
    """

    first_label = domain.split(".")[0].lower()
    candidates = [first_label] + first_label.split("-")

    best_match = None

    for token in candidates:
        for brand in KNOWN_BRANDS:
            # Edit-distance matching on very short brands ("sbi", "chase")
            # flags ordinary words ("sbs", "chaise"), so short brands only
            # allow a single edit and need a minimum length.
            if len(brand) < 5:
                max_dist = 0
            elif len(brand) < 7:
                max_dist = 1
            else:
                max_dist = 2

            dist = levenshtein(token, brand)

            if 0 < dist <= max_dist and len(token) >= len(brand) - max_dist:
                if (
                    best_match is None
                    or dist < best_match["edit_distance"]
                ):
                    best_match = {
                        "is_typosquat": True,
                        "mimics": brand,
                        "edit_distance": dist,
                    }

    return best_match or {"is_typosquat": False}


# ---------------------------------------------------------
# Existing: WHOIS domain age
# ---------------------------------------------------------

def get_domain_age_days(
    domain: str,
    timeout_seconds: float = 3.0,
) -> int | None:
    """
    Retrieve domain age using WHOIS with a timeout.

    Returns None when the lookup fails or times out.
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

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)

    try:
        future = executor.submit(_lookup)
        result = future.result(timeout=timeout_seconds)
        executor.shutdown(wait=False)
        return result

    except concurrent.futures.TimeoutError:
        executor.shutdown(wait=False)
        return None

    except Exception:
        executor.shutdown(wait=False)
        return None


# ---------------------------------------------------------
# Unified URL analysis
# ---------------------------------------------------------

async def analyze_url(url: str, live: bool = True) -> dict:
    """
    Run every URL analysis technique concurrently and score the result.

    Local checks (typosquat, structure, lexical) are instant. Network checks
    (Safe Browsing, WHOIS, DNS, the live page/TLS inspection) run in parallel
    so a scan costs roughly the slowest single check, not the sum.
    """

    url = url.strip()

    if url and "://" not in url and not url.lower().startswith(
        ("javascript:", "vbscript:", "data:")
    ):
        url = f"https://{url}"

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    domain = hostname

    typosquat = typosquat_check(domain) if domain else {"is_typosquat": False}
    lexical_analysis = extract_url_features(url)
    structure = url_deep.analyze_structure(url)

    live_enabled = bool(live and settings.URL_DEEP_SCAN and hostname and parsed.scheme in ("http", "https"))

    async def _live():
        if not live_enabled:
            why = "live inspection is turned off" if live else "not re-opened: you already visited this page in your browser"
            return {"available": False, "reason": why}
        return await url_fetch.inspect_live(url, timeout=settings.URL_FETCH_TIMEOUT)

    whois_task = (
        asyncio.to_thread(get_domain_age_days, domain)
        if domain
        else asyncio.sleep(0, result=None)
    )
    dns_task = (
        asyncio.to_thread(analyze_dns, hostname)
        if hostname
        else asyncio.sleep(0, result={"available": False, "reason": "hostname missing"})
    )

    safe_browsing, domain_age_days, dns_result, ml_analysis, live = await asyncio.gather(
        check_safe_browsing(url),
        whois_task,
        dns_task,
        asyncio.to_thread(predict_url_risk, url),
        _live(),
    )

    risk = score_url_detailed(
        url=url,
        safe_browsing=safe_browsing,
        typosquat=typosquat,
        domain_age_days=domain_age_days,
        lexical_analysis=lexical_analysis,
        dns_analysis=dns_result,
        ml_analysis=ml_analysis,
        structure=structure,
        live=live,
    )

    checks = [
        {"name": "Lookalike & brand-impersonation check", "ran": True},
        {"name": "Address structure analysis", "ran": True},
        {"name": "Google Safe Browsing", "ran": bool(safe_browsing.get("available")), "why": safe_browsing.get("reason")},
        {"name": "Domain age (WHOIS)", "ran": domain_age_days is not None, "why": "lookup unavailable"},
        {"name": "DNS resolution", "ran": bool(dns_result.get("available")), "why": dns_result.get("reason")},
        {"name": "Machine-learning model", "ran": bool(ml_analysis.get("available")), "why": ml_analysis.get("reason")},
        {"name": "Redirect chain", "ran": bool(live.get("chain")), "why": live.get("reason")},
        {"name": "TLS certificate", "ran": bool((live.get("tls") or {}).get("subject") is not None), "why": "no HTTPS or unreachable"},
        {"name": "Page content (forms, scripts)", "ran": bool(live.get("page")), "why": live.get("reason") or "no HTML page"},
    ]

    return {
        "url": url,
        "domain": domain,
        "safe_browsing": safe_browsing,
        "typosquat": typosquat,
        "domain_age_days": domain_age_days,
        "lexical_analysis": lexical_analysis,
        "structure_analysis": {
            "facts": structure.get("facts", {}),
            "trusted_site": structure.get("trusted_apex", False),
        },
        "dns_analysis": dns_result,
        "ml_analysis": ml_analysis,
        "live_analysis": live,
        "risk_score": risk["score"],
        "risk_level": risk["level"],
        "reasoning": risk["reasoning"],
        "signals": risk["signals"],
        "categories": risk["categories"],
        "checks": checks,
    }


# ---------------------------------------------------------
# Risk scoring
# ---------------------------------------------------------

_URL_CAPS = {
    "reputation": 100, "brand": 45, "structure": 45, "lexical": 20, "live_page": 55,
    "tls": 30, "redirects": 20, "age": 15, "ml": 40, "dns": 5, "transport": 5,
}


def score_url_detailed(
    url: str,
    safe_browsing: dict,
    typosquat: dict,
    domain_age_days: int | None,
    lexical_analysis: dict | None = None,
    dns_analysis: dict | None = None,
    ml_analysis: dict | None = None,
    structure: dict | None = None,
    live: dict | None = None,
) -> dict:
    """
    Combine every URL signal into a 0-100 score with a full breakdown.

    Weights are Sentinel project rules that still need validation against a
    labelled dataset. An unavailable signal is never treated as evidence of
    safety, and never as evidence of danger either.
    """
    from app.services.scoring import Ledger

    parsed = urlparse(url)
    led = Ledger(caps=dict(_URL_CAPS))
    structure = structure or {}

    # Reputation
    if safe_browsing.get("flagged"):
        led.add("safe_browsing", "reputation", 60, "listed in Google Safe Browsing threat feed")
        led.force_min(70.0, "listed in Google Safe Browsing threat feed")

    # Brand look-alikes (edit distance)
    if typosquat.get("is_typosquat"):
        led.add("typosquat", "brand", 25,
                f"mimics known brand '{typosquat['mimics']}' (edit distance {typosquat['edit_distance']})")

    # Structure + brand signals from url_deep
    for s in structure.get("signals", []):
        led.add(s["id"], s["category"], s["points"], s["text"])
    if structure.get("force_min"):
        led.force_min(*structure["force_min"])

    # Domain age
    if domain_age_days is not None:
        if domain_age_days < 30:
            led.add("age_new", "age", 15, f"domain registered only {domain_age_days} days ago")
        elif domain_age_days < 90:
            led.add("age_young", "age", 8, f"domain is only {domain_age_days} days old")
        elif domain_age_days < 180:
            led.add("age_recent", "age", 3, f"domain is under 6 months old ({domain_age_days} days)")
        elif domain_age_days > 365 * 3:
            led.info("age_old", "age", f"domain has existed for {domain_age_days // 365} years")

    if parsed.scheme.lower() == "http":
        led.add("no_https", "transport", 5, "does not use https encryption")

    # Lexical (generic shape signals not covered by structure analysis)
    if lexical_analysis:
        if lexical_analysis.get("url_length", 0) > 100:
            led.add("lex_long", "lexical", 5, "unusually long URL")
        if lexical_analysis.get("has_ip_address", 0):
            led.add("lex_ip", "lexical", 10, "URL uses an IP address as hostname")
        if lexical_analysis.get("suspicious_word_count", 0) >= 2:
            led.add("lex_words", "lexical", 5, "multiple suspicious URL keywords")

    # DNS
    if dns_analysis and dns_analysis.get("available"):
        if not dns_analysis.get("resolves") and "domain does not exist" in dns_analysis.get("errors", []):
            led.add("dns_missing", "dns", 5, "DNS indicates the domain does not exist")

    # ML
    if ml_analysis and ml_analysis.get("available"):
        p = ml_analysis.get("malicious_probability")
        if isinstance(p, (int, float)):
            # The classifier is the best single signal for generic phishing (rules
            # alone catch only ~4% of real phishing URLs offline), so a confident
            # score must be able to raise an alert by itself: >= 25 points is
            # "moderate". It still cannot reach "high" without corroboration.
            # 0.569 is the decision threshold chosen on the validation split.
            if p >= 0.97:
                led.add("ml_very_high", "ml", 40, f"ML classifier is very confident this is malicious ({p:.0%})")
            elif p >= 0.90:
                led.add("ml_high", "ml", 30, f"ML classifier indicates high malicious risk ({p:.0%})")
            elif p >= 0.569:
                led.add("ml_mid", "ml", 15, f"ML classifier indicates elevated malicious risk ({p:.0%})")

    # Live page / TLS / redirects
    if live and live.get("available") is not None:
        for s in url_fetch.live_signals(live, url):
            led.add(s["id"], s["category"], s["points"], s["text"])

    # A well-known legitimate site (no impersonation, no credential tricks) is
    # given the benefit of the doubt on generic signals, but never when Google
    # or your own blocklist says otherwise.
    if structure.get("trusted_apex") and not safe_browsing.get("flagged") and not structure.get("force_min"):
        led.scale(("structure", "lexical", "live_page", "redirects", "ml", "transport", "age", "tls"), 0.3)
        led.info("trusted_site", "reputation", "this is a well-known legitimate website")

    return led.result()


def score_url_risk(
    url: str,
    safe_browsing: dict,
    typosquat: dict,
    domain_age_days: int | None,
    lexical_analysis: dict | None = None,
    dns_analysis: dict | None = None,
    ml_analysis: dict | None = None,
) -> tuple[float, str, str]:
    """Backwards-compatible wrapper: returns ``(score, level, reasoning)``.

    It scores the address itself (structure and brand tricks included) but does
    no network inspection, so it stays fast and deterministic for callers that
    only have the pieces.
    """
    r = score_url_detailed(
        url=url,
        safe_browsing=safe_browsing,
        typosquat=typosquat,
        domain_age_days=domain_age_days,
        lexical_analysis=lexical_analysis,
        dns_analysis=dns_analysis,
        ml_analysis=ml_analysis,
        structure=url_deep.analyze_structure(url),
    )
    return r["score"], r["level"], r["reasoning"]
