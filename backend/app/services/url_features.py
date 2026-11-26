"""
Lexical URL feature extraction for Sentinel.

This module does not decide whether a URL is malicious.
It extracts measurable features that can be used by:
1. Rule-based analysis
2. The machine-learning classifier
"""

import re
import ipaddress
from urllib.parse import urlparse, unquote

import tldextract


# Avoid tldextract making network requests to update its suffix list.
# The bundled suffix snapshot is used instead.
extractor = tldextract.TLDExtract(suffix_list_urls=None)


# Words frequently seen in phishing URLs.
# These are weak signals, not proof of malicious activity.
SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "banking",
    "wallet",
    "signin",
    "confirm",
    "suspend",
]


def extract_url_features(url: str) -> dict:
    """
    Convert a URL into numerical and categorical features.

    The returned features can be used by the rule engine
    and the ML model.
    """

    # Parse the URL into scheme, hostname, path, query, etc.
    parsed = urlparse(url)

    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    # Decode URL-encoded text for analysis.
    decoded_url = unquote(url).lower()

    # Extract the registered domain components.
    domain_info = extractor(hostname)

    subdomain = domain_info.subdomain
    domain = domain_info.domain
    suffix = domain_info.suffix

    # Check whether the hostname is an IP address.
    try:
        ipaddress.ip_address(hostname)
        has_ip_address = 1
    except ValueError:
        has_ip_address = 0

    # Count suspicious words.
    suspicious_word_count = sum(
        word in decoded_url
        for word in SUSPICIOUS_WORDS
    )

    # Return a consistent feature dictionary.
    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "subdomain_count": (
            len(subdomain.split("."))
            if subdomain
            else 0
        ),
        "dot_count": hostname.count("."),
        "hyphen_count": hostname.count("-"),
        "at_symbol_count": url.count("@"),
        "digit_count": sum(c.isdigit() for c in url),
        "https_used": int(parsed.scheme.lower() == "https"),
        "has_ip_address": has_ip_address,
        "suspicious_word_count": suspicious_word_count,
        "has_suspicious_keyword": int(
            suspicious_word_count > 0
        ),
        "has_punycode": int("xn--" in hostname),
        "registered_domain": (
            f"{domain}.{suffix}" if domain and suffix else ""
        ),
    }


def scoring_url(url: str) -> str:
    """
    Return the form of a URL that the ML classifier should score.

    PhiUSIIL's legitimate class contains only home pages, so path and query
    derived features are not trustworthy: a model trained on the raw URL simply
    learns "has a path = phishing". The classifier is therefore trained and
    served on scheme + authority only, and path-level heuristics stay in the
    rule engine (which already checks URL length and suspicious keywords).

    Keeping this in one place means training and serving cannot drift apart.
    """

    text = (url or "").strip()

    if not text:
        return ""

    parsed = urlparse(text)

    # Accept bare hosts such as "example.com/path".
    if not parsed.netloc:
        parsed = urlparse("//" + text)

    if not parsed.netloc:
        return text

    scheme = (parsed.scheme or "http").lower()

    # Drop a leading "www." from the host. PhiUSIIL's legitimate class is
    # almost entirely "www.<domain>" (130,938 of 134,850 rows), so without this
    # normalization the model treats the absence of "www" as phishing and
    # flags apex domains such as github.com. "www" is presentational, not
    # evidence. Userinfo and port are preserved.
    netloc = parsed.netloc
    userinfo = ""
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        userinfo += "@"
    else:
        hostport = netloc

    if hostport.lower().startswith("www."):
        hostport = hostport[4:]

    return f"{scheme}://{userinfo}{hostport}"