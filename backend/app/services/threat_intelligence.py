"""
Sentinel - Threat Intelligence Module

This module connects Sentinel with VirusTotal.

Purpose:
    1. Send a domain to VirusTotal.
    2. Get security intelligence from multiple antivirus/security engines.
    3. Convert VirusTotal results into a Sentinel threat score.
    4. Cache results so we don't repeatedly query the same domain.
    5. Provide a simple interface that can later be called by dns_monitor.py.

Important:
    VirusTotal is an intelligence source, not an absolute truth.

    A small number of detections can sometimes be false positives.
    Therefore Sentinel uses its own scoring system instead of treating
    every VirusTotal detection as automatically malicious.
"""

import json
import time
from datetime import datetime
from pathlib import Path

import requests


# ============================================================
# PATH CONFIGURATION
# ============================================================

# Project root:
#
# backend/
#     app/
#         services/
#             threat_intelligence.py
#
# parents[2] -> backend/
BASE_DIR = Path(__file__).resolve().parents[2]


# ------------------------------------------------------------
# .env file
# ------------------------------------------------------------
#
# We keep the VirusTotal API key outside the Python source code.
#
# Example:
#
# VIRUSTOTAL_API_KEY=your_real_key
#
ENV_FILE = BASE_DIR / ".env"


# ------------------------------------------------------------
# Threat intelligence cache
# ------------------------------------------------------------
#
# Example:
#
# backend/
#     threat_intelligence_cache.json
#
# This prevents Sentinel from asking VirusTotal repeatedly
# for the same domain.
#
THREAT_INTELLIGENCE_CACHE_FILE = (
    BASE_DIR / "threat_intelligence_cache.json"
)


# ============================================================
# VIRUSTOTAL CONFIGURATION
# ============================================================

VIRUSTOTAL_BASE_URL = "https://www.virustotal.com/api/v3"

VIRUSTOTAL_DOMAIN_ENDPOINT = (
    VIRUSTOTAL_BASE_URL + "/domains/"
)


# Cache VirusTotal results for 24 hours.
#
# Why?
#
# DNS monitoring can see the same domain many times.
# We don't want to send the same request to VirusTotal
# every few seconds.
#
CACHE_DURATION_SECONDS = 24 * 60 * 60


# Maximum amount of time we wait for VirusTotal.
REQUEST_TIMEOUT = 15


# ============================================================
# API KEY
# ============================================================

def load_api_key():
    """
    Load the VirusTotal API key from the .env file.

    We manually read the .env file instead of using
    python-dotenv so Sentinel has one less dependency.
    """

    if not ENV_FILE.exists():
        return None

    try:
        with open(
            ENV_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            for line in file:

                line = line.strip()

                # Ignore empty lines.
                if not line:
                    continue

                # Ignore comments.
                if line.startswith("#"):
                    continue

                # Look for:
                #
                # VIRUSTOTAL_API_KEY=value
                #
                if line.startswith("VIRUSTOTAL_API_KEY="):

                    key = line.split(
                        "=",
                        1
                    )[1].strip()

                    # Remove optional quotes.
                    key = key.strip('"').strip("'")

                    if key:
                        return key

    except Exception as error:

        print(
            f"[THREAT INTEL] Could not read .env: {error}"
        )

    return None


# ============================================================
# DOMAIN NORMALIZATION
# ============================================================

def normalize_domain(domain):
    """
    Normalize a domain before sending it to VirusTotal.

    Examples:

        https://google.com/
        -> google.com

        GOOGLE.COM
        -> google.com

        www.example.com
        -> www.example.com
    """

    if not domain:
        return ""

    domain = domain.strip().lower()

    # Remove protocol.
    if domain.startswith("https://"):
        domain = domain[8:]

    elif domain.startswith("http://"):
        domain = domain[7:]

    # Remove anything after the path.
    domain = domain.split("/")[0]

    # Remove query string.
    domain = domain.split("?")[0]

    # Remove fragment.
    domain = domain.split("#")[0]

    # Remove trailing dot.
    domain = domain.rstrip(".")

    return domain


# ============================================================
# CACHE FUNCTIONS
# ============================================================

def load_cache():
    """
    Load previously saved VirusTotal results.

    If the cache doesn't exist or is corrupted,
    return an empty dictionary.
    """

    if not THREAT_INTELLIGENCE_CACHE_FILE.exists():
        return {}

    try:

        with open(
            THREAT_INTELLIGENCE_CACHE_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

            if isinstance(data, dict):
                return data

    except Exception as error:

        print(
            f"[THREAT INTEL] Cache read error: {error}"
        )

    return {}


def save_cache(cache):
    """
    Save the VirusTotal cache to disk.
    """

    try:

        with open(
            THREAT_INTELLIGENCE_CACHE_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                cache,
                file,
                indent=4
            )

    except Exception as error:

        print(
            f"[THREAT INTEL] Cache save error: {error}"
        )


def get_cached_result(domain, cache):
    """
    Check whether a valid cached result exists.

    Returns:
        cached result
        OR
        None if no valid cache exists.
    """

    domain = normalize_domain(domain)

    if domain not in cache:
        return None

    cached_data = cache[domain]

    cached_time = cached_data.get(
        "cached_at"
    )

    if not cached_time:
        return None

    # Current Unix timestamp.
    current_time = time.time()

    # Time when the result was cached.
    age = current_time - cached_time

    # If the cache is older than 24 hours,
    # we query VirusTotal again.
    if age > CACHE_DURATION_SECONDS:
        return None

    result = cached_data.get("result")

    if not result:
        return None

    # Tell the rest of Sentinel that this
    # result came from cache.
    result["from_cache"] = True

    return result


def cache_result(domain, result, cache):
    """
    Store a VirusTotal result in the local cache.
    """

    domain = normalize_domain(domain)

    cache[domain] = {
        "cached_at": time.time(),
        "result": result
    }

    save_cache(cache)


# ============================================================
# VIRUSTOTAL LOOKUP
# ============================================================

def lookup_domain(domain, use_cache=True):
    """
    Query VirusTotal for a domain.

    Flow:

        Domain
          |
          v
        Normalize
          |
          v
        Check cache
          |
       +--+--+
       |     |
      hit   miss
       |     |
       |     v
       |  VirusTotal
       |     |
       +-----+
          |
          v
       Parse result
          |
          v
       Cache result
          |
          v
        Return

    Parameters:
        domain:
            Domain to investigate.

        use_cache:
            Whether to use the local cache.

    Returns:
        Dictionary containing VirusTotal intelligence.
    """

    domain = normalize_domain(domain)

    if not domain:

        return {
            "success": False,
            "error": "Invalid domain"
        }


    # --------------------------------------------------------
    # Load API key
    # --------------------------------------------------------

    api_key = load_api_key()

    if not api_key:

        return {
            "success": False,
            "error": (
                "VirusTotal API key not found. "
                "Check backend/.env"
            )
        }


    # --------------------------------------------------------
    # Check cache
    # --------------------------------------------------------

    cache = load_cache()

    if use_cache:

        cached_result = get_cached_result(
            domain,
            cache
        )

        if cached_result:

            print(
                f"[THREAT INTEL] Using cached result: {domain}"
            )

            return cached_result


    # --------------------------------------------------------
    # Build VirusTotal request
    # --------------------------------------------------------

    url = (
        VIRUSTOTAL_DOMAIN_ENDPOINT
        + domain
    )

    headers = {
        "x-apikey": api_key
    }


    print(
        f"[THREAT INTEL] Checking VirusTotal: {domain}"
    )


    # --------------------------------------------------------
    # Send request
    # --------------------------------------------------------

    try:

        response = requests.get(
            url,
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )


    except requests.exceptions.Timeout:

        return {
            "success": False,
            "error": "VirusTotal request timed out",
            "domain": domain
        }


    except requests.exceptions.RequestException as error:

        return {
            "success": False,
            "error": f"VirusTotal request failed: {error}",
            "domain": domain
        }


    # --------------------------------------------------------
    # Handle HTTP responses
    # --------------------------------------------------------

    if response.status_code == 401:

        return {
            "success": False,
            "error": (
                "VirusTotal API key is invalid "
                "or unauthorized."
            ),
            "domain": domain
        }


    if response.status_code == 404:

        return {
            "success": False,
            "error": (
                "Domain was not found in VirusTotal."
            ),
            "domain": domain
        }


    if response.status_code == 429:

        return {
            "success": False,
            "error": (
                "VirusTotal rate limit reached."
            ),
            "domain": domain
        }


    if response.status_code != 200:

        return {
            "success": False,
            "error": (
                f"VirusTotal returned HTTP "
                f"{response.status_code}"
            ),
            "domain": domain
        }


    # --------------------------------------------------------
    # Parse JSON
    # --------------------------------------------------------

    try:

        data = response.json()

    except ValueError:

        return {
            "success": False,
            "error": "Invalid JSON response from VirusTotal",
            "domain": domain
        }


    # --------------------------------------------------------
    # Extract VirusTotal attributes
    # --------------------------------------------------------

    try:

        attributes = data["data"]["attributes"]

    except (KeyError, TypeError):

        return {
            "success": False,
            "error": (
                "Unexpected VirusTotal response format"
            ),
            "domain": domain
        }


    # VirusTotal sends something similar to:
    #
    # "last_analysis_stats": {
    #     "malicious": 2,
    #     "suspicious": 0,
    #     "harmless": 60,
    #     "undetected": 29
    # }
    #
    analysis_stats = attributes.get(
        "last_analysis_stats",
        {}
    )


    malicious = int(
        analysis_stats.get(
            "malicious",
            0
        )
    )

    suspicious = int(
        analysis_stats.get(
            "suspicious",
            0
        )
    )

    harmless = int(
        analysis_stats.get(
            "harmless",
            0
        )
    )

    undetected = int(
        analysis_stats.get(
            "undetected",
            0
        )
    )

    timeout = int(
        analysis_stats.get(
            "timeout",
            0
        )
    )


    # --------------------------------------------------------
    # Calculate total engines
    # --------------------------------------------------------

    total_engines = (
        malicious
        + suspicious
        + harmless
        + undetected
        + timeout
    )


    # --------------------------------------------------------
    # Detection ratios
    # --------------------------------------------------------
    #
    # Example:
    #
    # 2 malicious / 91 engines
    #
    # = approximately 2.2%
    #
    # This gives Sentinel additional context.
    #

    if total_engines > 0:

        malicious_ratio = (
            malicious / total_engines
        )

        suspicious_ratio = (
            suspicious / total_engines
        )

    else:

        malicious_ratio = 0.0
        suspicious_ratio = 0.0


    # --------------------------------------------------------
    # VirusTotal reputation
    # --------------------------------------------------------

    reputation = attributes.get(
        "reputation",
        0
    )


    # --------------------------------------------------------
    # Domain categories
    # --------------------------------------------------------

    categories = attributes.get(
        "categories",
        {}
    )


    # Convert categories into a simple list.
    if isinstance(categories, dict):

        categories = list(
            categories.values()
        )

    elif not isinstance(categories, list):

        categories = []


    # --------------------------------------------------------
    # Build Sentinel result
    # --------------------------------------------------------

    result = {

        "success": True,

        "domain": domain,

        "malicious": malicious,

        "suspicious": suspicious,

        "harmless": harmless,

        "undetected": undetected,

        "timeout": timeout,

        "total_engines": total_engines,

        "malicious_ratio": malicious_ratio,

        "suspicious_ratio": suspicious_ratio,

        "reputation": reputation,

        "categories": categories,

        "source": "VirusTotal",

        "from_cache": False,

        "checked_at": datetime.now().isoformat()
    }


    # --------------------------------------------------------
    # Calculate Sentinel threat score
    # --------------------------------------------------------

    result["sentinel_threat_score"] = (
        calculate_threat_score(result)
    )

    result["threat_level"] = (
        get_threat_level(
            result["sentinel_threat_score"]
        )
    )


    # --------------------------------------------------------
    # Save result to cache
    # --------------------------------------------------------

    cache_result(
        domain,
        result,
        cache
    )


    return result


# ============================================================
# SENTINEL THREAT SCORING
# ============================================================

def calculate_threat_score(result):
    """
    Convert VirusTotal detections into a Sentinel score.

    The score is intentionally conservative.

    Why?

    VirusTotal aggregates many security vendors.
    One or two detections do not automatically mean
    that the domain should generate a serious alert.

    Scoring:

        MALICIOUS
        -------------------------------
        0       -> 0
        1-2     -> 5
        3-4     -> 20
        5-9     -> 40
        10+     -> 60


        SUSPICIOUS ONLY
        -------------------------------
        0       -> 0
        1-2     -> 5
        3-4     -> 10
        5-9     -> 20
        10+     -> 30


    Malicious detections have priority over suspicious
    detections because they represent stronger evidence
    from the intelligence source.

    This is Sentinel's project-specific heuristic.
    It is NOT a claim that a particular number of
    detections proves maliciousness.
    """

    if not result:
        return 0


    malicious = int(
        result.get(
            "malicious",
            0
        )
    )

    suspicious = int(
        result.get(
            "suspicious",
            0
        )
    )


    # --------------------------------------------------------
    # Stronger signal: malicious detections
    # --------------------------------------------------------

    if malicious >= 10:
        return 60

    if malicious >= 5:
        return 40

    if malicious >= 3:
        return 20

    if malicious >= 1:
        return 5


    # --------------------------------------------------------
    # We only reach this section when malicious == 0.
    #
    # Suspicious detections are therefore used as
    # a weaker secondary signal.
    # --------------------------------------------------------

    if suspicious >= 10:
        return 30

    if suspicious >= 5:
        return 20

    if suspicious >= 3:
        return 10

    if suspicious >= 1:
        return 5


    # No malicious or suspicious detections.
    return 0


# ============================================================
# THREAT LEVEL
# ============================================================

def get_threat_level(score):
    """
    Convert Sentinel numerical score into a readable level.

        60+ -> CRITICAL
        40+ -> HIGH
        20+ -> MODERATE
        1+  -> LOW
        0   -> LOW
    """

    if score >= 60:
        return "CRITICAL"

    if score >= 40:
        return "HIGH"

    if score >= 20:
        return "MODERATE"

    return "LOW"


# ============================================================
# DISPLAY RESULT
# ============================================================

def print_threat_result(result):
    """
    Display VirusTotal intelligence in a readable format.
    """

    print()
    print("=" * 60)
    print(" SENTINEL THREAT INTELLIGENCE")
    print("=" * 60)


    # --------------------------------------------------------
    # Error result
    # --------------------------------------------------------

    if not result.get("success"):

        print(
            f"Error: {result.get('error')}"
        )

        print("=" * 60)

        return


    # --------------------------------------------------------
    # Basic information
    # --------------------------------------------------------

    print(
        f"Domain: {result.get('domain')}"
    )

    print(
        f"Malicious detections: "
        f"{result.get('malicious', 0)}"
    )

    print(
        f"Suspicious detections: "
        f"{result.get('suspicious', 0)}"
    )

    print(
        f"Harmless detections: "
        f"{result.get('harmless', 0)}"
    )

    print(
        f"Undetected: "
        f"{result.get('undetected', 0)}"
    )

    print(
        f"Total engines: "
        f"{result.get('total_engines', 0)}"
    )


    # --------------------------------------------------------
    # Detection ratios
    # --------------------------------------------------------

    malicious_ratio = (
        result.get(
            "malicious_ratio",
            0
        )
        * 100
    )

    suspicious_ratio = (
        result.get(
            "suspicious_ratio",
            0
        )
        * 100
    )


    print(
        f"Malicious detection ratio: "
        f"{malicious_ratio:.2f}%"
    )

    print(
        f"Suspicious detection ratio: "
        f"{suspicious_ratio:.2f}%"
    )


    # --------------------------------------------------------
    # Reputation
    # --------------------------------------------------------

    print(
        f"VirusTotal reputation: "
        f"{result.get('reputation', 0)}"
    )


    # --------------------------------------------------------
    # Sentinel score
    # --------------------------------------------------------

    score = result.get(
        "sentinel_threat_score",
        0
    )

    level = result.get(
        "threat_level",
        "LOW"
    )


    print(
        f"Sentinel threat score: {score}"
    )

    print(
        f"Threat level: {level}"
    )


    # --------------------------------------------------------
    # Categories
    # --------------------------------------------------------

    categories = result.get(
        "categories",
        []
    )

    if categories:

        print(
            "Categories: "
            + ", ".join(categories[:5])
        )


    # --------------------------------------------------------
    # Source
    # --------------------------------------------------------

    print(
        f"Source: "
        f"{result.get('source', 'Unknown')}"
    )

    print(
        f"From cache: "
        f"{result.get('from_cache', False)}"
    )


    print("=" * 60)


# ============================================================
# TESTS
# ============================================================

def run_tests():
    """
    Test the VirusTotal integration and Sentinel scoring.

    This performs real VirusTotal lookups.

    The first run will normally contact VirusTotal.
    Later runs may use the local cache.
    """

    print()
    print("#" * 60)
    print(" SENTINEL THREAT INTELLIGENCE TEST")
    print("#" * 60)


    # --------------------------------------------------------
    # Test well-known domains
    # --------------------------------------------------------

    test_domains = [
        "google.com",
        "github.com",
        "microsoft.com"
    ]


    for domain in test_domains:

        result = lookup_domain(domain)

        print_threat_result(result)


    # --------------------------------------------------------
    # Test the scoring logic separately.
    #
    # These tests do NOT contact VirusTotal.
    # --------------------------------------------------------

    print()
    print("#" * 60)
    print(" SENTINEL SCORING TEST")
    print("#" * 60)


    scoring_tests = [

        # malicious, suspicious, expected score
        (0, 0, 0),

        (1, 0, 5),

        (2, 0, 5),

        (3, 0, 20),

        (4, 0, 20),

        (5, 0, 40),

        (9, 0, 40),

        (10, 0, 60),

        (0, 1, 5),

        (0, 2, 5),

        (0, 3, 10),

        (0, 5, 20),

        (0, 10, 30),
    ]


    for malicious, suspicious, expected in scoring_tests:

        fake_result = {

            "malicious": malicious,

            "suspicious": suspicious
        }


        actual = calculate_threat_score(
            fake_result
        )


        status = (
            "PASS"
            if actual == expected
            else "FAIL"
        )


        print(
            f"[{status}] "
            f"malicious={malicious}, "
            f"suspicious={suspicious} "
            f"-> score={actual}"
        )


    print()
    print(
        "[THREAT INTEL] Tests completed."
    )


# ============================================================
# INTERACTIVE MODE
# ============================================================

def interactive_mode():
    """
    Simple command-line interface for testing
    Sentinel threat intelligence manually.
    """

    while True:

        print()
        print("=" * 60)
        print(" SENTINEL THREAT INTELLIGENCE")
        print("=" * 60)

        print("1. Check domain")
        print("2. Run test")
        print("3. Exit")

        print()


        choice = input(
            "Choose an option: "
        ).strip()


        # ----------------------------------------------------
        # Check a domain
        # ----------------------------------------------------

        if choice == "1":

            domain = input(
                "Enter domain: "
            ).strip()


            if not domain:

                print(
                    "[THREAT INTEL] "
                    "Please enter a domain."
                )

                continue


            result = lookup_domain(
                domain
            )


            print_threat_result(
                result
            )


        # ----------------------------------------------------
        # Run tests
        # ----------------------------------------------------

        elif choice == "2":

            run_tests()


        # ----------------------------------------------------
        # Exit
        # ----------------------------------------------------

        elif choice == "3":

            print(
                "[THREAT INTEL] Exiting..."
            )

            break


        else:

            print(
                "[THREAT INTEL] "
                "Invalid option."
            )


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    interactive_mode()