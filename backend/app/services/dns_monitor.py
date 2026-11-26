"""
============================================================
SENTINEL - DNS MONITOR
============================================================

This module is responsible for monitoring DNS activity on
Windows and detecting potentially suspicious domains.

Sentinel currently uses:

    1. Windows DNS cache
    2. Local DNS heuristics
    3. DNS history / baseline
    4. Trusted-domain allowlist
    5. Typosquatting detection
    6. Brand impersonation detection
    7. VirusTotal threat intelligence
    8. Combined risk scoring
    9. Independent VirusTotal detection evidence

The overall flow is:

    Windows DNS Cache
            |
            v
      New Domain Found
            |
            v
      Local DNS Analysis
            |
            v
      Trusted Domain Check
            |
            v
       VirusTotal
            |
            v
      Combined Risk
            |
            v
     DNS -> Process
      Correlation
            |
            v
       Sentinel Alert


IMPORTANT:

The Windows DNS cache does not tell us exactly which
process generated every DNS query.

This module therefore monitors domains appearing in the
Windows DNS cache rather than capturing raw DNS packets.

True packet-level DNS monitoring can be added later with
Npcap/Scapy or Windows ETW.
"""

import re
import time
import json
import subprocess

from datetime import datetime
from pathlib import Path


# ============================================================
# THREAT INTELLIGENCE IMPORT
# ============================================================

# This imports the VirusTotal module we created in Step 2G.
#
# threat_intelligence.py provides:
#
#     lookup_domain()
#     calculate_threat_score()
#     get_threat_level()
#
# The DNS monitor will use lookup_domain() to obtain
# external threat intelligence for newly observed domains.

from app.services import threat_intelligence


# ============================================================
# DNS <-> PROCESS CORRELATION IMPORT
# ============================================================

# Connects DNS domains to resolved IPs and active processes.
# This is correlation/context, not guaranteed DNS-query ownership.
from app.services import dns_process_correlator


# ============================================================
# FILE PATHS
# ============================================================

# Current structure:
#
# backend/
#     app/
#         services/
#             dns_monitor.py
#
# parents[2] -> backend/

BASE_DIR = Path(__file__).resolve().parents[2]


# DNS history / baseline file.
DNS_HISTORY_FILE = BASE_DIR / "dns_history.json"


# Trusted / allowlisted domains.
TRUSTED_DOMAINS_FILE = BASE_DIR / "trusted_domains.json"


# ============================================================
# MONITOR CONFIGURATION
# ============================================================

# Check Windows DNS cache every 5 seconds.
DNS_MONITOR_INTERVAL = 5

# Re-analyze domains that remain in the Windows DNS cache.
# This makes long-running monitoring able to notice changes
# after the VirusTotal cache becomes stale and refreshes.
DNS_REANALYSIS_INTERVAL = 300


# ============================================================
# LOCAL DNS DETECTION RULES
# ============================================================

# Suspicious top-level domains.
#
# These are not automatically malicious.
# They simply increase the local risk score.

SUSPICIOUS_TLDS = {
    ".xyz": 10,
    ".top": 10,
    ".click": 10,
    ".download": 10,
    ".zip": 10,
    ".mov": 10,
}


# Very long domains can sometimes be associated with
# tracking, generated infrastructure, or malicious URLs.
LONG_DOMAIN_LENGTH = 50


# More than 3 subdomain levels is considered unusual
# for our local heuristic.
MAX_SUBDOMAIN_LEVELS = 3


# ============================================================
# BUILT-IN TRUSTED DOMAINS
# ============================================================

# These domains are commonly encountered on normal systems.
#
# IMPORTANT:
#
# Being trusted does NOT mean VirusTotal evidence is ignored.
#
# The allowlist mainly prevents normal heuristic noise.
#
# Strong external threat intelligence can still produce
# an alert.

BUILT_IN_TRUSTED_DOMAINS = {

    "google.com",
    "googleapis.com",
    "googleusercontent.com",

    "microsoft.com",
    "microsoftonline.com",
    "windows.com",
    "windowsupdate.com",
    "live.com",

    "office.com",
    "office365.com",

    "apple.com",
    "icloud.com",

    "github.com",
    "githubusercontent.com",

    "amazon.com",
    "amazonaws.com",

    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "whatsapp.net",

    "linkedin.com",

    "paypal.com",

    "youtube.com",
    "ytimg.com",

    "reddit.com",

    "cloudflare.com",

    "openai.com",

    "python.org",
    "pypi.org",

    "webex.com",
    "wbx2.com",

    "hp.com",

    "mshome.net",
}


# ============================================================
# LEGITIMATE DOMAINS FOR TYPOSQUATTING DETECTION
# ============================================================

# These are the brands we compare against when looking for
# typo domains.

LEGITIMATE_DOMAINS = {

    "google.com",
    "github.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "paypal.com",
    "youtube.com",
    "reddit.com",
    "cloudflare.com",
    "openai.com",
}


# ============================================================
# WORDS OFTEN USED IN PHISHING / ACCOUNT IMPERSONATION
# ============================================================

SUSPICIOUS_BRAND_WORDS = {

    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "authentication",
    "password",
    "support",
}


# ============================================================
# COMMON CHARACTER SUBSTITUTIONS
# ============================================================

# Used for detecting domains such as:
#
# g00gle.com
# paypa1.com
#
# This is only a heuristic.

CHARACTER_SUBSTITUTIONS = {

    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
}


# ============================================================
# DOMAIN NORMALIZATION
# ============================================================

def normalize_domain(domain):
    """
    Convert a domain into a consistent format.

    Example:

        HTTPS://Google.COM/
            ↓
        google.com

    This makes comparisons easier.
    """

    if not domain:
        return ""

    domain = domain.strip().lower()

    # Remove protocol.
    if domain.startswith("https://"):
        domain = domain[8:]

    elif domain.startswith("http://"):
        domain = domain[7:]

    # Remove paths.
    domain = domain.split("/")[0]

    # Remove query strings.
    domain = domain.split("?")[0]

    # Remove fragments.
    domain = domain.split("#")[0]

    # Remove trailing dot.
    domain = domain.rstrip(".")

    return domain


# ============================================================
# IP ADDRESS DETECTION
# ============================================================

def is_ip_address(domain):
    """
    Determine whether the supplied value is an IPv4 address.

    Example:

        8.8.8.8 -> True
        google.com -> False
    """

    pattern = (
        r"^(?:"
        r"(?:25[0-5]|2[0-4][0-9]|"
        r"[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|"
        r"[01]?[0-9][0-9]?)$"
    )

    return re.match(
        pattern,
        domain
    ) is not None


# ============================================================
# REGISTERED DOMAIN
# ============================================================

def get_registered_domain(domain):
    """
    Extract a simplified registered domain.

    Example:

        login.google.com
            ->
        google.com

        api.github.com
            ->
        github.com

    NOTE:

    This is a simplified implementation.

    A production system could use the Public Suffix List
    through a library such as tldextract.
    """

    domain = normalize_domain(domain)

    parts = domain.split(".")

    if len(parts) >= 2:

        return ".".join(parts[-2:])

    return domain


# ============================================================
# TRUSTED DOMAIN CHECK
# ============================================================

def is_trusted_domain(
    domain,
    trusted_domains=None
):
    """
    Determine whether a domain belongs to the trusted
    allowlist.

    Example:

        google.com
            -> True

        accounts.google.com
            -> True

    because the registered domain is google.com.
    """

    domain = normalize_domain(domain)

    registered_domain = get_registered_domain(
        domain
    )

    if trusted_domains is None:

        trusted_domains = load_trusted_domains()

    return registered_domain in trusted_domains


# ============================================================
# LOAD TRUSTED DOMAINS
# ============================================================

def load_trusted_domains():
    """
    Load user-defined trusted domains and combine them
    with Sentinel's built-in trusted domains.
    """

    trusted_domains = set(
        BUILT_IN_TRUSTED_DOMAINS
    )

    if not TRUSTED_DOMAINS_FILE.exists():

        return trusted_domains

    try:

        with open(
            TRUSTED_DOMAINS_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

        if isinstance(data, list):

            for domain in data:

                normalized = normalize_domain(
                    domain
                )

                if normalized:

                    trusted_domains.add(
                        get_registered_domain(
                            normalized
                        )
                    )

    except Exception as error:

        print(
            f"[DNS] Trusted domain file error: {error}"
        )

    return trusted_domains


# ============================================================
# SAVE TRUSTED DOMAINS
# ============================================================

def save_trusted_domains(trusted_domains):
    """
    Save trusted domains added by the user.

    Built-in domains are not written to the file.
    """

    custom_domains = sorted(
        set(trusted_domains)
        - BUILT_IN_TRUSTED_DOMAINS
    )

    try:

        with open(
            TRUSTED_DOMAINS_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                custom_domains,
                file,
                indent=4
            )

        print(
            "[DNS] Trusted domains saved."
        )

    except Exception as error:

        print(
            f"[DNS] Could not save trusted domains: "
            f"{error}"
        )


# ============================================================
# ADD TRUSTED DOMAIN
# ============================================================

def add_trusted_domain(domain):
    """
    Add a domain to the trusted-domain allowlist.
    """

    domain = normalize_domain(domain)

    if not domain:

        print(
            "[DNS] Invalid domain."
        )

        return

    registered_domain = get_registered_domain(
        domain
    )

    trusted_domains = load_trusted_domains()

    trusted_domains.add(
        registered_domain
    )

    save_trusted_domains(
        trusted_domains
    )

    print()
    print(
        f"[DNS] Added to trusted domains: "
        f"{registered_domain}"
    )


# ============================================================
# RANDOM-LOOKING DOMAIN DETECTION
# ============================================================

def looks_random(text):
    """
    Detect whether a string looks algorithmically generated.

    This is a heuristic.

    We look for combinations such as:

        lots of digits
        very few vowels
        long random-looking strings

    It does NOT prove that a domain is malicious.
    """

    if not text:

        return False

    text = text.lower()

    letters = [
        character
        for character in text
        if character.isalpha()
    ]

    digits = [
        character
        for character in text
        if character.isdigit()
    ]

    if len(letters) < 8:

        return False

    digit_ratio = (
        len(digits)
        / max(len(text), 1)
    )

    vowels = sum(
        1
        for character in letters
        if character in "aeiou"
    )

    vowel_ratio = (
        vowels
        / max(len(letters), 1)
    )

    # Many digits.
    if digit_ratio > 0.35:

        return True

    # Long string with very few vowels.
    if len(letters) >= 12 and vowel_ratio < 0.15:

        return True

    return False


# ============================================================
# NORMALIZE DOMAIN FOR SIMILARITY
# ============================================================

def normalize_for_similarity(domain):
    """
    Prepare a domain for typo-similarity comparison.

    Example:

        g00gle.com

    becomes approximately:

        google.com
    """

    domain = normalize_domain(domain)

    for old, new in CHARACTER_SUBSTITUTIONS.items():

        domain = domain.replace(
            old,
            new
        )

    return domain


# ============================================================
# LEVENSHTEIN DISTANCE
# ============================================================

def levenshtein_distance(
    string1,
    string2
):
    """
    Calculate the Levenshtein edit distance.

    It measures how many character changes are needed
    to transform one string into another.

    Example:

        google
        goggle

    Distance = 1

    This is useful for detecting typo domains.
    """

    if string1 == string2:

        return 0

    if not string1:

        return len(string2)

    if not string2:

        return len(string1)

    previous_row = list(
        range(len(string2) + 1)
    )

    for i, char1 in enumerate(
        string1,
        start=1
    ):

        current_row = [
            i
        ]

        for j, char2 in enumerate(
            string2,
            start=1
        ):

            insertions = (
                current_row[j - 1]
                + 1
            )

            deletions = (
                previous_row[j]
                + 1
            )

            substitutions = (
                previous_row[j - 1]
                + (char1 != char2)
            )

            current_row.append(
                min(
                    insertions,
                    deletions,
                    substitutions
                )
            )

        previous_row = current_row

    return previous_row[-1]


# ============================================================
# SIMILARITY SCORE
# ============================================================

def calculate_similarity(
    domain1,
    domain2
):
    """
    Calculate a similarity percentage between domains.

    100 = identical
    0   = completely different

    This is used only as a heuristic.
    """

    domain1 = normalize_for_similarity(
        domain1
    )

    domain2 = normalize_for_similarity(
        domain2
    )

    if domain1 == domain2:

        return 100.0

    max_length = max(
        len(domain1),
        len(domain2)
    )

    if max_length == 0:

        return 100.0

    distance = levenshtein_distance(
        domain1,
        domain2
    )

    similarity = (
        1
        - distance / max_length
    ) * 100

    return similarity


# ============================================================
# TYPOSQUATTING DETECTION
# ============================================================

def detect_typosquatting(domain):
    """
    Detect domains that are very similar to legitimate brands.

    Example:

        g00gle.com

    may be similar to:

        google.com

    Returns a list of matches.
    """

    domain = normalize_domain(domain)

    registered_domain = get_registered_domain(
        domain
    )

    results = []

    for legitimate in LEGITIMATE_DOMAINS:

        # Don't compare a legitimate domain with itself.
        if registered_domain == legitimate:

            continue

        similarity = calculate_similarity(
            registered_domain,
            legitimate
        )

        # High similarity indicates a possible typo domain.
        if similarity >= 75:

            results.append({
                "target": legitimate,
                "similarity": round(
                    similarity,
                    2
                )
            })

    # Highest similarity first.
    results.sort(
        key=lambda item: item["similarity"],
        reverse=True
    )

    return results[:3]


# ============================================================
# BRAND IMPERSONATION DETECTION
# ============================================================

def detect_brand_impersonation(domain):
    """
    Detect suspicious combinations such as:

        paypal-login-example.com
        secure-google-account.xyz

    The domain is considered suspicious when a legitimate
    brand appears together with words commonly associated
    with phishing/account impersonation.
    """

    domain = normalize_domain(domain)

    registered_domain = get_registered_domain(
        domain
    )

    findings = []

    # Check each legitimate brand.
    for legitimate in LEGITIMATE_DOMAINS:

        brand = legitimate.split(".")[0]

        # If the legitimate domain itself is being analyzed,
        # don't call it impersonation.
        if registered_domain == legitimate:

            continue

        if brand not in domain:

            continue

        # Look for suspicious words.
        suspicious_words_found = []

        for word in SUSPICIOUS_BRAND_WORDS:

            if word in domain:

                suspicious_words_found.append(
                    word
                )

        if suspicious_words_found:

            findings.append({
                "brand": legitimate,
                "words": suspicious_words_found
            })

    return findings


# ============================================================
# LOCAL DNS ANALYSIS
# ============================================================

def analyze_domain(domain):
    """
    Analyze a domain using Sentinel's local heuristics.

    The local score is independent from VirusTotal.

    This is important because Sentinel should have
    multiple independent detection signals.

    Returns a dictionary containing:

        domain
        score
        indicators
        trusted
        typosquatting
        impersonation
    """

    domain = normalize_domain(domain)

    score = 0

    indicators = []


    # --------------------------------------------------------
    # Invalid / empty domain
    # --------------------------------------------------------

    if not domain:

        return {
            "domain": domain,
            "score": 0,
            "indicators": [
                "Invalid domain"
            ],
            "trusted": False,
            "typosquatting": [],
            "impersonation": []
        }


    # --------------------------------------------------------
    # IP address
    # --------------------------------------------------------

    if is_ip_address(domain):

        score += 5

        indicators.append(
            "Domain is an IP address"
        )


    # --------------------------------------------------------
    # Long domain
    # --------------------------------------------------------

    if len(domain) > LONG_DOMAIN_LENGTH:

        score += 10

        indicators.append(
            "Very long domain"
        )


    # --------------------------------------------------------
    # Subdomain depth
    # --------------------------------------------------------

    parts = domain.split(".")

    subdomain_levels = max(
        len(parts) - 2,
        0
    )

    if subdomain_levels > MAX_SUBDOMAIN_LEVELS:

        score += 10

        indicators.append(
            "Excessive subdomain depth"
        )


    # --------------------------------------------------------
    # Random-looking domain
    # --------------------------------------------------------

    # Analyze the main domain name rather than the TLD.

    main_name = parts[0] if parts else domain

    if looks_random(main_name):

        score += 15

        indicators.append(
            "Random-looking domain"
        )


    # --------------------------------------------------------
    # Unusual characters
    # --------------------------------------------------------

    unusual_characters = re.findall(
        r"[^a-zA-Z0-9.\-]",
        domain
    )

    if unusual_characters:

        score += 10

        indicators.append(
            "Unusual characters"
        )


    # --------------------------------------------------------
    # Excessive hyphens
    # --------------------------------------------------------

    hyphen_count = domain.count("-")

    if hyphen_count >= 5:

        score += 10

        indicators.append(
            "Many hyphens"
        )


    # --------------------------------------------------------
    # Suspicious TLD
    # --------------------------------------------------------

    for tld, tld_score in SUSPICIOUS_TLDS.items():

        if domain.endswith(tld):

            score += tld_score

            indicators.append(
                f"Suspicious TLD: {tld}"
            )

            break


    # --------------------------------------------------------
    # Many digits
    # --------------------------------------------------------

    digit_count = sum(
        1
        for character in domain
        if character.isdigit()
    )

    if digit_count >= 5:

        score += 10

        indicators.append(
            "Many digits in domain"
        )


    # --------------------------------------------------------
    # Typosquatting
    # --------------------------------------------------------

    typosquatting = detect_typosquatting(
        domain
    )

    if typosquatting:

        # Strong local signal.
        score += 25

        best_match = typosquatting[0]

        indicators.append(
            "Possible typosquatting of "
            f"{best_match['target']} "
            f"({best_match['similarity']}% similar)"
        )


    # --------------------------------------------------------
    # Brand impersonation
    # --------------------------------------------------------

    impersonation = detect_brand_impersonation(
        domain
    )

    if impersonation:

        # Strong local signal.
        score += 25

        for finding in impersonation[:3]:

            indicators.append(
                "Possible impersonation of "
                f"{finding['brand']}"
            )


    # --------------------------------------------------------
    # Trusted domain
    # --------------------------------------------------------

    trusted = is_trusted_domain(
        domain
    )

    if trusted:

        indicators.insert(
            0,
            "Trusted domain / allowlisted"
        )


    # --------------------------------------------------------
    # Return local analysis
    # --------------------------------------------------------

    return {

        "domain": domain,

        "score": score,

        "indicators": indicators,

        "trusted": trusted,

        "typosquatting": typosquatting,

        "impersonation": impersonation
    }


# ============================================================
# LOCAL RISK LEVEL
# ============================================================

def get_risk_level(score):
    """
    Convert a local/combined Sentinel score into a readable
    risk level.

        70+ -> CRITICAL
        50+ -> HIGH
        20+ -> MODERATE
        <20 -> LOW

    This is Sentinel's project-specific scoring model.
    """

    if score >= 70:

        return "CRITICAL"

    if score >= 50:

        return "HIGH"

    if score >= 20:

        return "MODERATE"

    return "LOW"


# ============================================================
# COMBINED RISK SCORE
# ============================================================

def calculate_combined_score(
    local_score,
    threat_intel_score
):
    """
    Combine local DNS analysis with VirusTotal intelligence.

    Example:

        Local DNS score = 35
        VirusTotal      = 40

        Combined = 75

    The score is capped at 100.

    This is NOT a statistical probability.
    It is simply Sentinel's internal risk score.
    """

    local_score = max(
        0,
        int(local_score or 0)
    )

    threat_intel_score = max(
        0,
        int(threat_intel_score or 0)
    )

    combined_score = (
        local_score
        + threat_intel_score
    )

    return min(
        combined_score,
        100
    )


# ============================================================
# WINDOWS DNS CACHE
# ============================================================

def get_dns_cache_domains():
    """
    Read domains from the Windows DNS resolver cache.

    Windows command:

        ipconfig /displaydns

    Example output:

        Record Name . . . . . : google.com
        Record Type . . . . . : 1

    We extract the Record Name values.

    IMPORTANT:

    This is DNS cache monitoring, not packet sniffing.
    """

    domains = set()

    try:

        result = subprocess.run(

            [
                "ipconfig",
                "/displaydns"
            ],

            capture_output=True,

            text=True,

            encoding="utf-8",

            errors="ignore",

            timeout=10
        )


    except subprocess.TimeoutExpired:

        print(
            "[DNS] ipconfig /displaydns timed out."
        )

        return domains


    except Exception as error:

        print(
            f"[DNS] Could not read DNS cache: {error}"
        )

        return domains


    # --------------------------------------------------------
    # Parse output
    # --------------------------------------------------------

    for line in result.stdout.splitlines():

        line = line.strip()


        # Windows output may use:
        #
        # Record Name . . . . . : example.com
        #
        # We therefore search for "Record Name".

        if line.lower().startswith(
            "record name"
        ):

            if ":" not in line:

                continue

            domain = line.split(
                ":",
                1
            )[1].strip()


            domain = normalize_domain(
                domain
            )


            # Ignore empty values.
            if not domain:

                continue


            # Ignore IP addresses.
            if is_ip_address(domain):

                continue


            domains.add(
                domain
            )


    return domains


# ============================================================
# DNS HISTORY
# ============================================================

def load_dns_history():
    """
    Load DNS history from dns_history.json.
    """

    if not DNS_HISTORY_FILE.exists():

        return {}

    try:

        with open(
            DNS_HISTORY_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

        if isinstance(data, dict):

            return data

    except Exception as error:

        print(
            f"[DNS] History read error: {error}"
        )

    return {}


# ============================================================
# SAVE DNS HISTORY
# ============================================================

def save_dns_history(history):
    """
    Save DNS history to disk.
    """

    try:

        with open(
            DNS_HISTORY_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                history,
                file,
                indent=4
            )

    except Exception as error:

        print(
            f"[DNS] History save error: {error}"
        )


# ============================================================
# UPDATE DNS HISTORY
# ============================================================

def update_dns_history(
    history,
    domain
):
    """
    Update the baseline/history for a domain.

    Each domain stores:

        first_seen
        last_seen
        observation_count
    """

    domain = normalize_domain(
        domain
    )

    now = datetime.now().isoformat()


    # New domain.
    if domain not in history:

        history[domain] = {

            "first_seen": now,

            "last_seen": now,

            "observation_count": 1
        }


    # Existing domain.
    else:

        history[domain][
            "last_seen"
        ] = now

        history[domain][
            "observation_count"
        ] = (
            history[domain].get(
                "observation_count",
                0
            )
            + 1
        )


# ============================================================
# PRINT DNS HISTORY
# ============================================================

def print_dns_history_summary(history):
    """
    Display DNS history/baseline.
    """

    print()
    print("=" * 70)
    print(" SENTINEL DNS HISTORY / BASELINE")
    print("=" * 70)


    if not history:

        print(
            "No DNS history available."
        )

        print("=" * 70)

        return


    # Sort domains by observation count.
    sorted_domains = sorted(

        history.items(),

        key=lambda item: item[1].get(
            "observation_count",
            0
        ),

        reverse=True
    )


    for domain, info in sorted_domains:

        print()
        print(
            f"Domain: {domain}"
        )

        print(
            f"First seen: "
            f"{info.get('first_seen', 'Unknown')}"
        )

        print(
            f"Last seen: "
            f"{info.get('last_seen', 'Unknown')}"
        )

        print(
            f"Observations: "
            f"{info.get('observation_count', 0)}"
        )


    print()
    print(
        f"Total domains: {len(history)}"
    )

    print("=" * 70)


# ============================================================
# PRINT LOCAL ANALYSIS
# ============================================================

def print_analysis(result):
    """
    Display local DNS analysis.
    """

    print()
    print("=" * 60)
    print(" SENTINEL DNS ANALYSIS")
    print("=" * 60)


    print(
        f"Domain: {result.get('domain')}"
    )

    print(
        f"Local DNS score: "
        f"{result.get('score', 0)}"
    )

    print(
        f"Risk level: "
        f"{get_risk_level(result.get('score', 0))}"
    )

    print(
        f"Trusted: "
        f"{result.get('trusted', False)}"
    )


    print()
    print("Indicators:")


    indicators = result.get(
        "indicators",
        []
    )


    if indicators:

        for indicator in indicators:

            print(
                f"  - {indicator}"
            )

    else:

        print(
            "  - No suspicious indicators"
        )


    print("=" * 60)


# ============================================================
# PRINT COMBINED THREAT RESULT
# ============================================================

def print_combined_result(
    local_result,
    threat_result,
    combined_score
):
    """
    Display the complete DNS + VirusTotal analysis.
    """

    domain = local_result.get(
        "domain",
        "Unknown"
    )


    print()
    print("#" * 70)
    print(" SENTINEL COMBINED DNS THREAT ANALYSIS")
    print("#" * 70)


    print(
        f"Domain: {domain}"
    )


    # --------------------------------------------------------
    # Local intelligence
    # --------------------------------------------------------

    print()
    print("LOCAL DNS INTELLIGENCE")
    print("-" * 70)


    print(
        f"Local DNS score: "
        f"{local_result.get('score', 0)}"
    )

    print(
        f"Trusted: "
        f"{local_result.get('trusted', False)}"
    )


    # --------------------------------------------------------
    # VirusTotal intelligence
    # --------------------------------------------------------

    print()
    print("VIRUSTOTAL INTELLIGENCE")
    print("-" * 70)


    if threat_result and threat_result.get(
        "success"
    ):

        malicious = threat_result.get(
            "malicious",
            0
        )

        suspicious = threat_result.get(
            "suspicious",
            0
        )

        total = threat_result.get(
            "total_engines",
            0
        )

        malicious_ratio = (
            threat_result.get(
                "malicious_ratio",
                0
            )
            * 100
        )

        suspicious_ratio = (
            threat_result.get(
                "suspicious_ratio",
                0
            )
            * 100
        )


        print(
            f"Malicious detections: "
            f"{malicious}"
        )

        print(
            f"Suspicious detections: "
            f"{suspicious}"
        )

        print(
            f"Total engines: "
            f"{total}"
        )

        print(
            f"Malicious ratio: "
            f"{malicious_ratio:.2f}%"
        )

        print(
            f"Suspicious ratio: "
            f"{suspicious_ratio:.2f}%"
        )

        print(
            f"VirusTotal score: "
            f"{threat_result.get('sentinel_threat_score', 0)}"
        )

        print(
            f"VirusTotal level: "
            f"{threat_result.get('threat_level', 'LOW')}"
        )

        print(
            f"From cache: "
            f"{threat_result.get('from_cache', False)}"
        )


    else:

        print(
            "VirusTotal intelligence unavailable."
        )

        print(
            f"Reason: "
            f"{threat_result.get('error', 'Unknown error')}"
        )


    # --------------------------------------------------------
    # Combined score
    # --------------------------------------------------------

    print()
    print("COMBINED SENTINEL RISK")
    print("-" * 70)


    print(
        f"Local score: "
        f"{local_result.get('score', 0)}"
    )

    print(
        f"VirusTotal score: "
        f"{threat_result.get('sentinel_threat_score', 0)}"
        if threat_result and threat_result.get('success')
        else 0
    )

    print(
        f"Combined score: "
        f"{combined_score}"
    )

    print(
        f"Combined risk level: "
        f"{get_risk_level(combined_score)}"
    )


    print("#" * 70)


# ============================================================
# VIRUSTOTAL ALERT EVIDENCE CONFIGURATION
# ============================================================

# VirusTotal detections are evidence, not absolute proof.
# Individual engines can produce false positives, so Sentinel
# does not alert on a single malicious/suspicious detection.
#
# With this policy:
#   2+ malicious detections -> meaningful VT alert evidence
#   OR 1 malicious + 3+ suspicious -> meaningful evidence
#
# The normal numeric VT score is still preserved. These rules
# simply prevent a small but meaningful number of detections from
# being hidden by the score buckets.

VT_MIN_MALICIOUS_ALERTS = 2
VT_MIN_SUSPICIOUS_WITH_ONE_MALICIOUS = 3


def get_vt_alert_evidence(threat_result):
    """
    Return structured VirusTotal evidence used by Sentinel's
    alert decision.

    This deliberately separates:

        VT numeric score

    from:

        VT detection evidence

    because a small number of detections can otherwise produce a
    low numeric score even though the detections are worth showing
    to the user.
    """

    evidence = {
        "available": False,
        "malicious": 0,
        "suspicious": 0,
        "total_engines": 0,
        "malicious_ratio": 0.0,
        "suspicious_ratio": 0.0,
        "alert_evidence": False,
        "reason": None,
    }

    if not threat_result or not threat_result.get("success"):
        return evidence

    malicious = int(threat_result.get("malicious", 0) or 0)
    suspicious = int(threat_result.get("suspicious", 0) or 0)
    total = int(threat_result.get("total_engines", 0) or 0)

    malicious_ratio = (malicious / total) if total else 0.0
    suspicious_ratio = (suspicious / total) if total else 0.0

    alert_evidence = False
    reason = None

    # Require at least two malicious detections before the
    # VT-only evidence rule fires. This reduces noise from a
    # single potentially incorrect engine detection.
    if malicious >= VT_MIN_MALICIOUS_ALERTS:
        alert_evidence = True
        reason = (
            f"VirusTotal reported {malicious} malicious "
            f"detections"
        )

    # A combination of one malicious and several suspicious
    # detections is also meaningful enough to investigate.
    elif (
        malicious >= 1
        and suspicious >= VT_MIN_SUSPICIOUS_WITH_ONE_MALICIOUS
    ):
        alert_evidence = True
        reason = (
            f"VirusTotal reported {malicious} malicious and "
            f"{suspicious} suspicious detections"
        )

    evidence.update({
        "available": True,
        "malicious": malicious,
        "suspicious": suspicious,
        "total_engines": total,
        "malicious_ratio": malicious_ratio,
        "suspicious_ratio": suspicious_ratio,
        "alert_evidence": alert_evidence,
        "reason": reason,
    })

    return evidence


# ============================================================
# ALERT DECISION
# ============================================================

def should_generate_alert(
    local_result,
    threat_result,
    combined_score
):
    """
    Decide whether Sentinel should generate an alert.

    Alert sources are intentionally independent:

    1. Strong VirusTotal numeric score.
    2. Meaningful VirusTotal detection evidence.
    3. Typosquatting.
    4. Brand impersonation.
    5. Combined local + VT score.

    Trusted domains suppress ordinary local heuristic noise, but
    they do NOT suppress meaningful VirusTotal evidence.

    Process correlation is intentionally NOT used as a mandatory
    requirement. No process match does not mean the domain is safe.
    """

    trusted = bool(local_result.get("trusted", False))

    threat_intel_score = 0

    if threat_result and threat_result.get("success"):
        threat_intel_score = int(
            threat_result.get("sentinel_threat_score", 0) or 0
        )

    # --------------------------------------------------------
    # 1. Strong VirusTotal score
    # --------------------------------------------------------
    if threat_intel_score >= 40:
        return True

    # --------------------------------------------------------
    # 2. Independent VirusTotal detection evidence
    # --------------------------------------------------------
    # This fixes the previous situation where, for example,
    # 2 malicious detections could still produce only a small
    # numeric score and therefore no alert.
    vt_evidence = get_vt_alert_evidence(threat_result)

    if vt_evidence["alert_evidence"]:
        return True

    # --------------------------------------------------------
    # 3. Trusted domains suppress normal heuristic noise
    # --------------------------------------------------------
    if trusted:
        return False

    # --------------------------------------------------------
    # 4. Strong local indicators
    # --------------------------------------------------------
    if local_result.get("typosquatting"):
        return True

    if local_result.get("impersonation"):
        return True

    # --------------------------------------------------------
    # 5. Combined score
    # --------------------------------------------------------
    if combined_score >= 20:
        return True

    return False


# ============================================================
# BUILD ALERT REASONS
# ============================================================

def build_alert_reasons(
    local_result,
    threat_result,
    process_result=None
):
    """Build human-readable explanations for a Sentinel alert."""

    reasons = []

    # --------------------------------------------------------
    # Local DNS indicators
    # --------------------------------------------------------
    for indicator in local_result.get("indicators", []):
        if indicator == "Trusted domain / allowlisted":
            continue
        reasons.append(f"DNS: {indicator}")

    # --------------------------------------------------------
    # VirusTotal indicators
    # --------------------------------------------------------
    if threat_result and threat_result.get("success"):
        evidence = get_vt_alert_evidence(threat_result)
        malicious = evidence["malicious"]
        suspicious = evidence["suspicious"]
        total = evidence["total_engines"]

        if malicious > 0:
            reasons.append(
                "VirusTotal: "
                f"{malicious} malicious detections "
                f"out of {total} engines"
            )

        if suspicious > 0:
            reasons.append(
                "VirusTotal: "
                f"{suspicious} suspicious detections "
                f"out of {total} engines"
            )

        if evidence["alert_evidence"] and evidence["reason"]:
            reasons.append(
                "VirusTotal alert evidence: "
                f"{evidence['reason']}"
            )

    # --------------------------------------------------------
    # Process correlation context
    # --------------------------------------------------------
    # A process match adds useful context. It is not proof that
    # the process performed the DNS query.
    if process_result:
        processes = process_result.get("processes", []) or []
        seen_processes = set()

        for process in processes:
            process_name = (
                process.get("process_name")
                or process.get("name")
                or "Unknown"
            )
            pid = process.get("pid", "Unknown")
            remote_ip = process.get("remote_ip")
            remote_port = process.get("remote_port")

            key = (process_name, pid, remote_ip, remote_port)
            if key in seen_processes:
                continue
            seen_processes.add(key)

            reason = f"Process correlation: {process_name} (PID {pid})"
            if remote_ip:
                reason += f" connected to {remote_ip}"
            if remote_port:
                reason += f":{remote_port}"
            reasons.append(reason)

    return reasons


# ============================================================
# DISPLAY SENTINEL ALERT
# ============================================================

def print_dns_alert(
    local_result,
    threat_result,
    combined_score,
    process_result=None
):
    """
    Display the final Sentinel DNS alert.
    """

    domain = local_result.get(
        "domain",
        "Unknown"
    )


    risk_level = get_risk_level(
        combined_score
    )


    reasons = build_alert_reasons(
        local_result,
        threat_result,
        process_result
    )


    print()
    print()
    print("!" * 70)
    print(" 🚨 SENTINEL DNS ALERT")
    print("!" * 70)


    print(
        f"Domain: {domain}"
    )


    print()
    print(
        f"Local DNS score: "
        f"{local_result.get('score', 0)}"
    )


    vt_score = 0

    if threat_result and threat_result.get(
        "success"
    ):

        vt_score = threat_result.get(
            "sentinel_threat_score",
            0
        )


    print(
        f"VirusTotal score: "
        f"{vt_score}"
    )


    print(
        f"Combined risk score: "
        f"{combined_score}"
    )


    print(
        f"Risk level: "
        f"{risk_level}"
    )

    vt_evidence = get_vt_alert_evidence(threat_result)
    if vt_evidence.get("alert_evidence"):
        print(
            "Alert trigger: VirusTotal detection evidence"
        )

    print()
    print("Reasons:")


    if reasons:

        for reason in reasons:

            print(
                f"  - {reason}"
            )

    else:

        print(
            "  - Combined risk threshold exceeded"
        )


    # --------------------------------------------------------
    # VirusTotal details
    # --------------------------------------------------------

    if threat_result and threat_result.get(
        "success"
    ):

        malicious = threat_result.get(
            "malicious",
            0
        )

        suspicious = threat_result.get(
            "suspicious",
            0
        )

        total = threat_result.get(
            "total_engines",
            0
        )

        if total > 0:

            malicious_ratio = (
                malicious
                / total
                * 100
            )

            print()
            print(
                f"VirusTotal malicious ratio: "
                f"{malicious_ratio:.2f}%"
            )


    # --------------------------------------------------------
    # Process correlation details
    # --------------------------------------------------------

    if process_result:

        processes = process_result.get("processes", []) or []

        print()
        print("PROCESS CORRELATION")
        print("-" * 70)

        if processes:

            for process in processes[:10]:

                process_name = (
                    process.get("process_name")
                    or process.get("name")
                    or "Unknown"
                )

                print(f"Process: {process_name}")
                print(f"PID: {process.get('pid', 'Unknown')}")

                if process.get("remote_ip"):
                    print(f"Remote IP: {process.get('remote_ip')}")

                if process.get("remote_port"):
                    print(f"Remote Port: {process.get('remote_port')}")

                if process.get("status"):
                    print(f"Status: {process.get('status')}")

                if process.get("executable"):
                    print(f"Executable: {process.get('executable')}")

                print()

        else:
            print("No active process connection matched.")

        print(
            "Note: Process correlation uses domain-resolved IPs "
            "and active connections; it does not prove DNS-query ownership."
        )


    print("!" * 70)
    print()


# ============================================================
# DNS <-> PROCESS CORRELATION
# ============================================================

def analyze_domain_with_process_correlation(domain):
    """
    Correlate a domain with currently active processes.

    Flow:
        domain -> resolved IP -> active connection -> PID -> process

    IMPORTANT:
    Windows DNS cache does not identify which process performed
    the DNS lookup. A match therefore provides network/process
    context and does not prove DNS-query ownership.
    """

    domain = normalize_domain(domain)

    default_result = {
        "domain": domain,
        "correlated": False,
        "processes": [],
        "error": None,
    }

    if not domain:
        return default_result

    try:
        result = dns_process_correlator.correlate_domain_with_processes(domain)

        if not isinstance(result, dict):
            return default_result

        # The tested correlator stores matched connection records in
        # one of these common fields. Support the existing implementation
        # without changing its internal data structure.
        processes = (
            result.get("processes")
            or result.get("matches")
            or result.get("correlations")
            or []
        )

        correlated = bool(processes)

        if result.get("correlated") is True:
            correlated = True

        if result.get("matched") is True:
            correlated = True

        return {
            **result,
            "domain": domain,
            "correlated": correlated,
            "processes": processes,
            "error": None,
        }

    except Exception as error:
        # Process correlation must never stop DNS/VirusTotal monitoring.
        print(
            "[PROCESS CORRELATION] "
            f"Error for {domain}: {error}"
        )

        return {
            **default_result,
            "error": str(error),
        }


# ============================================================
# ANALYZE DOMAIN WITH THREAT INTELLIGENCE
# ============================================================

def analyze_domain_with_threat_intelligence(
    domain
):
    """
    Perform complete DNS + VirusTotal + process correlation.

    The existing DNS + VirusTotal score remains the Sentinel risk score.
    Process correlation is added as contextual evidence and is not
    automatically converted into risk points.
    """

    domain = normalize_domain(domain)

    # --------------------------------------------------------
    # 1. Local DNS analysis
    # --------------------------------------------------------

    local_result = analyze_domain(domain)

    # --------------------------------------------------------
    # 2. VirusTotal analysis
    # --------------------------------------------------------

    threat_result = threat_intelligence.lookup_domain(domain)

    threat_intel_score = 0

    if threat_result.get("success"):
        threat_intel_score = threat_result.get(
            "sentinel_threat_score",
            0
        )

    # --------------------------------------------------------
    # 3. Existing DNS + VirusTotal score
    # --------------------------------------------------------

    combined_score = calculate_combined_score(
        local_result.get("score", 0),
        threat_intel_score
    )

    # --------------------------------------------------------
    # 4. DNS -> IP -> Process correlation
    # --------------------------------------------------------

    process_result = analyze_domain_with_process_correlation(domain)

    # --------------------------------------------------------
    # 5. Existing alert decision
    # --------------------------------------------------------

    vt_evidence = get_vt_alert_evidence(threat_result)

    alert = should_generate_alert(
        local_result,
        threat_result,
        combined_score
    )

    # Store the reason separately so the dashboard/integration layer
    # can later explain why an alert was generated.
    if vt_evidence.get("alert_evidence"):
        alert_trigger = "VirusTotal detection evidence"
    elif local_result.get("typosquatting"):
        alert_trigger = "DNS typosquatting"
    elif local_result.get("impersonation"):
        alert_trigger = "DNS brand impersonation"
    elif combined_score >= 20:
        alert_trigger = "Combined DNS + threat-intelligence score"
    elif threat_result.get("success") and threat_result.get("sentinel_threat_score", 0) >= 40:
        alert_trigger = "Strong VirusTotal score"
    else:
        alert_trigger = None

    return {
        "domain": domain,
        "local": local_result,
        "threat_intelligence": threat_result,
        "vt_alert_evidence": vt_evidence,
        "combined_score": combined_score,
        "risk_level": get_risk_level(combined_score),
        "process_correlation": process_result,
        "alert": alert,
        "alert_trigger": alert_trigger,
    }


# ============================================================
# AUTOMATIC WINDOWS DNS MONITOR
# ============================================================

def monitor_dns_cache(
    interval=DNS_MONITOR_INTERVAL
):
    """
    Continuously monitor the Windows DNS cache.

    Sentinel performs two kinds of analysis:

        1. NEW DOMAIN ANALYSIS
           A domain is analyzed immediately when first seen.

        2. PERIODIC RE-ANALYSIS
           Domains that remain in the DNS cache are analyzed again
           every DNS_REANALYSIS_INTERVAL seconds.

    Why periodic re-analysis matters:

        - DNS cache entries can remain present for a long time.
        - VirusTotal results are cached to avoid unnecessary API calls.
        - When the VirusTotal cache expires, lookup_domain() can refresh it.
        - Periodic re-analysis therefore lets a long-running Sentinel
          process pick up changed threat-intelligence results.

    The existing threat_intelligence.py module remains responsible for
    its own cache TTL and VirusTotal request logic.

    Press Ctrl+C to stop.
    """

    print()
    print("=" * 70)
    print(" SENTINEL AUTOMATIC DNS MONITOR")
    print("=" * 70)

    print(
        "Monitoring Windows DNS cache..."
    )

    print(
        f"DNS cache check interval: {interval} seconds"
    )

    print(
        f"Domain re-analysis interval: "
        f"{DNS_REANALYSIS_INTERVAL} seconds"
    )

    print(
        "VirusTotal cache freshness is handled by "
        "threat_intelligence.lookup_domain()."
    )

    print(
        "Press Ctrl+C to stop."
    )

    print("=" * 70)

    # --------------------------------------------------------
    # Load persistent DNS history / baseline.
    # --------------------------------------------------------

    history = load_dns_history()

    # --------------------------------------------------------
    # Runtime state.
    # --------------------------------------------------------
    #
    # seen_this_session:
    #     prevents a domain from being treated as "new" on every
    #     five-second DNS-cache poll.
    #
    # last_analysis_time:
    #     records when each domain was last fully analyzed.
    #
    # This gives us both immediate detection and safe periodic
    # re-analysis without repeatedly hammering VirusTotal.

    seen_this_session = set()
    last_analysis_time = {}

    try:

        while True:

            current_domains = get_dns_cache_domains()
            now = time.time()

            # ------------------------------------------------
            # Process every currently cached domain.
            # ------------------------------------------------

            for domain in sorted(current_domains):

                domain = normalize_domain(domain)

                if not domain:
                    continue

                is_new = domain not in seen_this_session

                if is_new:
                    seen_this_session.add(domain)

                last_checked = last_analysis_time.get(domain)

                # Analyze immediately for a new domain.
                # Existing domains are re-analyzed only after the
                # configured refresh interval.
                should_analyze = (
                    is_new
                    or last_checked is None
                    or (now - last_checked) >= DNS_REANALYSIS_INTERVAL
                )

                if not should_analyze:
                    continue

                # ------------------------------------------------
                # Console heading.
                # ------------------------------------------------

                print()
                print("-" * 70)

                if is_new:
                    print(
                        f"[DNS] New domain detected: {domain}"
                    )
                else:
                    elapsed = int(now - last_checked)
                    print(
                        f"[DNS] Re-analyzing domain: {domain} "
                        f"(last analysis {elapsed}s ago)"
                    )

                # ------------------------------------------------
                # Update persistent DNS history.
                # ------------------------------------------------
                #
                # Every observed analysis updates the baseline. This
                # gives Sentinel a record of how often the domain has
                # appeared over time.

                update_dns_history(
                    history,
                    domain
                )

                save_dns_history(
                    history
                )

                # ------------------------------------------------
                # IMPORTANT:
                # Mark the analysis time only after starting the
                # analysis cycle. If an unexpected exception occurs,
                # the surrounding loop remains alive.
                # ------------------------------------------------

                last_analysis_time[domain] = now

                try:
                    result = analyze_domain_with_threat_intelligence(
                        domain
                    )
                except Exception as error:
                    # One broken domain must never stop the entire
                    # automatic DNS monitor.
                    print(
                        f"[DNS] Analysis error for {domain}: {error}"
                    )
                    continue

                local_result = result.get("local", {})
                threat_result = result.get(
                    "threat_intelligence",
                    {}
                ) or {}
                combined_score = result.get(
                    "combined_score",
                    0
                )
                process_result = result.get(
                    "process_correlation",
                    {}
                ) or {}

                # ------------------------------------------------
                # Local DNS result.
                # ------------------------------------------------

                print(
                    f"[DNS] Local score: "
                    f"{local_result.get('score', 0)}"
                )

                if local_result.get("trusted"):
                    print(
                        "[DNS] Domain is trusted."
                    )

                # ------------------------------------------------
                # VirusTotal result.
                # ------------------------------------------------

                if threat_result.get("success"):

                    print(
                        "[THREAT INTEL] "
                        f"VirusTotal score: "
                        f"{threat_result.get('sentinel_threat_score', 0)}"
                    )

                    print(
                        "[THREAT INTEL] "
                        f"Malicious: "
                        f"{threat_result.get('malicious', 0)}, "
                        f"Suspicious: "
                        f"{threat_result.get('suspicious', 0)}"
                    )

                    # This tells us whether lookup_domain() reused its
                    # local cache or obtained fresh VirusTotal data.
                    if threat_result.get("from_cache"):
                        print(
                            "[THREAT INTEL] Cache status: FRESH / USED"
                        )
                    else:
                        print(
                            "[THREAT INTEL] Cache status: FRESH RESULT "
                            "FROM VIRUSTOTAL"
                        )

                else:
                    print(
                        "[THREAT INTEL] VirusTotal unavailable: "
                        f"{threat_result.get('error', 'Unknown error')}"
                    )

                # ------------------------------------------------
                # Independent VirusTotal alert evidence.
                # ------------------------------------------------

                vt_evidence = get_vt_alert_evidence(
                    threat_result
                )

                if vt_evidence.get("alert_evidence"):
                    print(
                        "[THREAT INTEL] Alert evidence: "
                        f"{vt_evidence.get('reason')}"
                    )

                # ------------------------------------------------
                # DNS -> IP -> process correlation.
                # ------------------------------------------------

                processes = process_result.get(
                    "processes",
                    []
                ) or []

                if processes:

                    print(
                        "[PROCESS CORRELATION] "
                        f"Found {len(processes)} active process "
                        "connection(s)."
                    )

                    for process in processes[:5]:

                        process_name = (
                            process.get("process_name")
                            or process.get("name")
                            or "Unknown"
                        )

                        print(
                            "[PROCESS CORRELATION] "
                            f"{process_name} | "
                            f"PID {process.get('pid', 'Unknown')} | "
                            f"{process.get('remote_ip', 'Unknown')}:"
                            f"{process.get('remote_port', 'Unknown')}"
                        )

                else:
                    print(
                        "[PROCESS CORRELATION] "
                        "No active process connection matched."
                    )

                # ------------------------------------------------
                # Combined Sentinel score.
                # ------------------------------------------------

                print(
                    f"[SENTINEL] Combined score: "
                    f"{combined_score}"
                )

                print(
                    f"[SENTINEL] Risk level: "
                    f"{result.get('risk_level', 'LOW')}"
                )

                # ------------------------------------------------
                # Final alert decision.
                # ------------------------------------------------

                if result.get("alert"):

                    print_dns_alert(
                        local_result,
                        threat_result,
                        combined_score,
                        process_result
                    )

                elif local_result.get("trusted"):

                    print(
                        "[TRUSTED DOMAIN] "
                        f"{domain} is trusted; normal heuristic "
                        "noise suppressed."
                    )

                else:

                    print(
                        f"[DNS] {domain} "
                        "did not cross the alert threshold."
                    )

            # ----------------------------------------------------
            # Remove runtime entries for domains that have left
            # the Windows DNS cache.
            # ----------------------------------------------------
            #
            # This keeps the in-memory dictionaries small during
            # very long monitoring sessions.

            current_domain_set = set(current_domains)

            last_analysis_time = {
                domain: timestamp
                for domain, timestamp in last_analysis_time.items()
                if domain in current_domain_set
            }

            # ----------------------------------------------------
            # Wait before the next DNS-cache snapshot.
            # ----------------------------------------------------

            time.sleep(interval)

    except KeyboardInterrupt:

        print()
        print()
        print(
            "[DNS] Monitoring stopped."
        )

        print(
            f"[DNS] Domains observed this session: "
            f"{len(seen_this_session)}"
        )

        print(
            f"[DNS] Domains currently cached: "
            f"{len(last_analysis_time)}"
        )


# ============================================================
# TRUSTED DOMAIN MENU
# ============================================================

def manage_trusted_domains():
    """
    Add a domain to the trusted-domain allowlist.
    """

    print()
    print("=" * 60)
    print(" ADD TRUSTED DOMAIN")
    print("=" * 60)


    domain = input(
        "Enter domain to trust: "
    ).strip()


    add_trusted_domain(
        domain
    )


# ============================================================
# SHOW TRUSTED DOMAINS
# ============================================================

def show_trusted_domains():
    """
    Display all trusted domains.
    """

    trusted_domains = load_trusted_domains()


    print()
    print("=" * 60)
    print(" SENTINEL TRUSTED DOMAINS")
    print("=" * 60)


    for domain in sorted(
        trusted_domains
    ):

        print(
            f"  - {domain}"
        )


    print()
    print(
        f"Total trusted domains: "
        f"{len(trusted_domains)}"
    )

    print("=" * 60)


# ============================================================
# SHOW HISTORY
# ============================================================

def show_history():
    """
    Display DNS history / baseline.
    """

    history = load_dns_history()

    print_dns_history_summary(
        history
    )


# ============================================================
# INTERACTIVE DOMAIN ANALYZER
# ============================================================

def interactive_mode():
    """
    Analyze a domain manually.

    This mode is useful for testing individual domains.
    """

    while True:

        print()
        print("=" * 70)
        print(" SENTINEL DNS MONITOR")
        print("=" * 70)

        print(
            "1. Interactive domain analyzer"
        )

        print(
            "2. Automatic Windows DNS monitoring"
        )

        print(
            "3. View DNS history / baseline"
        )

        print(
            "4. Add trusted domain"
        )

        print(
            "5. View trusted domains"
        )

        print(
            "6. Exit"
        )

        print()


        choice = input(
            "Choose option (1/2/3/4/5/6): "
        ).strip()


        # ====================================================
        # OPTION 1
        # ====================================================

        if choice == "1":

            domain = input(
                "Enter domain to analyze: "
            ).strip()


            if not domain:

                print(
                    "[DNS] Please enter a domain."
                )

                continue


            print()
            print(
                f"[DNS] Analyzing: {domain}"
            )


            # Complete local + VirusTotal analysis.
            result = (
                analyze_domain_with_threat_intelligence(
                    domain
                )
            )


            local_result = result[
                "local"
            ]

            threat_result = result[
                "threat_intelligence"
            ]

            combined_score = result[
                "combined_score"
            ]


            # Display local analysis.
            print_analysis(
                local_result
            )


            # Display combined intelligence.
            print_combined_result(

                local_result,

                threat_result,

                combined_score
            )


            # Alert decision.
            if result["alert"]:

                print_dns_alert(

                    local_result,

                    threat_result,

                    combined_score,

                    result.get("process_correlation", {})
                )

            else:

                print()
                print(
                    "[SENTINEL] "
                    "No alert generated."
                )

                if local_result.get(
                    "trusted"
                ):

                    print(
                        "[SENTINEL] "
                        "Trusted domain heuristic suppression "
                        "is active."
                    )


        # ====================================================
        # OPTION 2
        # ====================================================

        elif choice == "2":

            monitor_dns_cache()


        # ====================================================
        # OPTION 3
        # ====================================================

        elif choice == "3":

            show_history()


        # ====================================================
        # OPTION 4
        # ====================================================

        elif choice == "4":

            manage_trusted_domains()


        # ====================================================
        # OPTION 5
        # ====================================================

        elif choice == "5":

            show_trusted_domains()


        # ====================================================
        # OPTION 6
        # ====================================================

        elif choice == "6":

            print(
                "[DNS] Exiting Sentinel DNS Monitor..."
            )

            break


        # ====================================================
        # INVALID OPTION
        # ====================================================

        else:

            print(
                "[DNS] Invalid option."
            )


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    interactive_mode()