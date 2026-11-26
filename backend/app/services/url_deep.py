"""Structural URL analysis: brand impersonation, lookalike characters, obfuscation.

Pure functions (no network). ``analyze_structure`` returns a list of signals and
a few facts that ``url_analysis.score_url_detailed`` folds into the final score.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlparse

import tldextract

from app.services import blocklists

_extract = tldextract.TLDExtract(suffix_list_urls=None)   # bundled list, no network

# brand token -> registered domains that genuinely belong to the brand
BRANDS: dict[str, set[str]] = {
    "google": {"google.com", "google.co.in", "google.co.uk", "gstatic.com", "googleapis.com", "youtube.com", "goog.le", "gmail.com", "googleusercontent.com"},
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "windows.com", "msn.com", "bing.com", "azure.com", "office365.com", "sharepoint.com", "xbox.com", "skype.com", "microsoft365.com"},
    "apple": {"apple.com", "icloud.com", "me.com", "itunes.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com", "aws.amazon.com", "amzn.to", "a.co"},
    "netflix": {"netflix.com", "nflxso.net", "nflximg.net"},
    "facebook": {"facebook.com", "fb.com", "fb.me", "messenger.com", "facebook.net", "fbcdn.net"},
    "instagram": {"instagram.com", "cdninstagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "linkedin": {"linkedin.com", "lnkd.in", "licdn.com"},
    "twitter": {"twitter.com", "x.com", "t.co", "twimg.com"},
    "dropbox": {"dropbox.com", "dropboxusercontent.com", "db.tt"},
    "github": {"github.com", "github.io", "githubusercontent.com", "githubassets.com"},
    "adobe": {"adobe.com", "adobelogin.com", "typekit.net"},
    "docusign": {"docusign.com", "docusign.net"},
    "telegram": {"telegram.org", "t.me", "telegram.me"},
    "binance": {"binance.com", "binance.us"},
    "coinbase": {"coinbase.com"},
    "metamask": {"metamask.io"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamstatic.com"},
    "discord": {"discord.com", "discord.gg", "discordapp.com", "discordapp.net"},
    "spotify": {"spotify.com", "scdn.co"},
    "zoom": {"zoom.us", "zoom.com"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com", "bofa.com"},
    "citibank": {"citi.com", "citibank.com", "citibankonline.com"},
    "hdfcbank": {"hdfcbank.com", "hdfc.com"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbi.bank.in"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "ups": {"ups.com"},
    "irs": {"irs.gov"},
    "ebay": {"ebay.com", "ebay.co.uk", "ebay.in"},
    "yahoo": {"yahoo.com", "yimg.com"},
}

# Very short brand names would match ordinary words, so they must be a whole token.
_SHORT_BRANDS = {b for b in BRANDS if len(b) < 6}

# Well-known sites that are not impersonation targets but are clearly legitimate.
EXTRA_TRUSTED = {
    "wikipedia.org", "wikimedia.org", "mozilla.org", "python.org", "stackoverflow.com", "npmjs.com",
    "cloudflare.com", "reddit.com", "medium.com", "nytimes.com", "bbc.co.uk", "bbc.com", "cnn.com",
    "who.int", "nih.gov", "gov.uk", "europa.eu", "w3.org", "apache.org", "kernel.org", "debian.org",
    "ubuntu.com", "mit.edu", "stanford.edu", "harvard.edu", "ox.ac.uk", "cam.ac.uk", "arxiv.org",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "lnkd.in", "bl.ink", "s.id", "v.gd", "t.ly", "shorte.st", "adf.ly",
}

# Free hosting / site builders that attackers abuse because they cost nothing and look legitimate.
ABUSED_HOSTING = {
    "000webhostapp.com", "weebly.com", "wixsite.com", "blogspot.com", "webflow.io", "web.app", "firebaseapp.com",
    "pages.dev", "netlify.app", "vercel.app", "herokuapp.com", "glitch.me", "repl.co", "onrender.com",
    "github.io", "gitbook.io", "godaddysites.com", "square.site", "sites.google.com", "myshopify.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "workers.dev", "azurewebsites.net", "r2.dev",
    "blob.core.windows.net", "s3.amazonaws.com", "storage.googleapis.com", "ipfs.io", "typedream.app",
}
DYNAMIC_DNS = {"duckdns.org", "no-ip.com", "no-ip.org", "ddns.net", "hopto.org", "zapto.org", "serveo.net",
               "dynu.com", "freedns.afraid.org", "sytes.net", "servebeer.com", "myftp.biz"}

# Tiered: heavily abused, free-registration or newly popular for phishing.
RISKY_TLDS_HIGH = {"tk", "ml", "ga", "cf", "gq", "zip", "mov", "top", "click", "loan", "work", "rest", "cam",
                   "icu", "buzz", "monster", "cyou", "sbs", "bond", "support", "country", "kim", "xin", "men"}
RISKY_TLDS_MID = {"xyz", "info", "online", "site", "club", "live", "vip", "shop", "store", "tech", "fun", "space",
                  "website", "link", "pw", "ws", "su"}

EXEC_PATH_EXTS = {".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".jar", ".apk",
                  ".hta", ".lnk", ".dll", ".iso", ".img", ".com", ".pif", ".cpl", ".reg", ".wsf"}
ARCHIVE_PATH_EXTS = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab"}
MACRO_PATH_EXTS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlsb"}

LOGIN_WORDS = ("login", "signin", "sign-in", "verify", "verification", "password", "account", "secure",
               "update", "confirm", "suspend", "banking", "wallet", "recover", "unlock")

# Characters that look like Latin letters but are not.
CONFUSABLES = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "һ": "h", "ԁ": "d", "ɡ": "g", "ԛ": "q", "ԝ": "w", "ӏ": "l",
    # Greek
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "ι": "i", "κ": "k", "ε": "e", "υ": "u",
    # misc
    "ı": "i", "ℓ": "l", "０": "0", "１": "1",
}
_ASCII_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "$": "s"})


def split_host(host: str) -> tuple[str, str, str]:
    """(subdomain, registered_domain, suffix) using the bundled public-suffix list."""
    ext = _extract(host)
    if not ext.suffix and "." in host and not re.fullmatch(r"[\d.]+|[0-9a-f:]+", host):
        # Unknown/unlisted TLD (e.g. brand-new or reserved ones): treat the last
        # label as the suffix so "login.paypal-x.test" is domain "paypal-x.test".
        parts = host.split(".")
        return ".".join(parts[:-2]), ".".join(parts[-2:]), parts[-1]
    registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else ext.domain or host
    return ext.subdomain, registered, ext.suffix


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def normalize_confusables(text: str) -> str:
    """Map lookalike Unicode letters to their Latin twin (and NFKC-normalise)."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(CONFUSABLES.get(ch, ch) for ch in text)


def _scripts(text: str) -> set[str]:
    found = set()
    for ch in text:
        if ch.isalpha():
            try:
                found.add(unicodedata.name(ch).split()[0])
            except ValueError:
                pass
    return found


def _decode_idna(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except Exception:
        return host


def _brand_in_tokens(brand: str, tokens: list[str]) -> bool:
    if brand in _SHORT_BRANDS:
        return brand in tokens
    return any(brand in t for t in tokens)


def _shannon(text: str) -> float:
    if not text:
        return 0.0
    c = Counter(text)
    n = len(text)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def is_trusted_apex(registered_domain: str) -> bool:
    if registered_domain in EXTRA_TRUSTED:
        return True
    return any(registered_domain in legit for legit in BRANDS.values())


def _is_obfuscated_ip(host: str) -> str | None:
    """Detect decimal / hex / octal IPv4 encodings that browsers still accept."""
    if re.fullmatch(r"\d{8,10}", host) and int(host) <= 0xFFFFFFFF:
        return "decimal"
    if re.fullmatch(r"0x[0-9a-f]{6,8}", host):
        return "hexadecimal"
    parts = host.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-f]+|0[0-7]+|\d+)", p) for p in parts):
        if any(p.startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts):
            return "octal/hex"
    return None


def analyze_structure(url: str) -> dict:
    """Return ``{"signals": [...], "trusted_apex": bool, "facts": {...}, "force_min": ...}``.

    Each signal is ``{id, category, points, text}``; the scorer adds them to its
    ledger. Nothing here touches the network.
    """
    signals: list[dict] = []

    def add(id_, category, points, text):
        if not any(s["id"] == id_ for s in signals):
            signals.append({"id": id_, "category": category, "points": points, "text": text})

    raw = (url or "").strip()
    out = {"signals": signals, "trusted_apex": False, "facts": {}, "force_min": None}
    if not raw:
        return out

    lower = raw.lower()
    for scheme in ("javascript:", "vbscript:", "data:text/html", "data:application"):
        if lower.startswith(scheme):
            add("danger_scheme", "structure", 60, f"link runs code directly ({scheme.rstrip(':')}) instead of opening a website")
            return out

    if "://" not in raw:
        raw = "http://" + raw
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return out

    path = unquote(parsed.path or "")
    query = unquote(parsed.query or "")
    subdomain, registered, suffix = split_host(host)
    unicode_host = _decode_idna(host)
    reg_label = registered.split(".")[0] if registered else ""
    out["facts"] = {"host": host, "registered_domain": registered, "suffix": suffix,
                    "subdomain": subdomain, "unicode_host": unicode_host}

    trusted = is_trusted_apex(registered)

    # ── local blocklist ────────────────────────────────────────────────
    hit = blocklists.lookup_domain(host)
    if hit:
        add("blocklist", "reputation", 100, f"domain is on your local blocklist ({hit['label']})")
        out["force_min"] = (100.0, f"domain is on your local blocklist ({hit['label']})")

    # ── credential decoy: http://paypal.com@evil.xyz/ ──────────────────
    if parsed.username is not None:
        decoy = "." in (parsed.username or "")
        add("userinfo", "structure", 35 if decoy else 22,
            "the part before '@' is a decoy; the real destination is " + host)

    # ── obfuscated IP addresses ────────────────────────────────────────
    obf = _is_obfuscated_ip(host)
    if obf:
        add("obf_ip", "structure", 25, f"hides its IP address using {obf} notation")

    # ── brand impersonation ────────────────────────────────────────────
    host_tokens = _tokens(host.replace(registered, "")) if registered else _tokens(host)
    domain_tokens = _tokens(reg_label)
    path_tokens = _tokens(path)
    folded_host = normalize_confusables(unicode_host)
    folded_tokens = _tokens(folded_host.replace(normalize_confusables(registered), "")) if registered else []
    folded_domain_tokens = _tokens(normalize_confusables(reg_label))
    ascii_folded_domain = _tokens(normalize_confusables(reg_label).translate(_ASCII_CONFUSABLES))

    impersonated: str | None = None
    for brand, legit in BRANDS.items():
        if registered in legit or trusted and registered.endswith(tuple(legit)):
            continue
        in_sub = _brand_in_tokens(brand, host_tokens)
        in_dom = _brand_in_tokens(brand, domain_tokens)
        if in_sub or in_dom:
            where = "the website name" if in_dom else "a subdomain"
            add("brand_in_url", "brand", 32,
                f"uses the name '{brand}' in {where}, but the site is {registered or host}, not the real {brand}")
            impersonated = brand
            break
        # Lookalike letters: Unicode confusables, then 0/1/3/5 -> o/l/e/s
        if (_brand_in_tokens(brand, folded_tokens) or _brand_in_tokens(brand, folded_domain_tokens)) and unicode_host != folded_host:
            add("homoglyph_brand", "brand", 38, f"uses lookalike characters to imitate '{brand}'")
            impersonated = brand
            break
        if _brand_in_tokens(brand, ascii_folded_domain) and not _brand_in_tokens(brand, domain_tokens):
            add("digit_swap_brand", "brand", 32,
                f"swaps letters for look-alike digits to imitate '{brand}' ({reg_label})")
            impersonated = brand
            break
    if not impersonated:
        for brand, legit in BRANDS.items():
            if registered not in legit and _brand_in_tokens(brand, path_tokens) and not trusted:
                if any(w in lower for w in LOGIN_WORDS):
                    add("brand_in_path", "brand", 12, f"mentions '{brand}' in the address path of an unrelated site")
                    impersonated = brand
                    break
    out["facts"]["impersonates"] = impersonated

    # ── IDN / mixed alphabets ──────────────────────────────────────────
    if any(ord(ch) > 127 for ch in unicode_host):
        scripts = _scripts(unicode_host)
        latin_mixed = "LATIN" in scripts and len(scripts - {"LATIN", "DIGIT"}) >= 1
        if latin_mixed or len(scripts) >= 2:
            add("mixed_script", "brand", 35, "domain mixes alphabets (e.g. Latin with Cyrillic), a classic lookalike trick")
        else:
            add("idn", "structure", 8, "domain uses non-English characters (internationalised domain name)")
    elif "xn--" in host:
        add("punycode", "structure", 8, "domain is encoded as punycode")

    # ── shorteners / abused hosting / dynamic DNS ──────────────────────
    if registered in SHORTENERS or host in SHORTENERS:
        add("shortener", "structure", 8, "uses a link shortener that hides the real destination")
    if any(host == d or host.endswith("." + d) for d in DYNAMIC_DNS):
        add("dyndns", "structure", 12, "is hosted on a dynamic-DNS name (free, throwaway, often used for malware)")
    elif any(host.endswith("." + d) or host == d for d in ABUSED_HOSTING) and not trusted:
        if not (registered == "github.io" and subdomain == ""):
            add("abused_host", "structure", 8, "is hosted on a free site builder frequently abused for phishing")

    # ── TLD risk ───────────────────────────────────────────────────────
    tld = suffix.rsplit(".", 1)[-1] if suffix else ""
    if tld in RISKY_TLDS_HIGH:
        add("tld_high", "structure", 10, f"uses the .{tld} extension, heavily abused for phishing and malware")
    elif tld in RISKY_TLDS_MID:
        add("tld_mid", "structure", 5, f"uses the .{tld} extension, often used for throwaway sites")

    # ── port ───────────────────────────────────────────────────────────
    port = None
    try:
        port = parsed.port
    except ValueError:
        pass
    if port and port not in (80, 443, 8080, 8443):
        add("odd_port", "structure", 8, f"connects on an unusual port ({port})")

    # ── downloadable payloads ──────────────────────────────────────────
    ext = ("." + path.rsplit(".", 1)[-1].lower()) if "." in path.rsplit("/", 1)[-1] else ""
    if ext in EXEC_PATH_EXTS:
        add("exec_download", "structure", 18, f"the link downloads a program or script ({ext})")
    elif ext in MACRO_PATH_EXTS:
        add("macro_download", "structure", 12, f"the link downloads a macro-enabled document ({ext})")
    elif ext in ARCHIVE_PATH_EXTS:
        add("archive_download", "structure", 6, f"the link downloads an archive ({ext})")

    # ── randomness (DGA-like names) ────────────────────────────────────
    label = reg_label
    if len(label) >= 10 and not is_trusted_apex(registered) and not obf and not re.fullmatch(r"[\d.]+", host):
        # Measured on 5,000 real phishing + 5,000 legitimate URLs: a plain Shannon
        # entropy cut-off flagged ordinary long names ("southbankmosaics") as often
        # as phishing (48% precision), so it was dropped. Digit-heavy names and long
        # consonant runs are what actually separate random names from words.
        digits = sum(c.isdigit() for c in label) / len(label)
        consonant_run = max((len(m.group()) for m in re.finditer(r"[bcdfghjklmnpqrstvwxz]{5,}", label)), default=0)
        if digits > 0.3 or consonant_run >= 6:
            add("dga_like", "structure", 10, f"domain name looks randomly generated ({label})")

    # ── encoding games / redirects ─────────────────────────────────────
    if raw.count("%") >= 8 or "%25" in raw:
        add("heavy_encoding", "structure", 8, "address is heavily percent-encoded to hide its contents")
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        if key.lower() in ("url", "redirect", "redirect_uri", "next", "return", "returnurl", "goto", "dest", "target", "link") \
                and re.match(r"https?://", value, re.I):
            add("open_redirect", "structure", 10, f"passes another address in '{key}' (open-redirect abuse)")
            break
    if unicode_host.count("-") >= 3:   # decoded form, so punycode's "xn--" does not count
        add("many_hyphens", "structure", 6, "domain name is stuffed with hyphens")
    if len(subdomain.split(".")) >= 4 if subdomain else False:
        add("deep_subdomains", "structure", 6, "has an unusually deep chain of subdomains")
    if len(raw) > 200:
        add("very_long", "structure", 5, "address is unusually long")

    # ── credentials over plain HTTP ────────────────────────────────────
    if parsed.scheme == "http" and sum(w in (host + path).lower() for w in LOGIN_WORDS) >= 1 and not trusted:
        add("http_login", "structure", 8, "asks for account details over an unencrypted (http) connection")

    out["trusted_apex"] = trusted and parsed.username is None and not impersonated
    return out
