"""Live link inspection: redirects, TLS certificate and page content.

Fetching a user-supplied URL from a server is a classic SSRF vector, so this
module is built defensively:

* Only http/https, only ports 80/443/8080/8443.
* Every hop's hostname is resolved first and EVERY resulting address must be
  public (not loopback, private, link-local, CGNAT, documentation, multicast).
* The connection is made to the already-validated IP (the original hostname is
  only sent as the Host header / TLS SNI), so a DNS answer cannot change between
  the check and the connection (DNS rebinding).
* At most 5 redirects, 250 KB of body, hard overall timeout, no cookies, and the
  page is only ever parsed as text. Nothing is executed or rendered.

Results are plain dicts; ``live_signals`` converts them into scoring signals.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID

from app.services.url_deep import BRANDS, EXEC_PATH_EXTS, SHORTENERS, split_host

ALLOWED_PORTS = {80, 443, 8080, 8443}
MAX_REDIRECTS = 5
MAX_BODY = 250_000
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/124.0 Safari/537.36 SentinelScanner")


# ──────────────────────────────────────────────────────────────────────────────
# SSRF guard
# ──────────────────────────────────────────────────────────────────────────────

def is_public_address(ip: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return bool(addr.is_global and not addr.is_multicast)


async def resolve_public(host: str, port: int, *, allow_private: bool = False) -> tuple[list[str] | None, str | None]:
    """Resolve ``host`` and return ``(addresses, problem)``; problem is None when safe."""
    try:
        ipaddress.ip_address(host)
        addrs = [host]
    except ValueError:
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return None, "domain does not resolve"
        addrs = list(dict.fromkeys(i[4][0] for i in infos))
    if not addrs:
        return None, "domain does not resolve"
    if not allow_private and not all(is_public_address(a) for a in addrs):
        return addrs, "resolves to a private or reserved address"
    # Prefer IPv4 for predictable connections.
    addrs.sort(key=lambda a: ":" in a)
    return addrs, None


# ──────────────────────────────────────────────────────────────────────────────
# TLS certificate
# ──────────────────────────────────────────────────────────────────────────────

def _cert_time(cert, attr: str) -> datetime:
    value = getattr(cert, f"{attr}_utc", None)
    if value is None:
        value = getattr(cert, attr).replace(tzinfo=timezone.utc)
    return value


def _hostname_matches(hostname: str, names: list[str]) -> bool:
    hostname = hostname.lower()
    for name in names:
        name = name.lower()
        if name == hostname:
            return True
        if name.startswith("*.") and hostname.count(".") == name.count(".") and hostname.endswith(name[1:]):
            return True
    return False


def analyze_certificate(der: bytes, hostname: str, now: datetime | None = None) -> dict:
    """Describe a certificate (given as DER bytes) relative to the host it was served for."""
    now = now or datetime.now(timezone.utc)
    cert = x509.load_der_x509_certificate(der)

    def cn(name):
        attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        return attrs[0].value if attrs else ""

    try:
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []
    subject_cn, issuer_cn = cn(cert.subject), cn(cert.issuer)
    issued, expires = _cert_time(cert, "not_valid_before"), _cert_time(cert, "not_valid_after")
    names = sans or ([subject_cn] if subject_cn else [])
    return {
        "subject": subject_cn,
        "issuer": issuer_cn or str(cert.issuer.rfc4514_string())[:80],
        "issued": issued.isoformat(),
        "expires": expires.isoformat(),
        "age_days": (now - issued).days,
        "validity_days": (expires - issued).days,
        "expired": expires < now,
        "not_yet_valid": issued > now,
        "self_signed": cert.issuer == cert.subject,
        "hostname_match": _hostname_matches(hostname, names),
        "san_count": len(sans),
        "wildcard": any(n.startswith("*.") for n in names),
        "free_ca": any(k in (issuer_cn or "").lower() for k in ("let's encrypt", "zerossl", "buypass", "e5", "e6", "r10", "r11", "r3")),
    }


def _tls_probe(ip: str, host: str, port: int, timeout: float) -> dict:
    """Fetch the certificate (unverified, for inspection) and test whether it is trusted."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            version = tls.version()
    info = analyze_certificate(der, host)
    info["tls_version"] = version
    try:
        strict = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with strict.wrap_socket(raw, server_hostname=host):
                info["trusted"] = True
    except ssl.SSLCertVerificationError as exc:
        info["trusted"] = False
        info["untrusted_reason"] = (exc.verify_message or "certificate not trusted")[:100]
    except Exception:
        info["trusted"] = None
    return info


# ──────────────────────────────────────────────────────────────────────────────
# Page analysis (text only)
# ──────────────────────────────────────────────────────────────────────────────

SUPPORT_SCAM = ("your computer is infected", "virus detected", "call microsoft", "windows defender alert",
                "call support immediately", "toll free", "your pc has been blocked", "system has been locked",
                "do not restart your computer", "trojan spyware", "technical support")
DRAINER = ("connect your wallet", "connect wallet", "walletconnect", "claim your airdrop", "claim airdrop",
           "seed phrase", "recovery phrase", "secret recovery", "validate your wallet", "sync your wallet")
SENSITIVE_ASKS = ("card number", "cvv", "cvc", "social security", "one-time password", "otp", "debit card", "pin number", "net banking")


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.headings: list[str] = []
        self._in_heading = False
        self.forms: list[dict] = []
        self.inputs: list[str] = []
        self.iframes: list[dict] = []
        self.meta_refresh: str | None = None
        self.scripts_inline: list[str] = []
        self._in_script = False
        self.script_src = 0
        self.images: list[str] = []
        self.links: list[str] = []
        self.text: list[str] = []
        self.contextmenu_blocked = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in ("h1", "h2"):
            self._in_heading = True
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": a.get("method", "get").lower(), "password": False})
        elif tag == "input":
            t = a.get("type", "text").lower()
            self.inputs.append(t)
            if t == "password" and self.forms:
                self.forms[-1]["password"] = True
        elif tag == "iframe":
            self.iframes.append({"src": a.get("src", ""), "style": a.get("style", "").lower(),
                                 "w": a.get("width", ""), "h": a.get("height", "")})
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = a.get("content", "")
        elif tag == "script":
            if a.get("src"):
                self.script_src += 1
            else:
                self._in_script = True
        elif tag == "img" and a.get("src"):
            self.images.append(a["src"])
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        if "oncontextmenu" in a and "return false" in a["oncontextmenu"].replace(" ", "").lower():
            self.contextmenu_blocked = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag in ("h1", "h2"):
            self._in_heading = False
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data
        elif self._in_script:
            if sum(len(s) for s in self.scripts_inline) < 120_000:
                self.scripts_inline.append(data)
        else:
            if self._in_heading and len(self.headings) < 6:
                self.headings.append(data.strip())
            if sum(len(s) for s in self.text) < 30_000:
                self.text.append(data)


def _host_of(url: str, base: str) -> str:
    try:
        return (urlparse(urljoin(base, url)).hostname or "").lower()
    except ValueError:
        return ""


def analyze_page(html: str, page_url: str) -> dict:
    """Extract phishing/malware-relevant facts from HTML (never executes anything)."""
    p = _PageParser()
    try:
        p.feed(html[:MAX_BODY])
    except Exception:
        pass

    page_host = (urlparse(page_url).hostname or "").lower()
    _, page_reg, _ = split_host(page_host)
    page_https = urlparse(page_url).scheme == "https"

    cross_forms, insecure_forms, ip_forms = [], [], []
    for f in p.forms:
        if not f["action"] or f["action"].startswith(("#", "javascript:")):
            continue
        target = urljoin(page_url, f["action"])
        host = (urlparse(target).hostname or "").lower()
        _, reg, _ = split_host(host)
        if host and reg != page_reg:
            cross_forms.append({"domain": reg or host, "password": f["password"]})
        if page_https and target.lower().startswith("http://"):
            insecure_forms.append({"password": f["password"]})
        try:
            ipaddress.ip_address(host)
            ip_forms.append({"password": f["password"]})
        except ValueError:
            pass

    hidden_iframes = 0
    for fr in p.iframes:
        small = fr["w"].strip() in ("0", "1") or fr["h"].strip() in ("0", "1")
        if small or "display:none" in fr["style"].replace(" ", "") or "visibility:hidden" in fr["style"].replace(" ", ""):
            hidden_iframes += 1

    script = " ".join(p.scripts_inline)
    low_script = script.lower()
    obf_markers = {
        "eval": low_script.count("eval("),
        "unescape": low_script.count("unescape("),
        "atob": low_script.count("atob("),
        "fromcharcode": low_script.count("fromcharcode"),
        "hex_escapes": len(re.findall(r"\\x[0-9a-f]{2}", low_script)),
        "document_write": low_script.count("document.write("),
    }
    strong_obf = (obf_markers["eval"] and (obf_markers["unescape"] or obf_markers["atob"] or obf_markers["fromcharcode"])) \
        or obf_markers["hex_escapes"] > 150 or (obf_markers["document_write"] and obf_markers["unescape"])

    text_blob = " ".join(p.text).lower()
    title_blob = (p.title + " " + " ".join(p.headings)).lower()
    title_tokens = set(re.split(r"[^a-z0-9]+", title_blob))
    brand_page = None
    for brand, legit in BRANDS.items():
        if page_reg in legit:
            continue
        if brand in title_tokens or (len(brand) >= 6 and brand in title_blob):
            brand_page = brand
            break

    hotlinked = None
    for src in p.images:
        h = _host_of(src, page_url)
        _, reg, _ = split_host(h) if h else ("", "", "")
        for brand, legit in BRANDS.items():
            if reg in legit and reg != page_reg and page_reg not in legit:
                hotlinked = brand
                break
        if hotlinked:
            break

    exe_links = [l for l in p.links if any(l.lower().split("?")[0].endswith(e) for e in EXEC_PATH_EXTS)][:5]

    refresh_domain = None
    if p.meta_refresh and "url=" in p.meta_refresh.lower():
        target = p.meta_refresh.lower().split("url=", 1)[1].strip(" '\"")
        refresh_domain = split_host(_host_of(target, page_url))[1] or None

    return {
        "title": p.title.strip()[:120],
        "password_inputs": sum(1 for t in p.inputs if t == "password"),
        "form_count": len(p.forms),
        "cross_domain_forms": cross_forms[:5],
        "insecure_forms": insecure_forms[:5],
        "ip_forms": ip_forms[:5],
        "hidden_iframes": hidden_iframes,
        "meta_refresh_domain": refresh_domain if refresh_domain and refresh_domain != page_reg else None,
        "obfuscated_js": bool(strong_obf),
        "obfuscation_markers": {k: v for k, v in obf_markers.items() if v},
        "brand_in_title": brand_page,
        "hotlinked_brand_assets": hotlinked,
        "support_scam": [ph for ph in SUPPORT_SCAM if ph in text_blob][:3],
        "wallet_drainer": [ph for ph in DRAINER if ph in text_blob][:3],
        "asks_sensitive": [ph for ph in SENSITIVE_ASKS if ph in text_blob][:3],
        "contextmenu_blocked": p.contextmenu_blocked,
        "exe_links": exe_links,
        "external_scripts": p.script_src,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Fetching
# ──────────────────────────────────────────────────────────────────────────────

def _netloc(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


async def inspect_live(url: str, *, timeout: float = 8.0, allow_private: bool = False) -> dict:
    """Follow redirects safely, inspect TLS and the final page. Never raises."""
    try:
        return await asyncio.wait_for(_inspect(url, allow_private), timeout=timeout)
    except asyncio.TimeoutError:
        return {"available": False, "reason": "live check timed out"}
    except Exception as exc:   # defensive: a hostile site must not break the scan
        return {"available": False, "reason": f"live check failed ({type(exc).__name__})"}


async def _inspect(url: str, allow_private: bool) -> dict:
    if "://" not in url:
        url = "http://" + url
    chain: list[dict] = []
    tls: dict | None = None
    current = url
    page: dict | None = None
    content_type = ""
    download = False
    problem: str | None = None

    async with httpx.AsyncClient(verify=False, follow_redirects=False, timeout=httpx.Timeout(5.0, connect=4.0)) as client:
        for hop in range(MAX_REDIRECTS + 1):
            parsed = urlparse(current)
            host = (parsed.hostname or "").lower()
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https") or not host:
                problem = "unsupported link type"
                break
            port = parsed.port or (443 if scheme == "https" else 80)
            if port not in ALLOWED_PORTS and not allow_private:
                problem = f"port {port} is not fetched"
                break

            addrs, why = await resolve_public(host, port, allow_private=allow_private)
            if why:
                chain.append({"url": current, "host": host, "status": None, "blocked": why})
                problem = why
                break
            ip = addrs[0]

            if scheme == "https" and tls is None:
                try:
                    tls = await asyncio.to_thread(_tls_probe, ip, host, port, 4.0)
                    tls["host"] = host
                except Exception as exc:
                    tls = {"host": host, "error": type(exc).__name__}

            target = f"{scheme}://{_netloc(ip, port)}{parsed.path or '/'}" + (f"?{parsed.query}" if parsed.query else "")
            host_header = host if port in (80, 443) else f"{host}:{port}"
            ext = {"sni_hostname": host} if scheme == "https" else {}
            try:
                async with client.stream("GET", target, headers={"Host": host_header, "User-Agent": USER_AGENT,
                                                                  "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
                                         extensions=ext) as resp:
                    status = resp.status_code
                    ctype = resp.headers.get("content-type", "").lower()
                    disposition = resp.headers.get("content-disposition", "").lower()
                    location = resp.headers.get("location")
                    chain.append({"url": current, "host": host, "status": status,
                                  "location": urljoin(current, location) if location else None})
                    if 300 <= status < 400 and location:
                        current = urljoin(current, location)
                        continue

                    content_type = ctype
                    if "attachment" in disposition or any(t in ctype for t in (
                            "octet-stream", "x-msdownload", "x-dosexec", "zip", "x-msi", "x-rar", "java-archive")):
                        download = True
                    elif status < 400 and ("html" in ctype or not ctype):
                        body = b""
                        async for chunk in resp.aiter_bytes():
                            body += chunk
                            if len(body) >= MAX_BODY:
                                break
                        page = analyze_page(body.decode(resp.encoding or "utf-8", errors="ignore"), current)
                    break
            except httpx.HTTPError as exc:
                chain.append({"url": current, "host": host, "status": None, "error": type(exc).__name__})
                problem = f"connection failed ({type(exc).__name__})"
                break
        else:
            problem = "too many redirects"

    reached = bool(chain) and chain[-1].get("status") is not None
    return {
        "available": reached or bool(tls and "error" not in tls),
        "reason": problem,
        "final_url": current,
        "chain": chain,
        "redirect_count": max(0, len([c for c in chain if c.get("location")])),
        "content_type": content_type,
        "download": download,
        "tls": tls,
        "page": page,
        "blocked": chain[-1].get("blocked") if chain and chain[-1].get("blocked") else None,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Signals
# ──────────────────────────────────────────────────────────────────────────────

def live_signals(info: dict, original_url: str) -> list[dict]:
    """Turn a live-inspection result into scoring signals."""
    out: list[dict] = []

    def add(id_, cat, pts, text):
        if not any(s["id"] == id_ for s in out):
            out.append({"id": id_, "category": cat, "points": pts, "text": text})

    if not info:
        return out

    if info.get("blocked"):
        add("live_private", "redirects", 12, "its domain points to a private or reserved address, which real websites never do")

    chain = info.get("chain") or []
    start_host = (urlparse(original_url if "://" in original_url else "http://" + original_url).hostname or "").lower()
    final_host = (urlparse(info.get("final_url", "")).hostname or "").lower()
    _, start_reg, _ = split_host(start_host)
    _, final_reg, _ = split_host(final_host)
    if info.get("redirect_count", 0) >= 3:
        add("redirect_chain", "redirects", 8, f"passes through {info['redirect_count']} redirects before the final page")
    if final_reg and start_reg and final_reg != start_reg and start_reg not in SHORTENERS:
        add("redirect_cross", "redirects", 6, f"silently redirects to a different site ({final_reg})")
    if chain and chain[0]["url"].lower().startswith("https://") and info.get("final_url", "").lower().startswith("http://"):
        add("redirect_downgrade", "redirects", 8, "redirects from a secure page to an unencrypted one")
    try:
        ipaddress.ip_address(final_host)
        add("final_ip", "redirects", 10, "ends up on a raw IP address instead of a normal website")
    except ValueError:
        pass
    if info.get("download"):
        add("auto_download", "live_page", 20, "the link serves a file download instead of a web page")

    tls = info.get("tls") or {}
    if tls and "error" not in tls:
        if tls.get("self_signed"):
            add("tls_self_signed", "tls", 15, "uses a self-signed security certificate")
        elif tls.get("trusted") is False:
            add("tls_untrusted", "tls", 10, f"its security certificate is not trusted ({tls.get('untrusted_reason', 'unknown issuer')})")
        if tls.get("expired"):
            add("tls_expired", "tls", 15, "its security certificate has expired")
        if not tls.get("hostname_match", True):
            add("tls_mismatch", "tls", 20, f"its certificate was issued for a different site ({tls.get('subject') or 'unknown'})")
        age = tls.get("age_days")
        if isinstance(age, int) and 0 <= age < 7:
            add("tls_new", "tls", 8, f"its security certificate was issued only {age} days ago")

    page = info.get("page") or {}
    if page:
        brand = page.get("brand_in_title")
        pw = page.get("password_inputs", 0)
        if brand and pw:
            add("page_brand_login", "live_page", 32,
                f"the page looks like a {brand} login but is hosted on {final_reg or final_host}")
        elif brand and (page.get("form_count") or page.get("asks_sensitive")):
            add("page_brand_form", "live_page", 15, f"the page uses the {brand} name and asks for information")
        elif pw:
            add("page_password", "live_page", 4, "the page asks for a password")
        cross = [f for f in page.get("cross_domain_forms", []) if f.get("password")]
        if cross:
            add("form_cross_pw", "live_page", 25, f"the login form sends your password to a different site ({cross[0]['domain']})")
        elif page.get("cross_domain_forms"):
            add("form_cross", "live_page", 6, f"a form on the page submits to another site ({page['cross_domain_forms'][0]['domain']})")
        if any(f.get("password") for f in page.get("insecure_forms", [])):
            add("form_insecure", "live_page", 18, "the password form submits over an unencrypted connection")
        if page.get("ip_forms"):
            add("form_ip", "live_page", 15, "a form submits data to a raw IP address")
        if page.get("hidden_iframes"):
            add("hidden_iframe", "live_page", 12, f"the page hides {page['hidden_iframes']} invisible frame(s)")
        if page.get("meta_refresh_domain"):
            add("meta_refresh", "live_page", 8, f"the page auto-redirects to {page['meta_refresh_domain']}")
        if page.get("obfuscated_js"):
            add("js_obfuscated", "live_page", 18, "the page runs heavily obfuscated JavaScript")
        if page.get("support_scam"):
            add("support_scam", "live_page", 25, "the page uses tech-support scam wording (" + page["support_scam"][0] + ")")
        if page.get("wallet_drainer"):
            add("wallet_drainer", "live_page", 25, "the page tries to get your crypto wallet or recovery phrase")
        if page.get("asks_sensitive") and (pw or page.get("form_count")):
            add("asks_sensitive", "live_page", 8, "the page asks for card, PIN or one-time-password details")
        if page.get("hotlinked_brand_assets") and not brand:
            add("hotlinked_brand", "live_page", 8, f"the page borrows {page['hotlinked_brand_assets']} logos from the real site")
        if page.get("contextmenu_blocked"):
            add("no_rightclick", "live_page", 5, "the page disables right-click to hinder inspection")
        if page.get("exe_links"):
            add("page_exe_links", "live_page", 10, "the page links to program downloads")
    return out
