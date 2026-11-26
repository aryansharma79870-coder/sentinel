import hashlib
import math
import os
import re
from collections import Counter

import httpx
import pefile
# pyrefly: ignore [missing-import]
import yara

from app.core.config import settings
from app.services import authenticode, blocklists, file_deep
from app.services.scoring import Ledger


# ============================================================
# 1. SHA-256 HASH
# ============================================================

def sha256_of_file(file_bytes: bytes) -> str:
    """
    Calculate the SHA-256 hash of the uploaded file.

    Why?
    ----
    A SHA-256 hash is like a unique fingerprint for a file.

    We can use this fingerprint to:
    - identify the file
    - compare it with known malware databases
    - query VirusTotal without uploading the file itself
    """

    return hashlib.sha256(file_bytes).hexdigest()


# ============================================================
# 2. SHANNON ENTROPY
# ============================================================

def shannon_entropy(file_bytes: bytes) -> float:
    """
    Calculate Shannon entropy.

    Entropy measures how random the bytes in a file are.

    Approximate interpretation:

        Low entropy
            ↓
        normal/repetitive data

        High entropy
            ↓
        compressed/encrypted/packed/obfuscated data

    IMPORTANT:
    High entropy does NOT automatically mean malware.
    Legitimate compressed/encrypted files can also have high entropy.
    """

    if not file_bytes:
        return 0.0

    counts = Counter(file_bytes)
    length = len(file_bytes)

    entropy = 0.0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return round(entropy, 3)


# ============================================================
# 3. FILE SIGNATURE / MAGIC BYTE DETECTION
# ============================================================

FILE_SIGNATURES = {
    b"MZ": "Windows PE executable",
    b"\x7fELF": "Linux ELF executable",
    b"%PDF": "PDF document",
    b"PK\x03\x04": "ZIP archive",
    b"\x89PNG\r\n\x1a\n": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"GIF87a": "GIF image",
    b"GIF89a": "GIF image",
}


def detect_file_signature(file_bytes: bytes) -> dict:
    """
    Detect the real file type from its magic bytes.

    File extensions can be renamed easily.

    Example:

        malware.exe → malware.jpg

    The filename says JPG, but the bytes may still start with
    'MZ', which indicates a Windows PE executable.

    Therefore we inspect the actual file contents.
    """

    for signature, file_type in FILE_SIGNATURES.items():

        if file_bytes.startswith(signature):

            return {
                "detected": True,
                "type": file_type,
                "signature": signature.hex(),
            }

    return {
        "detected": False,
        "type": "Unknown",
        "signature": None,
    }


# ============================================================
# 4. EXTENSION MISMATCH DETECTION
# ============================================================

EXPECTED_EXTENSIONS = {
    "Windows PE executable": [".exe", ".dll", ".sys", ".scr"],
    "Linux ELF executable": [".elf", ""],
    "PDF document": [".pdf"],
    "ZIP archive": [".zip", ".jar", ".apk"],
    "PNG image": [".png"],
    "JPEG image": [".jpg", ".jpeg"],
    "GIF image": [".gif"],
}


def check_extension_mismatch(
    filename: str | None,
    detected_type: str,
) -> dict:
    """
    Compare the filename extension with the actual file signature.

    Example:

        filename = invoice.jpg
        actual bytes = Windows PE

    Result:

        mismatch = True

    This is a useful indicator because attackers sometimes disguise
    executable files using innocent-looking extensions.
    """

    filename = filename or "unknown_file"

    extension = os.path.splitext(filename)[1].lower()

    expected = EXPECTED_EXTENSIONS.get(detected_type)

    # If we don't know what extensions belong to the file type,
    # we cannot determine a mismatch.
    if expected is None:

        return {
            "mismatch": False,
            "extension": extension,
            "expected_extensions": [],
        }

    mismatch = extension not in expected

    return {
        "mismatch": mismatch,
        "extension": extension,
        "expected_extensions": expected,
    }


# ============================================================
# 5. STRING EXTRACTION
# ============================================================

def extract_strings(
    file_bytes: bytes,
    minimum_length: int = 5,
) -> list[str]:
    """
    Extract readable ASCII strings from a binary file.

    Malware often contains useful strings such as:

        powershell
        cmd.exe
        http://
        AppData
        CreateRemoteThread

    Strings alone do NOT prove malware.
    They are simply indicators used by the risk engine.
    """

    pattern = rb"[\x20-\x7E]{%d,}" % minimum_length

    matches = re.findall(pattern, file_bytes)

    return [
        match.decode("ascii", errors="ignore")
        for match in matches
    ]


# ============================================================
# 6. SUSPICIOUS STRING DETECTION
# ============================================================

SUSPICIOUS_STRING_PATTERNS = {
    "PowerShell": [
        r"powershell",
        r"encodedcommand",
        # "-enc" / "-e" as a standalone flag, not "-encrypt" or "-encoding".
        r"(?:^|\s)-enc?(?:\s|$)",
    ],

    "Command execution": [
        r"cmd\.exe",
        r"wscript\.exe",
        r"cscript\.exe",
        r"mshta\.exe",
    ],

    "Windows execution utilities": [
        r"rundll32\.exe",
        r"regsvr32\.exe",
    ],

    "Persistence": [
        r"currentversion\\run",
        # The Startup folder path, not the word "startup" in prose.
        r"\\start menu\\programs\\startup",
        r"\\startup\\",
    ],

    "Suspicious location": [
        r"\\appdata\\",
        r"\\temp\\",
    ],
}


def find_suspicious_strings(strings: list[str]) -> list[dict]:
    """
    Search extracted strings for known suspicious indicators.

    Returns a list of findings.

    Example:

        [
            {
                "category": "PowerShell",
                "match": "powershell"
            }
        ]
    """

    findings = []

    for string_value in strings:

        lower_string = string_value.lower()

        for category, patterns in SUSPICIOUS_STRING_PATTERNS.items():

            for pattern in patterns:

                if re.search(pattern, lower_string):

                    findings.append({
                        "category": category,
                        "match": string_value[:200],
                    })

                    # Avoid reporting the same string repeatedly
                    break

    return findings

# ============================================================
# 7. YARA SCANNING
# ============================================================

_YARA_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "yara_rules", "sentinel_rules.yar"
)
_yara_cache: dict = {"mtime": None, "rules": None}


def _compiled_rules():
    """Compile the rule file once and recompile only if it changes."""
    mtime = os.path.getmtime(_YARA_PATH)
    if _yara_cache["rules"] is None or _yara_cache["mtime"] != mtime:
        _yara_cache["rules"] = yara.compile(filepath=_YARA_PATH)
        _yara_cache["mtime"] = mtime
    return _yara_cache["rules"]


def scan_with_yara(file_bytes: bytes) -> dict:
    """
    Scan the uploaded file's bytes with the Sentinel YARA rules.

    Returns the matching rule names plus each rule's severity (1-5), category
    and description, which the risk score uses. A missing rules file or a YARA
    error is reported as "unavailable" and never crashes the scan. The file is
    never executed.
    """
    if not os.path.isfile(_YARA_PATH):
        return {
            "available": False,
            "matches": [],
            "details": [],
            "reason": f"YARA rules file not found: {_YARA_PATH}",
        }

    try:
        matches = _compiled_rules().match(data=file_bytes, timeout=20)
    except Exception as exc:
        return {
            "available": False,
            "matches": [],
            "details": [],
            "reason": f"YARA error: {exc}",
        }

    details = []
    for match in matches:
        meta = match.meta or {}
        details.append({
            "rule": match.rule,
            "severity": int(meta.get("severity", 2)),
            "category": meta.get("category", "generic"),
            "description": meta.get("description", match.rule),
        })

    return {
        "available": True,
        "matches": [m.rule for m in matches],
        "details": details,
    }


# ============================================================
# 8. PE FILE ANALYSIS
# ============================================================

SUSPICIOUS_PE_IMPORTS = {
    "VirtualAlloc",
    "VirtualProtect",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "WinExec",
    "ShellExecuteA",
    "ShellExecuteW",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
}


def analyze_pe(file_bytes: bytes) -> dict:
    """
    Analyze Windows PE files.

    PE = Portable Executable.

    Common PE files:
        .exe
        .dll
        .sys

    We inspect:
        - whether the file is PE
        - sections
        - imported DLLs
        - imported Windows APIs
        - suspicious imports

    This is static analysis only.
    The executable is NOT executed.
    """

    try:

        pe = pefile.PE(data=file_bytes, fast_load=False)

    except pefile.PEFormatError:

        return {
            "is_pe": False,
            "sections": [],
            "imports": [],
            "suspicious_imports": [],
        }

    sections = []

    for section in pe.sections:

        try:
            name = section.Name.decode(
                errors="ignore"
            ).rstrip("\x00")
        except Exception:
            name = "unknown"

        sections.append({
            "name": name,
            "virtual_size": section.Misc_VirtualSize,
            "raw_size": section.SizeOfRawData,
            "entropy": round(section.get_entropy(), 3),
        })

    imports = []
    suspicious_imports = []

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):

        for entry in pe.DIRECTORY_ENTRY_IMPORT:

            dll_name = entry.dll.decode(
                errors="ignore"
            )

            for imported in entry.imports:

                if imported.name:

                    function_name = imported.name.decode(
                        errors="ignore"
                    )

                    imports.append({
                        "dll": dll_name,
                        "function": function_name,
                    })

                    if function_name in SUSPICIOUS_PE_IMPORTS:

                        suspicious_imports.append({
                            "dll": dll_name,
                            "function": function_name,
                        })

    return {
        "is_pe": True,
        "machine": hex(pe.FILE_HEADER.Machine),
        "sections": sections,
        "imports": imports,
        "suspicious_imports": suspicious_imports,
    }


# ============================================================
# 9. ADVANCED FILE ANALYSIS
# ============================================================

def advanced_file_analysis(
    filename: str | None,
    file_bytes: bytes,
) -> dict:
    """
    Run every static-analysis technique and return the raw findings.

    Nothing here scores the file; ``score_file_risk`` does that. Each analyzer
    is isolated so one failure (a corrupt PE, a malformed ZIP) never aborts the
    scan: the failing analyzer is simply reported as not run.
    """

    ident = file_deep.identify_file(file_bytes, filename)
    ftype = ident["type"]
    family = ident["family"]

    # Back-compatible shapes consumed by older code and stored evidence.
    signature = {
        "detected": ftype != "Unknown",
        "type": ftype,
        "family": family,
        "signature": file_bytes[:8].hex() if ftype != "Unknown" else None,
    }
    extension_check = {
        "mismatch": ident["mismatch"],
        "extension": file_deep.analyze_filename(filename)["extension"],
        "expected_extensions": ident["expected_extensions"],
    }

    strings = extract_strings(file_bytes)
    wide_strings = file_deep.extract_wide_strings(file_bytes)
    all_strings = strings + wide_strings
    suspicious_strings = find_suspicious_strings(all_strings)

    ran: dict[str, bool] = {}

    def run(name, fn, default):
        try:
            value = fn()
            ran[name] = True
            return value
        except Exception:
            ran[name] = False
            return default

    hashes = file_deep.compute_hashes(file_bytes)
    filename_analysis = file_deep.analyze_filename(filename)
    yara_result = scan_with_yara(file_bytes)
    ran["yara"] = bool(yara_result.get("available"))

    pe_basic = analyze_pe(file_bytes)
    pe_deep = run("pe", lambda: file_deep.analyze_pe_deep(file_bytes, filename), {"is_pe": False}) \
        if ftype in ("Windows PE executable", "DOS/MZ executable") or file_bytes[:2] == b"MZ" \
        else {"is_pe": False}
    if not (ftype in ("Windows PE executable", "DOS/MZ executable") or file_bytes[:2] == b"MZ"):
        ran["pe"] = False

    script_text = ""
    if family in ("script", "text") or ftype in ("HTML document",):
        script_text = file_deep._decode_text(file_bytes[:2_000_000])
    script_result = run("script", lambda: file_deep.analyze_script(script_text), {"categories": {}}) \
        if script_text else {"categories": {}, "indicators": [], "decoded": [], "max_line": 0}
    if not script_text:
        ran["script"] = False

    archive_result = run("archive", lambda: file_deep.analyze_archive(file_bytes), {"inspected": False}) \
        if file_bytes.startswith(b"PK") else {"inspected": False}
    if not file_bytes.startswith(b"PK"):
        ran["archive"] = False

    office_result = run("office", lambda: file_deep.analyze_office(file_bytes, ftype), {"applicable": False})
    pdf_result = run("pdf", lambda: file_deep.analyze_pdf(file_bytes), {"applicable": False})
    ran["office"] = ran.get("office", False) and bool(office_result.get("applicable"))
    ran["pdf"] = ran.get("pdf", False) and bool(pdf_result.get("applicable"))

    iocs = run("iocs", lambda: file_deep.extract_iocs(all_strings), {})
    embedded = run("embedded_pe", lambda: file_deep.find_embedded_pe(file_bytes), [])
    # An executable naturally contains its own header; only count extra images
    # inside non-executable containers, or more than one inside an executable.
    if family == "executable":
        embedded = embedded[1:]

    # Ask Windows whether the executable's digital signature is valid (covers
    # embedded and catalog signatures). Only meaningful for real PE files.
    authenticode_result = {"available": False, "reason": "not a PE file"}
    if pe_deep.get("is_pe"):
        authenticode_result = authenticode.verify(file_bytes, is_dll=bool(pe_deep.get("is_dll")))
    ran["signature"] = bool(authenticode_result.get("available"))

    local_intel = blocklists.lookup_hash(hashes["sha256"], hashes["sha1"], hashes["md5"])
    eicar = file_deep.EICAR in file_bytes[:4096]

    return {
        "file_signature": signature,
        "extension_check": extension_check,
        "hashes": hashes,
        "filename_analysis": filename_analysis,
        "string_analysis": {
            "total_strings": len(all_strings),
            "wide_strings": len(wide_strings),
            "suspicious_strings": suspicious_strings,
        },
        "yara": yara_result,
        "pe_analysis": {**pe_basic, "deep": pe_deep},
        "script_analysis": script_result,
        "archive_analysis": archive_result,
        "office_analysis": office_result,
        "pdf_analysis": pdf_result,
        "iocs": iocs,
        "authenticode": authenticode_result,
        "embedded_pe_offsets": embedded[:5],
        "local_intel": local_intel,
        "eicar": eicar,
        "compressed_by_design": ident["compressed_by_design"],
        "ran": ran,
    }


# ============================================================
# 10. VIRUSTOTAL HASH LOOKUP
# ============================================================

async def check_virustotal_hash(file_hash: str) -> dict:
    """
    Look up a SHA-256 hash in VirusTotal.

    We only submit the hash.

    We are NOT uploading the user's file here.
    """

    if not settings.VIRUSTOTAL_API_KEY:

        return {
            "available": False,
            "reason": "no api key configured",
        }

    url = (
        "https://www.virustotal.com/api/v3/files/"
        f"{file_hash}"
    )

    headers = {
        "x-apikey": settings.VIRUSTOTAL_API_KEY
    }

    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(
                url,
                headers=headers,
            )
    except httpx.HTTPError:
        # Reputation is an optional signal; a network failure must not
        # abort the whole file scan.
        return {
            "available": False,
            "reason": "virustotal request failed",
        }

    if resp.status_code == 404:

        return {
            "available": True,
            "known": False,
            "malicious_count": 0,
            "total_engines": 0,
        }

    if resp.status_code != 200:

        return {
            "available": False,
            "reason": f"vt error {resp.status_code}",
        }

    data = resp.json()

    stats = data["data"]["attributes"]["last_analysis_stats"]

    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    total = sum(stats.values())

    return {
        "available": True,
        "known": True,
        "malicious_count": malicious + suspicious,
        "total_engines": total,
    }


# ============================================================
# 11. RISK SCORING
# ============================================================

_FILE_CAPS = {
    "reputation": 90, "local_intel": 100, "structure": 50, "rules": 40, "strings": 15,
    "script": 60, "document": 55, "executable": 70, "indicators": 25, "entropy": 15, "embedded": 30,
}

_SCRIPT_POINTS = {
    "download": 14, "execution": 8, "obfuscation": 14, "evasion": 14,
    "persistence": 10, "credential_theft": 28, "ransomware": 30,
}
_SCRIPT_TEXT = {
    "download": "downloads content from the internet",
    "execution": "runs code or launches programs dynamically",
    "obfuscation": "hides its real content with encoding or string tricks",
    "evasion": "tries to evade or disable security controls",
    "persistence": "sets itself up to run again after a reboot",
    "credential_theft": "steals or dumps passwords and credentials",
    "ransomware": "contains ransomware behaviour (backup deletion or mass encryption)",
}


def iocs_ransom(adv: dict) -> bool:
    """True when extracted strings contain a wallet plus ransom wording."""
    iocs = adv.get("iocs", {}) or {}
    return bool(iocs.get("wallets") and iocs.get("ransom_words"))


def score_file_risk_detailed(
    entropy: float,
    vt_result: dict,
    advanced_result: dict | None = None,
) -> dict:
    """
    Combine every file-analysis signal into a 0-100 score with a full breakdown.

    Returns ``{score, level, reasoning, signals, categories}``. Weights are
    Sentinel project rules, NOT universal standards. Categories are capped so
    a single noisy detector cannot decide the verdict alone, and hard evidence
    (a known-bad hash, the EICAR test string) sets a minimum score.
    """
    adv = advanced_result or {}
    led = Ledger(caps=dict(_FILE_CAPS))
    vt_result = vt_result or {}

    # ── Known-bad / reputation ────────────────────────────────────────
    intel = adv.get("local_intel")
    if intel:
        led.add("local_hash", "local_intel", 100,
                f"file hash is on your local threat list ({intel['label']})")
        led.force_min(100.0, f"file hash is on your local threat list ({intel['label']})")
    if adv.get("eicar"):
        led.add("eicar", "local_intel", 100, "contains the EICAR antivirus test string")
        led.force_min(100.0, "contains the EICAR antivirus test string")

    if vt_result.get("known") and vt_result.get("malicious_count", 0) > 0:
        ratio = vt_result["malicious_count"] / max(vt_result.get("total_engines", 0), 1)
        led.add("virustotal", "reputation", ratio * 90,
                f"{vt_result['malicious_count']}/{vt_result.get('total_engines', 0)} "
                "VirusTotal engines flagged this file")

    # ── Entropy (skipped for formats that are compressed by design) ───
    if not adv.get("compressed_by_design"):
        if entropy > 7.5:
            led.add("entropy_high", "entropy", 15,
                    f"high file entropy ({entropy}/8.0) suggests packing or obfuscation")
        elif entropy > 6.5:
            led.add("entropy_mid", "entropy", 7, f"moderate file entropy ({entropy}/8.0)")

    # ── Structure: names, types, archives ─────────────────────────────
    fname = adv.get("filename_analysis", {})
    if adv.get("extension_check", {}).get("mismatch"):
        actual = adv.get("file_signature", {}).get("type", "another type")
        led.add("ext_mismatch", "structure", 20,
                f"file extension does not match detected file type ({actual})")
    if fname.get("double_extension"):
        led.add("double_ext", "structure", 30, "uses a double extension to pass as a document (e.g. .pdf.exe)")
    if fname.get("rtlo"):
        led.add("rtlo", "structure", 35, "filename uses a right-to-left override character to fake its extension")
    if fname.get("padded_name"):
        led.add("padded_name", "structure", 15, "filename is padded with spaces to hide its real extension")
    if fname.get("macro_extension"):
        led.info("macro_ext", "structure", "document type can carry macros")

    arc = adv.get("archive_analysis", {})
    if arc.get("encrypted"):
        led.add("arc_encrypted", "structure", 15, "archive is password-protected, which prevents scanning its contents")
    if arc.get("executables"):
        led.add("arc_exec", "structure", 18, f"archive contains programs or scripts ({', '.join(arc['executables'][:3])})")
    if arc.get("double_extension"):
        led.add("arc_double", "structure", 25, f"archive contains disguised files ({', '.join(arc['double_extension'][:3])})")
    if arc.get("path_traversal"):
        led.add("arc_traversal", "structure", 25, "archive tries to write files outside its folder (zip-slip)")
    if arc.get("bomb"):
        led.add("arc_bomb", "structure", 20, "archive expands to an extreme size (decompression bomb)")
    if arc.get("inspected") and not (arc.get("executables") or arc.get("double_extension") or arc.get("encrypted")):
        led.info("arc_ok", "structure", f"archive inspected: {arc.get('entries', 0)} entries, no programs inside")

    # ── Rules ─────────────────────────────────────────────────────────
    yara_info = adv.get("yara", {})
    details = yara_info.get("details") or [
        {"rule": r, "severity": 2, "description": r} for r in yara_info.get("matches", [])
    ]
    for d in details:
        sev = int(d.get("severity", 2))
        led.add(f"yara_{d['rule']}", "rules", sev * 7,
                f"matches rule {d['rule']}: {d.get('description', '')}".rstrip(": "))

    # ── Strings ───────────────────────────────────────────────────────
    # Words like "cmd.exe" or "powershell" are ordinary text inside thousands of
    # legitimate programs (cmd.exe itself contains "cmd.exe"), so in executables
    # they are context only. In text files they count a little.
    sus = adv.get("string_analysis", {}).get("suspicious_strings", [])
    if sus:
        categories = sorted({f["category"] for f in sus})
        text = "suspicious strings detected: " + ", ".join(categories)
        if adv.get("file_signature", {}).get("family") == "executable":
            led.info("strings", "strings", text)
        else:
            led.add("strings", "strings", min(len(sus) * 2, 8), text)

    # ── Scripts ───────────────────────────────────────────────────────
    # Only STRONG patterns (specific to malicious tooling) add risk. Generic
    # language features (eval, atob, XMLHttpRequest) are in every web bundle.
    script = adv.get("script_analysis", {})
    strong = script.get("strong", {})
    weak_only = [c for c in script.get("categories", {}) if c not in strong]
    for cat, labels in strong.items():
        led.add(f"script_{cat}", "script", _SCRIPT_POINTS.get(cat, 8),
                f"script {_SCRIPT_TEXT.get(cat, cat)} ({', '.join(labels[:2])})")
    if "download" in strong and "execution" in strong:
        led.add("script_cradle", "script", 15, "script downloads and then runs code (classic malware loader)")
    if len(strong) >= 3:
        led.add("script_multi", "script", 8, "script combines several attack behaviours")
    if script.get("decoded") and strong:
        led.add("script_b64", "script", 10, "script hides a command inside base64 (decoded and inspected)")
    if len(weak_only) >= 3 and script.get("max_line", 0) > 8000:
        led.add("script_minified_weak", "script", 6,
                "script is heavily minified and uses several generic obfuscation helpers")
    elif weak_only:
        led.info("script_weak", "script",
                 "script uses generic helpers also common in normal code: " + ", ".join(weak_only))

    # ── Documents ─────────────────────────────────────────────────────
    off = adv.get("office_analysis", {})
    if off.get("applicable"):
        if off.get("has_macros"):
            led.add("macro", "document", 15, "document contains VBA macros")
            if off.get("auto_exec"):
                led.add("macro_auto", "document", 20,
                        f"macros run automatically when opened ({', '.join(off['auto_exec'][:2])})")
            if off.get("suspicious_vba"):
                led.add("macro_shell", "document", 20,
                        f"macros use risky functions ({', '.join(off['suspicious_vba'][:3])})")
        if off.get("external_links"):
            led.add("remote_template", "document", 25, "document loads content from a remote server (template injection)")
        if off.get("dde"):
            led.add("dde", "document", 25, "document uses DDE to launch commands")
        if off.get("embedded_objects"):
            led.add("ole_embedded", "document", 10, "document embeds objects or files")
        if off.get("activex"):
            led.add("activex", "document", 10, "document contains ActiveX controls")

    pdf = adv.get("pdf_analysis", {})
    if pdf.get("applicable"):
        tokens = pdf.get("tokens", {})
        has_js = "/JavaScript" in tokens or "/JS" in tokens
        if has_js:
            led.add("pdf_js", "document", 15, "PDF contains JavaScript")
        if has_js and ("/OpenAction" in tokens or "/AA" in tokens):
            led.add("pdf_auto_js", "document", 15, "PDF runs JavaScript automatically when opened")
        if "/Launch" in tokens:
            led.add("pdf_launch", "document", 25, "PDF can launch external programs")
        if "/EmbeddedFile" in tokens:
            led.add("pdf_embedded", "document", 10, "PDF carries an embedded file")
        if pdf.get("embedded_exe"):
            led.add("pdf_exe", "document", 20, "PDF appears to carry an executable")
        if pdf.get("obfuscated_names"):
            led.add("pdf_obf", "document", 10, "PDF hides keywords with name obfuscation")

    # ── Executables ───────────────────────────────────────────────────
    pe = adv.get("pe_analysis", {})
    deep = pe.get("deep", {}) if isinstance(pe, dict) else {}
    if deep.get("is_pe"):
        if deep.get("packers"):
            led.add("packer", "executable", 15, f"packed with {', '.join(deep['packers'])} (hides its real code)")
        if deep.get("wx_sections"):
            led.add("wx", "executable", 10, "has memory sections that are both writable and executable")
        if deep.get("high_entropy_exec_sections"):
            led.add("hot_code", "executable", 10, "its code section is encrypted or compressed")
        if deep.get("unpack_stub_sections"):
            led.add("stub", "executable", 8, "code section is empty on disk but large in memory (unpacks itself)")
        if deep.get("entry_point_anomaly"):
            led.add("ep", "executable", 10, "program starts in an unusual section")
        if deep.get("only_loader_imports"):
            led.add("loader_only", "executable", 10, "imports almost nothing except loaders (resolves APIs at runtime)")
        cats = deep.get("api_categories", {})
        # API *names* appear in plenty of legitimate software (debuggers, antivirus,
        # accessibility tools, installers, Windows itself). They become evidence only
        # when something else about the file is also off ("corroboration").
        suspicious_context = bool(
            deep.get("packers") or deep.get("wx_sections") or deep.get("high_entropy_exec_sections")
            or deep.get("only_loader_imports") or deep.get("overlay_has_pe") or deep.get("masquerade")
            or deep.get("unpack_stub_sections") or not deep.get("has_version_info")
        )
        inj = cats.get("injection", [])
        if len(inj) >= 3:
            led.add("inject", "executable", 20 if suspicious_context else 5,
                    f"uses process-injection APIs ({', '.join(inj[:3])})"
                    + ("" if suspicious_context else " (common in debuggers and security tools)"))
        elif len(inj) == 2 and "WriteProcessMemory" in inj and suspicious_context:
            led.add("inject_pair", "executable", 10, "writes into other processes' memory")
        if len(inj) >= 3 and cats.get("network") and suspicious_context:
            led.add("inject_net", "executable", 8, "injects code and communicates over the network")

        ransom_content = bool(
            iocs_ransom(adv)
            or any(d.get("category") == "ransomware" for d in yara_info.get("details", []))
            or "ransomware" in script.get("strong", {})
        )
        if cats.get("crypto") and len(cats.get("file_enum", [])) >= 2:
            if ransom_content:
                led.add("ransom_apis", "executable", 25, "encrypts files while showing ransomware wording")
            else:
                led.info("crypto_files", "executable", "uses encryption and file enumeration (normal for many tools)")

        if len(cats.get("keylogging", [])) >= 2 and suspicious_context:
            led.add("keylog", "executable", 20, "hooks the keyboard (keylogger pattern)")
        if len(cats.get("anti_debug", [])) >= 2:
            led.add("antidebug", "executable", 8, "actively checks whether it is being analysed or debugged")
        if cats.get("persistence") and cats.get("execution") and cats.get("network") and suspicious_context:
            led.add("dropper_combo", "executable", 8, "combines persistence, execution and networking")
        if deep.get("overlay_has_pe"):
            led.add("overlay_pe", "executable", 18, "has another executable hidden at the end of the file")
        elif deep.get("overlay_size", 0) > 100_000 and deep.get("overlay_entropy", 0) > 7.3:
            led.add("overlay_blob", "executable", 10, "has a large encrypted blob appended after the program")
        if deep.get("timestamp_anomaly"):
            # Reproducible-build toolchains (Microsoft, Go, Rust) set fake timestamps
            # on purpose, so this is context only.
            led.info("ts", "executable", "compile timestamp is not a real date (common with reproducible builds)")
        if deep.get("masquerade"):
            led.add("masq", "executable", 30, "pretends to be a Windows system file but is not from Microsoft")
        if deep.get("tls_callbacks"):
            led.add("tls", "executable", 4, "runs code before the main program (TLS callbacks)")
        if deep.get("has_signature_block"):
            led.info("signed", "executable", "contains a digital-signature block (not verified by Sentinel)")
        if deep.get("is_dotnet"):
            led.info("dotnet", "executable", "is a .NET program")
        if not deep.get("has_version_info"):
            led.add("no_version", "executable", 3, "has no company or version information")
        # Legacy list at low weight so older consumers/data keep meaning.
        legacy = deep.get("suspicious_imports_legacy", [])
        if legacy:
            led.add("legacy_imports", "executable", min(len(legacy) * 2, 6),
                    f"imports commonly abused functions ({', '.join(legacy[:4])})")

    # ── Indicators of compromise ──────────────────────────────────────
    iocs = adv.get("iocs", {})
    if iocs.get("raw_ip_urls"):
        led.add("ioc_ip_url", "indicators", 10, f"contacts a raw IP address ({iocs['raw_ip_urls'][0][:60]})")
    if iocs.get("onions"):
        led.add("ioc_onion", "indicators", 15, "references a Tor .onion address")
    if iocs.get("exfil_or_staging"):
        led.add("ioc_exfil", "indicators", 10, f"references a file-hosting or webhook service ({iocs['exfil_or_staging'][0][:50]})")
    if iocs.get("wallets") and iocs.get("ransom_words"):
        led.add("ioc_wallet", "indicators", 12, "contains a cryptocurrency wallet with ransom wording")
    elif iocs.get("urls") and len(iocs["urls"]) >= 1:
        led.info("ioc_urls", "indicators", f"contains {len(iocs['urls'])} embedded URL(s)")

    # ── Digital signature (verified by Windows) ───────────────────────
    sig = adv.get("authenticode", {})
    if sig.get("available"):
        status = sig.get("status")
        who = sig.get("signer") or "an unknown publisher"
        if status == "Valid":
            led.info("sig_valid", "executable",
                     f"digitally signed by {who} and unmodified (signature verified by Windows)")
            # A verified signature means "unchanged since a publisher signed it".
            # It lowers, but never erases, behavioural suspicion. Reputation and
            # your local threat list are untouched.
            # "structure" (double extensions, RTLO, archive tricks) is deliberately NOT
            # softened: a signed program renamed "invoice.pdf.exe" is still a disguise.
            led.scale(("executable", "strings", "entropy", "indicators", "rules", "embedded"), 0.25)
        elif status == "HashMismatch":
            led.add("sig_tampered", "executable", 30,
                    "has a digital signature that no longer matches: the file was modified after signing")
        elif status == "NotTrusted":
            led.add("sig_untrusted", "executable", 6,
                    f"is signed by {who}, but the certificate is not trusted on this computer")
        elif status in ("NotSigned", "UnknownError"):
            led.info("sig_none", "executable", "is not digitally signed")

    # ── Hidden payloads inside non-executables ────────────────────────
    if adv.get("embedded_pe_offsets") and adv.get("file_signature", {}).get("family") != "executable":
        led.add("embedded_pe", "embedded", 25, "a Windows program is hidden inside this non-executable file")
    elif len(adv.get("embedded_pe_offsets", [])) >= 1 and adv.get("file_signature", {}).get("family") == "executable":
        led.add("embedded_pe2", "embedded", 15, "contains another embedded Windows program (dropper pattern)")

    return led.result()


def score_file_risk(
    entropy: float,
    vt_result: dict,
    advanced_result: dict | None = None,
) -> tuple[float, str, str]:
    """Backwards-compatible wrapper: returns ``(score, level, reasoning)``."""
    r = score_file_risk_detailed(entropy, vt_result, advanced_result)
    return r["score"], r["level"], r["reasoning"]


def file_checks(adv: dict, vt_result: dict | None = None) -> list[dict]:
    """Which analyzers actually ran for this file (shown honestly in the UI)."""
    ran = adv.get("ran", {})
    sig = adv.get("authenticode", {})
    return [
        {"name": "SHA-256 / MD5 / SHA-1 fingerprints", "ran": True},
        {"name": "Real file type vs. extension", "ran": True},
        {"name": "Filename tricks (double extension, RTLO)", "ran": True},
        {"name": "Your local threat list & EICAR test", "ran": True},
        {"name": "Entropy (packing / encryption)", "ran": True},
        {"name": "ASCII + Windows (UTF-16) strings", "ran": True},
        {"name": "YARA malware rules", "ran": bool(ran.get("yara")), "why": (adv.get("yara") or {}).get("reason")},
        {"name": "Windows executable structure (packers, imports)", "ran": bool(ran.get("pe")), "why": "not an executable"},
        {"name": "Digital signature (Windows)", "ran": bool(ran.get("signature")), "why": sig.get("reason") or "not an executable"},
        {"name": "Script behaviour analysis", "ran": bool(ran.get("script")), "why": "not a script"},
        {"name": "Archive contents", "ran": bool(ran.get("archive")), "why": "not an archive"},
        {"name": "Office macros / PDF active content", "ran": bool(ran.get("office") or ran.get("pdf")), "why": "not a document"},
        {"name": "Embedded network indicators", "ran": bool(ran.get("iocs"))},
        {"name": "VirusTotal reputation", "ran": bool((vt_result or {}).get("available")), "why": (vt_result or {}).get("reason")},
    ]
