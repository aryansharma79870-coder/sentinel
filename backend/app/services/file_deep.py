"""Deep static analysis helpers for files.

Everything here works on raw bytes and never executes the file. Each analyzer
returns plain data (no scoring); ``file_analysis.score_file_risk`` turns that
data into signals. Pure module: no app imports, safe to unit test in isolation.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import math
import re
import time
import zipfile
from collections import Counter

import pefile

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

# ──────────────────────────────────────────────────────────────────────────────
# Hashes
# ──────────────────────────────────────────────────────────────────────────────

def compute_hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def entropy_of(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


# ──────────────────────────────────────────────────────────────────────────────
# Filename tricks
# ──────────────────────────────────────────────────────────────────────────────

DOC_EXTS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".jpg", ".jpeg",
            ".png", ".gif", ".mp3", ".mp4", ".zip", ".csv", ".odt", ".html", ".htm"}
EXEC_EXTS = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
             ".ps1", ".hta", ".lnk", ".cpl", ".msi", ".dll", ".jar", ".reg", ".msc", ".gadget", ".application"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".iso", ".img", ".cab", ".gz", ".tar", ".vhd"}
MACRO_EXTS = {".docm", ".xlsm", ".pptm", ".dotm", ".xlsb", ".xlam", ".ppam"}
RTLO = "\u202e"


def analyze_filename(filename: str | None) -> dict:
    """Detect filename-based disguises (double extension, RTLO, padding...)."""
    name = (filename or "").strip()
    lower = name.lower()
    parts = lower.rsplit(".", 2)
    exts = ["." + p for p in parts[1:]] if len(parts) > 1 else []
    last = exts[-1] if exts else ""
    prev = exts[-2] if len(exts) > 1 else ""

    return {
        "name": name,
        "extension": last,
        "double_extension": bool(prev in DOC_EXTS and last in EXEC_EXTS),
        "rtlo": RTLO in name,
        "padded_name": bool(re.search(r"\s{5,}\.\w+$", name)),
        "executable_extension": last in EXEC_EXTS,
        "macro_extension": last in MACRO_EXTS,
        "archive_extension": last in ARCHIVE_EXTS,
        "very_long": len(name) > 150,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Type identification
# ──────────────────────────────────────────────────────────────────────────────

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

EXPECTED_BY_TYPE = {
    "Windows PE executable": [".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi", ".mui", ".tmp"],
    "Linux ELF executable": [".elf", ".so", ".bin", ".o", ".out", ""],
    "PDF document": [".pdf"],
    "ZIP archive": [".zip", ".zipx"],
    "Office document (OOXML)": [".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".dotx", ".dotm",
                                ".xltx", ".xltm", ".potx", ".potm", ".xlsb", ".xlam", ".ppam", ".ppsx"],
    "OpenDocument": [".odt", ".ods", ".odp", ".odg"],
    "Java archive": [".jar", ".war", ".ear"],
    "Android package": [".apk", ".aab"],
    "Office document (legacy OLE)": [".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot", ".msg", ".msi", ".pps"],
    "RAR archive": [".rar"],
    "7-Zip archive": [".7z"],
    "GZIP archive": [".gz", ".tgz", ".svgz"],
    "CAB archive": [".cab"],
    "ISO disk image": [".iso", ".img"],
    "Windows shortcut": [".lnk"],
    "RTF document": [".rtf", ".doc"],
    "PNG image": [".png"],
    "JPEG image": [".jpg", ".jpeg", ".jfif"],
    "GIF image": [".gif"],
}

# Types whose bytes are legitimately high-entropy (compressed/encrypted by design).
COMPRESSED_TYPES = {
    "ZIP archive", "Office document (OOXML)", "OpenDocument", "Java archive", "Android package",
    "RAR archive", "7-Zip archive", "GZIP archive", "CAB archive", "ISO disk image",
    "PNG image", "JPEG image", "GIF image", "PDF document",
}

EXT_TEXT_TYPE = {
    ".ps1": "PowerShell script", ".psm1": "PowerShell script", ".vbs": "VBScript", ".vbe": "VBScript",
    ".js": "JavaScript", ".jse": "JavaScript", ".mjs": "JavaScript", ".bat": "Batch script", ".cmd": "Batch script",
    ".hta": "HTA application", ".sh": "Shell script", ".html": "HTML document", ".htm": "HTML document",
    ".py": "Python script", ".txt": "Plain text", ".md": "Plain text", ".json": "Plain text", ".csv": "Plain text",
    ".log": "Plain text", ".css": "Plain text", ".xml": "Plain text",
}

SCRIPT_SNIFFERS = (
    ("PowerShell script", re.compile(r"(?i)(write-host|\bget-[a-z]+\b|invoke-[a-z]+|new-object\s|\bset-[a-z]+\b|\[system\.[a-z]+\]|-executionpolicy|\$env:|\$psversiontable)")),
    ("VBScript", re.compile(r"(?i)(createobject\s*\(|wscript\.|dim\s+\w+|set\s+\w+\s*=\s*createobject|on error resume next|msgbox)")),
    ("Batch script", re.compile(r"(?i)(^|\n)\s*@?echo\s+off|(^|\n)\s*(set|goto|if exist|start|call)\s+\S|%~dp0|%comspec%")),
    ("HTA application", re.compile(r"(?i)<hta:application|<script[^>]*language\s*=\s*[\"']?(vbscript|jscript)")),
    ("JavaScript", re.compile(r"(?i)(function\s*\w*\s*\(|var\s+\w+\s*=|new\s+activexobject|wscript\.shell|eval\s*\(|document\.write)")),
    ("Shell script", re.compile(r"^#!\s*/(usr/)?bin/(env\s+)?(ba|z|da)?sh|(^|\n)(curl|wget)\s+.*\|\s*(ba)?sh")),
    ("HTML document", re.compile(r"(?i)<!doctype html|<html[\s>]|<script[\s>]|<iframe[\s>]")),
)


def _zip_names(data: bytes) -> list[str] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return z.namelist()[:2000]
    except Exception:
        return None


def identify_file(data: bytes, filename: str | None = None) -> dict:
    """Identify the real file type from content (never trust the extension)."""
    head = data[:4096]
    ftype, family = "Unknown", "unknown"

    if data.startswith(b"MZ"):
        e_lfanew = int.from_bytes(data[0x3C:0x40], "little") if len(data) >= 0x40 else 0
        is_pe = 0 < e_lfanew < len(data) - 4 and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
        ftype, family = ("Windows PE executable", "executable") if is_pe else ("DOS/MZ executable", "executable")
    elif data.startswith(b"\x7fELF"):
        ftype, family = "Linux ELF executable", "executable"
    elif data.startswith(b"%PDF"):
        ftype, family = "PDF document", "document"
    elif data.startswith(b"PK\x03\x04") or data.startswith(b"PK\x05\x06"):
        names = _zip_names(data) or []
        lowered = [n.lower() for n in names]
        if "[content_types].xml" in lowered and any(n.startswith(("word/", "xl/", "ppt/")) for n in lowered):
            ftype, family = "Office document (OOXML)", "document"
        elif "mimetype" in lowered and any(n.startswith("meta-inf/") for n in lowered):
            ftype, family = "OpenDocument", "document"
        elif "androidmanifest.xml" in lowered:
            ftype, family = "Android package", "archive"
        elif "meta-inf/manifest.mf" in lowered:
            ftype, family = "Java archive", "archive"
        else:
            ftype, family = "ZIP archive", "archive"
    elif data.startswith(OLE_MAGIC):
        ftype, family = "Office document (legacy OLE)", "document"
    elif data.startswith(b"Rar!\x1a\x07"):
        ftype, family = "RAR archive", "archive"
    elif data.startswith(b"7z\xbc\xaf\x27\x1c"):
        ftype, family = "7-Zip archive", "archive"
    elif data.startswith(b"\x1f\x8b"):
        ftype, family = "GZIP archive", "archive"
    elif data.startswith(b"MSCF"):
        ftype, family = "CAB archive", "archive"
    elif len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        ftype, family = "ISO disk image", "archive"
    elif data.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        ftype, family = "Windows shortcut", "executable"
    elif data.startswith(b"{\\rtf"):
        ftype, family = "RTF document", "document"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        ftype, family = "PNG image", "media"
    elif data.startswith(b"\xff\xd8\xff"):
        ftype, family = "JPEG image", "media"
    elif data.startswith((b"GIF87a", b"GIF89a")):
        ftype, family = "GIF image", "media"
    else:
        text = _decode_text(head)
        if text and _mostly_text(text):
            hinted = EXT_TEXT_TYPE.get(analyze_filename(filename)["extension"])
            if hinted:
                # The extension tells us which language to expect; trust it for
                # text content rather than guessing from a few keywords.
                ftype = hinted
                family = "text" if hinted in ("Python script", "Plain text") else "script"
            else:
                for label, pattern in SCRIPT_SNIFFERS:
                    if pattern.search(text):
                        ftype, family = label, "script"
                        break
                else:
                    ftype, family = "Plain text", "text"

    expected = EXPECTED_BY_TYPE.get(ftype)
    ext = analyze_filename(filename)["extension"]
    mismatch = False
    if expected is not None and ext not in expected:
        mismatch = True
    # An extension that promises a *document* but delivers a script/executable
    # is a mismatch even for text types we have no extension table for.
    if family in ("script",) and ext in {".pdf", ".jpg", ".jpeg", ".png", ".gif", ".doc", ".docx", ".xls", ".xlsx", ".txt"}:
        mismatch = True

    return {
        "type": ftype,
        "family": family,
        "expected_extensions": expected or [],
        "mismatch": mismatch,
        "compressed_by_design": ftype in COMPRESSED_TYPES,
    }


# ──────────────────────────────────────────────────────────────────────────────
# Text decoding + strings
# ──────────────────────────────────────────────────────────────────────────────

def _decode_text(data: bytes) -> str:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="ignore")
    if len(data) > 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00":
        return data.decode("utf-16-le", errors="ignore")
    return data.decode("utf-8", errors="ignore")


def _mostly_text(text: str) -> bool:
    if not text:
        return False
    sample = text[:4096]
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in sample)
    return printable / len(sample) > 0.92


def extract_wide_strings(data: bytes, minimum: int = 6, limit: int = 4000) -> list[str]:
    """UTF-16LE strings: where Windows malware keeps most of its text."""
    found = re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % minimum, data)
    return [m.decode("utf-16-le", errors="ignore") for m in found[:limit]]


# ──────────────────────────────────────────────────────────────────────────────
# Script analysis (PowerShell / VBS / JS / BAT / HTA / shell)
# ──────────────────────────────────────────────────────────────────────────────

#
# Each rule: (regex, label, strong).  "Strong" patterns are specific to
# malicious tooling (download cradles, Invoke-Expression, Mimikatz...). "Weak"
# patterns are generic language features (eval, atob, XMLHttpRequest, long
# strings) that every legitimate web bundle also contains, so by themselves
# they are recorded but not scored.
SCRIPT_RULES: dict[str, list[tuple[str, str, bool]]] = {
    "download": [
        (r"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|start-bitstransfer", "PowerShell download", True),
        (r"adodb\.stream|winhttp\.winhttprequest", "scripted file download", True),
        (r"certutil[^\n]{0,40}-urlcache|bitsadmin[^\n]{0,40}/transfer", "LOLBin download", True),
        (r"\bcurl\b[^\n]{0,80}https?://[^\n]{0,80}\|\s*(ba)?sh|\bwget\b[^\n]{0,80}https?://[^\n]{0,80}\|\s*(ba)?sh", "download piped to a shell", True),
        (r"msxml2\.xmlhttp|microsoft\.xmlhttp|xmlhttprequest", "HTTP request", False),
    ],
    "execution": [
        (r"invoke-expression|\biex\b\s*[\(\$\"']|\|\s*iex\b", "Invoke-Expression", True),
        (r"wscript\.shell|shell\.application|\.shellexecute\b|start-process", "launches processes", True),
        (r"\[reflection\.assembly\]::load|add-type\s+-typedefinition|virtualalloc|createthread", "in-memory code loading", True),
        (r"\beval\s*\(|\bexecute(global)?\s*\(|new\s+function\s*\(|\.run\s*\(|\bcmd(\.exe)?\s*/c", "dynamic code execution", False),
    ],
    "obfuscation": [
        (r"(?:`[a-z]){3,}", "backtick-escaped keywords", True),
        (r"-bxor|\[array\]::reverse", "XOR / reversal tricks", True),
        (r"\[convert\]::frombase64string|frombase64string", "base64 decoding", True),
        (r"\[char\]\s*\d+\s*\)?\s*\+|chr\s*\(\s*\d+\s*\)\s*&", "character-code string building", True),
        (r"atob\s*\(|string\.fromcharcode|unescape\s*\(|-join\s*\(", "string decoding helpers", False),
        (r"[a-z0-9+/]{300,}={0,2}", "very long encoded blob", False),
    ],
    "evasion": [
        (r"-executionpolicy\s+bypass|-ep\s+bypass|set-executionpolicy\s+(bypass|unrestricted)", "bypasses execution policy", True),
        (r"-w(indowstyle)?\s+hidden|-noni\b", "hidden window", True),
        (r"set-mppreference[^\n]{0,60}disable|amsiutils|amsiinitfailed|add-mppreference[^\n]{0,40}exclusion", "disables or evades antivirus", True),
        (r"netsh\s+advfirewall[^\n]{0,40}(off|disable)|sc\s+(stop|config)[^\n]{0,30}(windefend|wscsvc)", "disables security controls", True),
    ],
    "persistence": [
        (r"schtasks[^\n]{0,20}/create|register-scheduledtask", "creates a scheduled task", True),
        (r"currentversion\\run|\\start menu\\programs\\startup", "autorun persistence", True),
        (r"new-service|sc\s+create\b|wmi[^\n]{0,30}eventconsumer", "installs a service / WMI persistence", True),
    ],
    "credential_theft": [
        (r"mimikatz|sekurlsa::|lsadump::|invoke-mimikatz", "Mimikatz", True),
        (r"comsvcs\.dll[^\n]{0,30}minidump|procdump[^\n]{0,30}lsass|\blsass\b[^\n]{0,40}dump", "dumps LSASS memory", True),
        (r"ntds\.dit|reg\s+save\s+hklm\\(sam|security|system)", "reads credential stores", True),
        (r"\.getnetworkcredential|browser[^\n]{0,20}(passwords|cookies)|login data", "harvests credentials", False),
    ],
    "ransomware": [
        (r"vssadmin[^\n]{0,30}delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit[^\n]{0,40}recoveryenabled[^\n]{0,10}no|wbadmin\s+delete", "deletes backups / shadow copies", True),
        (r"cipher\s*/w", "wipes free disk space", True),
        (r"your files (have been|are) encrypted|decrypt your files|ransom", "ransom wording", True),
    ],
}

_COMPILED = {
    cat: [(re.compile(p, re.IGNORECASE), label, strong) for p, label, strong in rules]
    for cat, rules in SCRIPT_RULES.items()
}
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _try_decode_b64(token: str) -> str | None:
    """Decode a base64 token (UTF-16LE as used by PowerShell -enc, else UTF-8)."""
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 12:
        return None
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if _mostly_text(text) and sum(c.isalpha() for c in text) > len(text) * 0.4:
            return text
    return None


def analyze_script(text: str, *, _depth: int = 0) -> dict:
    """Find malicious behaviours in script text, including inside base64 blobs.

    Returns ``categories`` (every hit) and ``strong`` (hits from patterns that
    are specific to malicious tooling). Only ``strong`` hits add risk.
    """
    empty = {"categories": {}, "strong": {}, "indicators": [], "decoded": [], "max_line": 0}
    if not text:
        return empty

    categories: dict[str, list[str]] = {}
    strong: dict[str, list[str]] = {}
    indicators: list[dict] = []
    sample = text[:400_000]

    for category, rules in _COMPILED.items():
        for pattern, label, is_strong in rules:
            if pattern.search(sample):
                categories.setdefault(category, []).append(label)
                if is_strong:
                    strong.setdefault(category, []).append(label)
                indicators.append({"category": category, "indicator": label, "strong": is_strong})

    decoded: list[dict] = []
    if _depth < 1:
        for token in _B64_TOKEN.findall(sample)[:6]:
            inner = _try_decode_b64(token)
            if not inner:
                continue
            inner_result = analyze_script(inner, _depth=_depth + 1)
            decoded.append({
                "preview": inner[:160].replace("\n", " "),
                "categories": sorted(inner_result["categories"]),
            })
            # Anything found inside a hidden payload counts as strong: legitimate
            # scripts have no reason to hide commands in base64.
            for category, labels in inner_result["categories"].items():
                for label in labels:
                    tagged = f"{label} (inside base64)"
                    if tagged not in categories.setdefault(category, []):
                        categories[category].append(tagged)
                        strong.setdefault(category, []).append(tagged)
                        indicators.append({"category": category, "indicator": tagged, "strong": True})

    lines = sample.splitlines() or [sample]
    return {
        "categories": categories,
        "strong": strong,
        "indicators": indicators[:40],
        "decoded": decoded,
        "max_line": max(len(l) for l in lines),
    }


# ──────────────────────────────────────────────────────────────────────────────
# Archives
# ──────────────────────────────────────────────────────────────────────────────

def analyze_archive(data: bytes) -> dict:
    """Inspect a ZIP's table of contents without extracting anything."""
    result = {
        "inspected": False, "entries": 0, "encrypted": 0, "executables": [], "double_extension": [],
        "nested_archives": [], "path_traversal": [], "uncompressed_bytes": 0, "ratio": 0.0, "bomb": False,
    }
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except Exception:
        return result
    with z:
        infos = z.infolist()[:5000]
        result["inspected"] = True
        result["entries"] = len(infos)
        total = sum(i.file_size for i in infos)
        result["uncompressed_bytes"] = total
        result["ratio"] = round(total / max(len(data), 1), 1)
        result["bomb"] = total > 2 * 1024**3 or (total > 100 * 1024**2 and result["ratio"] > 200)
        for info in infos:
            name = info.filename
            low = name.lower()
            if info.flag_bits & 0x1:
                result["encrypted"] += 1
            if ".." in name.replace("\\", "/").split("/") or name.startswith(("/", "\\")) or re.match(r"^[a-zA-Z]:", name):
                result["path_traversal"].append(name)
            fn = analyze_filename(name.rsplit("/", 1)[-1])
            if fn["double_extension"]:
                result["double_extension"].append(name)
            elif fn["executable_extension"] and not low.endswith("/"):
                result["executables"].append(name)
            elif fn["archive_extension"]:
                result["nested_archives"].append(name)
    for key in ("executables", "double_extension", "nested_archives", "path_traversal"):
        result[key] = result[key][:20]
    return result


# ──────────────────────────────────────────────────────────────────────────────
# Office documents
# ──────────────────────────────────────────────────────────────────────────────

VBA_AUTOEXEC = (b"autoopen", b"auto_open", b"autoexec", b"autoclose", b"document_open", b"workbook_open",
                b"document_close", b"workbook_activate", b"auto_close")
VBA_SUSPICIOUS = (b"shell(", b"createobject", b"wscript.shell", b"urldownloadtofile", b"powershell", b"cmd.exe",
                  b"environ(", b"xmlhttp", b"adodb.stream", b"getobject(", b"callbyname", b"virtualalloc",
                  b"rtlmovememory", b"createthread", b"mshta", b"regsvr32", b"certutil")


def analyze_office(data: bytes, ftype: str) -> dict:
    out = {
        "applicable": ftype in ("Office document (OOXML)", "Office document (legacy OLE)", "RTF document"),
        "has_macros": False, "auto_exec": [], "suspicious_vba": [], "external_links": [],
        "embedded_objects": 0, "dde": False, "activex": False,
    }
    if not out["applicable"]:
        return out
    lower = data.lower() if len(data) < 30 * 1024 * 1024 else data[:30 * 1024 * 1024].lower()

    if ftype == "Office document (OOXML)":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                names = [n.lower() for n in z.namelist()]
                out["has_macros"] = any(n.endswith("vbaproject.bin") for n in names)
                out["activex"] = any("/activex/" in n for n in names)
                out["embedded_objects"] = sum(1 for n in names if "/embeddings/" in n)
                for n in z.namelist():
                    low = n.lower()
                    if low.endswith(".rels") and z.getinfo(n).file_size < 1_000_000:
                        rels = z.read(n)
                        for m in re.finditer(rb'Target="(https?://[^"]+)"[^>]*TargetMode="External"', rels):
                            out["external_links"].append(m.group(1).decode("latin-1")[:200])
                        for m in re.finditer(rb'TargetMode="External"[^>]*Target="(https?://[^"]+)"', rels):
                            out["external_links"].append(m.group(1).decode("latin-1")[:200])
                    elif low in ("word/document.xml", "xl/sharedstrings.xml") and z.getinfo(n).file_size < 20_000_000:
                        body = z.read(n)
                        if b"DDEAUTO" in body or re.search(rb"<w:instrText[^>]*>\s*DDE", body):
                            out["dde"] = True
                    elif low.endswith("vbaproject.bin") and z.getinfo(n).file_size < 20_000_000:
                        vba = z.read(n).lower()
                        out["auto_exec"] = [k.decode() for k in VBA_AUTOEXEC if k in vba]
                        out["suspicious_vba"] = [k.decode() for k in VBA_SUSPICIOUS if k in vba]
        except Exception:
            pass
    else:  # legacy OLE / RTF
        out["has_macros"] = b"_vba_project" in lower or b"vba" in lower and b"macros" in lower
        out["auto_exec"] = [k.decode() for k in VBA_AUTOEXEC if k in lower]
        out["suspicious_vba"] = [k.decode() for k in VBA_SUSPICIOUS if k in lower]
        out["dde"] = b"ddeauto" in lower
        out["embedded_objects"] = lower.count(b"\\objdata") + lower.count(b"objectpool")
        if ftype == "RTF document" and (b"\\objupdate" in lower or b"equation" in lower):
            out["suspicious_vba"].append("RTF exploit markers (equation / objupdate)")

    out["external_links"] = sorted(set(out["external_links"]))[:10]
    return out


# ──────────────────────────────────────────────────────────────────────────────
# PDF
# ──────────────────────────────────────────────────────────────────────────────

_PDF_TOKENS = ("/JavaScript", "/JS", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia",
               "/XFA", "/URI", "/SubmitForm", "/GoToR", "/Encrypt", "/ObjStm", "/AcroForm")


def analyze_pdf(data: bytes) -> dict:
    out = {"applicable": data.startswith(b"%PDF"), "tokens": {}, "obfuscated_names": False, "embedded_exe": False}
    if not out["applicable"]:
        return out
    body = data[:20 * 1024 * 1024]
    for tok in _PDF_TOKENS:
        count = body.count(tok.encode())
        if count:
            out["tokens"][tok] = count
    # Names written as /J#61vaScript are an evasion trick.
    out["obfuscated_names"] = bool(re.search(rb"/[A-Za-z]*#[0-9A-Fa-f]{2}[A-Za-z#0-9]*", body)) and \
        bool(re.search(rb"/J#|/Java#|/O#|/L#", body))
    out["embedded_exe"] = b"/EmbeddedFile" in body and (b"MZ\x90\x00" in body or b".exe" in body.lower())
    return out


# ──────────────────────────────────────────────────────────────────────────────
# PE (Windows executables)
# ──────────────────────────────────────────────────────────────────────────────

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack", ".themida": "Themida",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".petite": "Petite", ".nsp0": "NsPack", ".nsp1": "NsPack",
    "mpress1": "MPRESS", "mpress2": "MPRESS", ".enigma1": "Enigma", ".enigma2": "Enigma", ".yp": "Y0da",
    ".packed": "generic packer", "pec1": "PECompact", "pec2": "PECompact", ".mackt": "ImpRec/MoleBox",
}

API_CATEGORIES = {
    "injection": {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
                  "QueueUserAPC", "SetThreadContext", "NtWriteVirtualMemory", "RtlCreateUserThread",
                  "NtCreateThreadEx", "ZwUnmapViewOfSection", "NtMapViewOfSection", "ResumeThread"},
    # IsDebuggerPresent is in the C runtime of nearly every Windows program, so
    # it is deliberately NOT here. These are the deliberate anti-analysis calls.
    "anti_debug": {"CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread",
                   "DebugActiveProcess", "NtQuerySystemInformation", "ZwSetInformationThread"},
    "keylogging": {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState",
                   "GetForegroundWindow", "RegisterRawInputDevices"},
    "network": {"InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW", "URLDownloadToFileA",
                "URLDownloadToFileW", "WinHttpOpen", "HttpSendRequestA", "HttpSendRequestW", "InternetReadFile",
                "WSAStartup", "connect", "send", "recv"},
    "persistence": {"RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW", "CreateServiceA",
                    "CreateServiceW", "StartServiceA", "StartServiceW"},
    "crypto": {"CryptEncrypt", "CryptAcquireContextA", "CryptAcquireContextW", "CryptGenKey", "CryptImportKey",
               "BCryptEncrypt", "BCryptGenerateSymmetricKey", "CryptDeriveKey"},
    "file_enum": {"FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW", "MoveFileExA",
                  "MoveFileExW", "DeleteFileA", "DeleteFileW", "SetFileAttributesW"},
    "privilege": {"AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA", "LookupPrivilegeValueW",
                  "ImpersonateLoggedOnUser", "DuplicateTokenEx"},
    "execution": {"WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
                  "CreateProcessA", "CreateProcessW"},
    "memory_tricks": {"VirtualAlloc", "VirtualProtect", "VirtualProtectEx"},
}

SYSTEM_BINARIES = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
                   "explorer.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "spoolsv.exe", "wininit.exe",
                   "rundll32.exe", "searchindexer.exe", "sihost.exe", "runtimebroker.exe"}

_IMAGE_SCN_MEM_EXECUTE = 0x20000000
_IMAGE_SCN_MEM_WRITE = 0x80000000
_IMAGE_SCN_CNT_CODE = 0x00000020


def find_embedded_pe(data: bytes, limit: int = 5) -> list[int]:
    """Offsets (>0) where a complete-looking PE image is embedded in the data."""
    offsets: list[int] = []
    start = 1
    while len(offsets) < limit:
        i = data.find(b"MZ", start)
        if i < 0:
            break
        start = i + 2
        if i + 0x40 >= len(data):
            break
        e_lfanew = int.from_bytes(data[i + 0x3C:i + 0x40], "little")
        if 0x40 <= e_lfanew <= 0x400 and data[i + e_lfanew:i + e_lfanew + 4] == b"PE\x00\x00":
            offsets.append(i)
    return offsets


def analyze_pe_deep(data: bytes, filename: str | None = None) -> dict:
    """Packing, structure anomalies, API behaviour, overlay, metadata."""
    out: dict = {"is_pe": False}
    try:
        pe = pefile.PE(data=data, fast_load=False)
    except Exception:
        return out
    out["is_pe"] = True

    # ── sections ──────────────────────────────────────────────────────
    packers, wx, hot, stubs = set(), [], [], []
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", errors="ignore")
        ent = round(s.get_entropy(), 2)
        flags = s.Characteristics
        executable = bool(flags & _IMAGE_SCN_MEM_EXECUTE)
        sections.append({"name": name, "entropy": ent, "raw": s.SizeOfRawData, "virtual": s.Misc_VirtualSize,
                         "executable": executable, "writable": bool(flags & _IMAGE_SCN_MEM_WRITE)})
        if name.lower() in PACKER_SECTIONS:
            packers.add(PACKER_SECTIONS[name.lower()])
        if executable and flags & _IMAGE_SCN_MEM_WRITE:
            wx.append(name)
        if executable and ent > 7.2 and s.SizeOfRawData > 2048:
            hot.append(name)
        if s.SizeOfRawData == 0 and s.Misc_VirtualSize > 0x10000 and executable:
            stubs.append(name)
    out["sections"] = sections[:20]
    out["packers"] = sorted(packers)
    out["wx_sections"] = wx
    out["high_entropy_exec_sections"] = hot
    out["unpack_stub_sections"] = stubs

    # ── entry point ───────────────────────────────────────────────────
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_section = None
    for s in pe.sections:
        if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            ep_section = s
            break
    out["entry_point_section"] = ep_section.Name.rstrip(b"\x00").decode("latin-1", "ignore") if ep_section else None
    first_code = next((s for s in pe.sections if s.Characteristics & _IMAGE_SCN_CNT_CODE), None)
    out["entry_point_anomaly"] = bool(
        ep and (ep_section is None
                or (ep_section is pe.sections[-1] and len(pe.sections) > 1)
                or (first_code is not None and ep_section is not first_code and not ep_section.Characteristics & _IMAGE_SCN_CNT_CODE))
    )

    # ── imports / API behaviour ───────────────────────────────────────
    imported: set[str] = set()
    dlls: set[str] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dlls.add(entry.dll.decode("latin-1", "ignore").lower())
            for imp in entry.imports:
                if imp.name:
                    imported.add(imp.name.decode("latin-1", "ignore"))
    out["import_count"] = len(imported)
    out["dll_count"] = len(dlls)
    out["only_loader_imports"] = bool(imported) and len(imported) <= 6 and \
        {"LoadLibraryA", "GetProcAddress", "LoadLibraryW"} & imported != set()
    out["api_categories"] = {
        cat: sorted(imported & names) for cat, names in API_CATEGORIES.items() if imported & names
    }
    try:
        out["imphash"] = pe.get_imphash() or None
    except Exception:
        out["imphash"] = None

    # ── header / metadata ─────────────────────────────────────────────
    ts = pe.FILE_HEADER.TimeDateStamp
    now = int(time.time())
    out["timestamp"] = ts
    out["timestamp_anomaly"] = bool(ts and (ts > now + 86400 or ts < 788918400))   # future, or before 1995
    out["is_dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    out["is_64bit"] = pe.FILE_HEADER.Machine == 0x8664
    out["tls_callbacks"] = bool(getattr(pe, "DIRECTORY_ENTRY_TLS", None) and
                                getattr(pe.DIRECTORY_ENTRY_TLS.struct, "AddressOfCallBacks", 0))
    out["is_dotnet"] = bool(getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", None) and
                            len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 and
                            pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress)

    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 else None
    out["has_signature_block"] = bool(sec_dir and sec_dir.Size)   # present, NOT verified

    # overlay (data appended after the last section)
    try:
        overlay_offset = pe.get_overlay_data_start_offset()
    except Exception:
        overlay_offset = None
    overlay = data[overlay_offset:] if overlay_offset else b""
    if out["has_signature_block"] and sec_dir and overlay:
        overlay = overlay[:max(0, len(overlay) - sec_dir.Size)]   # signature lives in the overlay
    out["overlay_size"] = len(overlay)
    out["overlay_entropy"] = entropy_of(overlay[:2_000_000]) if overlay else 0.0
    out["overlay_has_pe"] = bool(overlay and find_embedded_pe(b"\x00" + overlay, 1))

    # version info / masquerading
    info: dict = {}
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
        for fi in getattr(pe, "FileInfo", []) or []:
            for entry in fi:
                if hasattr(entry, "StringTable"):
                    for table in entry.StringTable:
                        for k, v in table.entries.items():
                            info[k.decode("latin-1", "ignore")] = v.decode("latin-1", "ignore")
    except Exception:
        pass
    out["version_info"] = {k: info[k][:80] for k in ("CompanyName", "ProductName", "OriginalFilename",
                                                     "FileDescription", "FileVersion") if k in info}
    out["has_version_info"] = bool(info)

    base = (filename or "").lower().rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    company = info.get("CompanyName", "").lower()
    out["masquerade"] = bool(
        base in SYSTEM_BINARIES and ("microsoft" not in company)
    )
    original = info.get("OriginalFilename", "").lower()
    out["original_name_mismatch"] = bool(original and base and original != base and base in SYSTEM_BINARIES)

    # legacy list kept for backwards compatibility with older consumers
    suspicious_legacy = {"VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread", "WinExec",
                         "ShellExecuteA", "ShellExecuteW", "URLDownloadToFileA", "URLDownloadToFileW"}
    out["suspicious_imports_legacy"] = sorted(imported & suspicious_legacy)
    pe.close()
    return out


# ──────────────────────────────────────────────────────────────────────────────
# Indicators of compromise
# ──────────────────────────────────────────────────────────────────────────────

_URL_RE = re.compile(r"https?://[^\s\"'<>\\)\]]{4,200}", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_ONION_RE = re.compile(r"\b[a-z2-7]{16,56}\.onion\b", re.IGNORECASE)
_BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_EXFIL_HOSTS = ("pastebin.com", "paste.ee", "hastebin.com", "transfer.sh", "anonfiles", "file.io", "gofile.io",
                "discord.com/api/webhooks", "discordapp.com/api/webhooks", "cdn.discordapp.com/attachments",
                "api.telegram.org/bot", "ngrok.io", "ngrok-free.app", "duckdns.org", "raw.githubusercontent.com",
                "temp.sh", "ufile.io", "mega.nz", "bit.ly", "tinyurl.com")
_RANSOM_WORDS = ("your files", "encrypted", "decrypt", "bitcoin", "ransom", "wallet", "pay")


def _is_public_ipv4(ip: str) -> bool:
    try:
        a, b, c, d = (int(x) for x in ip.split("."))
    except ValueError:
        return False
    if a in (0, 10, 127) or a >= 224:
        return False
    if (a == 169 and b == 254) or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168):
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return True


def extract_iocs(strings: list[str]) -> dict:
    """Pull network / wallet indicators out of extracted strings."""
    blob = "\n".join(strings[:6000])[:1_500_000]
    urls = list(dict.fromkeys(_URL_RE.findall(blob)))[:30]
    ips = [ip for ip in dict.fromkeys(_IP_RE.findall(blob)) if _is_public_ipv4(ip)]
    # version strings like 1.2.3.4 appear in every binary; keep IPs seen with a URL/port context.
    contextual_ips = [ip for ip in ips if re.search(re.escape(ip) + r"(:\d{2,5}|/)", blob)][:20]
    raw_ip_urls = [u for u in urls if re.match(r"https?://\d{1,3}(\.\d{1,3}){3}", u, re.I)]
    onions = list(dict.fromkeys(_ONION_RE.findall(blob)))[:10]
    wallets = list(dict.fromkeys(_BTC_RE.findall(blob)))[:5]
    exfil = [u for u in urls if any(h in u.lower() for h in _EXFIL_HOSTS)]
    low = blob.lower()
    return {
        "urls": urls,
        "ips": contextual_ips,
        "raw_ip_urls": raw_ip_urls[:10],
        "onions": onions,
        "wallets": wallets,
        "exfil_or_staging": exfil[:10],
        "ransom_words": [w for w in _RANSOM_WORDS if w in low] if wallets or "ransom" in low else [],
    }
