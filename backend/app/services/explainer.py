"""Plain-language explanations for incidents.

The dashboard must tell a non-expert three things for every incident: what
happened, why it matters, and what to do next. This module builds that text
deterministically from the incident type, risk level and stored evidence, so it
is always available (no AI provider needed) and always consistent with the
verdict. The optional AI report remains an additional narrative.
"""

from __future__ import annotations

_LEVEL_HEADLINE = {
    "critical": "Critical threat",
    "high": "High-risk threat",
    "moderate": "Suspicious activity",
    "low": "Low risk",
}


def _scan(evidence: dict | None) -> dict:
    """Return the latest detector output from the stored evidence envelope."""
    if not isinstance(evidence, dict):
        return {}
    latest = evidence.get("latest_scan")
    return latest if isinstance(latest, dict) else evidence


def _file_points(scan: dict) -> list[str]:
    points: list[str] = []
    adv = scan.get("advanced_analysis") or {}
    vt = scan.get("virustotal") or {}

    if vt.get("known") and vt.get("malicious_count", 0) > 0:
        points.append(
            f"{vt['malicious_count']} of {vt.get('total_engines', '?')} antivirus "
            "engines on VirusTotal flag this exact file."
        )
    if (adv.get("extension_check") or {}).get("mismatch"):
        sig = (adv.get("file_signature") or {}).get("type", "a different type")
        points.append(
            f"The file name suggests one type, but its contents are {sig}. "
            "Attackers rename programs like this to trick people into opening them."
        )
    yara = (adv.get("yara") or {}).get("matches") or []
    if yara:
        points.append(f"It matches known malware patterns: {', '.join(yara)}.")
    cats = sorted({
        s.get("category", "")
        for s in (adv.get("string_analysis") or {}).get("suspicious_strings", [])
        if s.get("category")
    })
    if cats:
        points.append(f"It contains text linked to attacks ({', '.join(cats)}).")
    imports = [
        i.get("function")
        for i in (adv.get("pe_analysis") or {}).get("suspicious_imports", [])
        if i.get("function")
    ]
    if imports:
        points.append(
            "It uses Windows functions often abused by malware: "
            + ", ".join(imports[:6]) + "."
        )
    entropy = scan.get("entropy")
    if isinstance(entropy, (int, float)) and entropy > 7.5:
        points.append(
            f"Its contents look scrambled (entropy {entropy}/8), which can mean the "
            "file is packed or hiding its real code."
        )
    return points


def _url_points(scan: dict) -> list[str]:
    points: list[str] = []
    sb = scan.get("safe_browsing") or {}
    if sb.get("flagged"):
        points.append("Google Safe Browsing lists this address as dangerous.")
    typo = scan.get("typosquat") or {}
    if typo.get("is_typosquat"):
        points.append(
            f"The domain imitates '{typo.get('mimics')}' with a small spelling change."
        )
    age = scan.get("domain_age_days")
    if isinstance(age, int) and age < 30:
        points.append(f"The domain was registered only {age} days ago.")
    lex = scan.get("lexical_analysis") or {}
    if lex.get("has_ip_address"):
        points.append("It uses a raw IP address instead of a normal website name.")
    if lex.get("suspicious_word_count", 0) >= 2:
        points.append("The address contains words like 'login' or 'verify' used in phishing.")
    ml = scan.get("ml_analysis") or {}
    if ml.get("available") and (ml.get("malicious_probability") or 0) >= 0.7:
        points.append("Our machine-learning model rates the address as likely malicious.")
    return points


_ACTIONS = {
    "malicious_file": {
        "high": [
            "Do not open or run this file.",
            "Delete it, or move it to a safe folder until it is checked.",
            "If you already opened it, disconnect from the network and run a full antivirus scan.",
            "Change passwords for important accounts from a different, clean device.",
        ],
        "low": ["No action needed. You can mark it resolved."],
    },
    "phishing_url": {
        "high": [
            "Do not open the link or enter any password or card details.",
            "If you already entered a password, change it now and enable two-step login.",
            "Delete the message the link came from, and report it as phishing.",
        ],
        "low": ["No action needed. Still check the sender before entering any details."],
    },
    "process_anomaly": {
        "high": [
            "Check which program started this and whether you did it on purpose.",
            "If you did not, close the program and run a full antivirus scan.",
            "Be careful with email attachments and Office documents that ask to enable macros.",
        ],
        "low": ["No action needed unless you do not recognise the program."],
    },
    "ransomware": {
        "high": [
            "If Sentinel froze the program, end it now from this case file (Take action).",
            "If files are still being renamed, disconnect from Wi-Fi or unplug the network cable.",
            "Do not pay and do not restart yet: check which of your files changed first.",
            "Restore changed files from OneDrive version history, File History or a backup.",
        ],
        "low": ["No action needed. The tripwire is armed and watching."],
    },
    "network_anomaly": {
        "high": [
            "Find the program using this connection (Task Manager > Details, match the PID).",
            "If you do not recognise it, close it and disconnect from the network.",
            "Run a full antivirus scan and review recently installed software.",
        ],
        "low": ["No action needed unless you do not recognise the connection."],
    },
}

_WHAT = {
    "malicious_file": "Sentinel scanned the file '{target}' and found signs of malware.",
    "phishing_url": "Sentinel checked the web address '{target}' and found signs of phishing.",
    "process_anomaly": "A program on this computer started in a way attackers commonly use: {target}.",
    "ransomware": "A hidden tripwire file was tampered with, the way ransomware encrypts documents. Suspect: {target}.",
    "network_anomaly": "This computer connected to a remote address that attackers commonly use: {target}.",
}

_WHY_FALLBACK = {
    "malicious_file": "Malware can steal data, lock files, or give an attacker control of the computer.",
    "phishing_url": "Phishing sites copy real login pages to steal passwords and payment details.",
    "process_anomaly": "Office programs starting a command shell is a classic way malware begins.",
    "ransomware": "Ransomware encrypts every document it can reach, then demands payment. Every second it runs, more files are lost; the decoys catch it on its first files.",
    "network_anomaly": "Ports like 4444 are default channels for remote-control malware.",
}


def explain_incident(
    incident_type: str | None,
    risk_level: str | None,
    risk_score: float | None,
    target: str | None,
    reasoning: str | None,
    evidence: dict | None,
) -> dict:
    """Build a structured, plain-language explanation of an incident."""
    itype = incident_type or "unknown"
    level = (risk_level or "low").lower()
    scan = _scan(evidence)

    # Newer incidents store the full signal ledger: each signal already carries a
    # plain-language sentence and its points, so use those directly. Older
    # incidents (no ledger) fall back to the per-type extractors below.
    signals = scan.get("signals") if isinstance(scan, dict) else None
    breakdown = None
    if isinstance(signals, list) and signals:
        risky = [s for s in signals if isinstance(s, dict) and s.get("points", 0) > 0]
        info = [s for s in signals if isinstance(s, dict) and s.get("points", 0) <= 0]
        points = [s["text"] for s in risky[:8]]
        breakdown = risky + info
    elif itype == "malicious_file":
        points = _file_points(scan)
    elif itype == "phishing_url":
        points = _url_points(scan)
    else:
        points = [p.strip() for p in (reasoning or "").split(";") if p.strip()]

    if not points and reasoning and reasoning not in (
        "no known indicators found", "no suspicious behaviour found",
    ):
        points = [p.strip() for p in reasoning.split(";") if p.strip()]

    what = _WHAT.get(
        itype, "Sentinel detected unusual activity on '{target}'."
    ).format(target=target or "unknown")

    bucket = "high" if level in ("high", "critical", "moderate") else "low"
    actions = _ACTIONS.get(itype, {}).get(bucket) or [
        "Review the details below and decide whether this was expected."
    ]
    if level == "moderate":
        actions = ["This is only suspicious, not confirmed. Verify before acting."] + actions[:2]

    why = _WHY_FALLBACK.get(itype, "This pattern is associated with attacks.")
    if level == "low":
        why = "Sentinel found no strong warning signs. This is recorded for your history."

    return {
        "headline": _LEVEL_HEADLINE.get(level, "Detection"),
        "what_happened": what,
        "why_risky": why,
        "evidence_points": points,
        "breakdown": breakdown,
        "what_to_do": actions,
        "needs_attention": level in ("high", "critical"),
    }
