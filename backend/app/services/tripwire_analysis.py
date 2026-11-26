"""Ransomware tripwire: score what happened to the decoy files.

The agent plants a few decoy documents (hidden, realistic, never opened by the
user) in Documents, Desktop and Pictures. Ransomware walks those folders and
encrypts everything it finds, so a decoy that changes is a very strong sign.
This module turns the agent's report into a scored, explained verdict.

Pure module (no app imports beyond the shared ledger) so the agent can reuse it.
"""

from __future__ import annotations

from app.services.scoring import Ledger

# File extensions well-known ransomware families append to encrypted files.
RANSOM_EXTENSIONS = {
    ".locked", ".lock", ".encrypted", ".enc", ".crypt", ".crypted", ".cry", ".crypto", ".wncry", ".wnry",
    ".locky", ".zepto", ".cerber", ".ryk", ".ryuk", ".lockbit", ".conti", ".phobos", ".dharma", ".stop",
    ".djvu", ".makop", ".hive", ".blackcat", ".akira", ".royal", ".clop", ".medusa", ".pay", ".ransom",
}
# Names ransomware gives the "how to pay" note it leaves in every folder.
RANSOM_NOTE_WORDS = ("decrypt", "ransom", "restore_files", "recover_files", "how_to_recover", "how_to_restore",
                     "your_files", "files_encrypted", "!!!")

ENCRYPTED_ENTROPY = 7.2      # bits per byte; plain documents sit around 4-5
CAPS = {"decoy": 75, "spread": 25, "burst": 30, "note": 30, "extension": 10, "suspect": 10}


def looks_like_ransom_note(filename: str) -> bool:
    n = (filename or "").lower()
    return n.endswith((".txt", ".hta", ".html", ".htm", ".rtf", ".url")) and any(w in n for w in RANSOM_NOTE_WORDS)


def analyze_tripwire(report: dict) -> dict:
    """Score a tripwire report.

    ``report`` keys (all optional):
      decoy_events: [{kind: modified|deleted|renamed, path, new_path, entropy_before, entropy_after}]
      decoys_total: int
      burst: {window_s, modified, renamed_new_ext, new_exts: [...]}
      ransom_notes: [filename, ...]
      suspect: {pid, name, exe, started_seconds_ago, user_writable, open_in_folder, write_mb}
      contained: bool (the agent suspended the suspect)
    """
    led = Ledger(caps=CAPS)
    events = [e for e in (report.get("decoy_events") or []) if isinstance(e, dict)]
    burst = report.get("burst") or {}
    notes = [n for n in (report.get("ransom_notes") or []) if n]
    suspect = report.get("suspect") or {}

    scrambled = renamed = deleted = modified = 0
    folders = set()
    exts = set()
    for e in events:
        kind = e.get("kind")
        path = str(e.get("path") or "")
        folders.add(path.replace("/", "\\").rsplit("\\", 1)[0].lower())
        after = e.get("entropy_after")
        before = e.get("entropy_before") or 0
        if kind == "renamed":
            renamed += 1
            new = str(e.get("new_path") or "")
            dot = new.rfind(".")
            if dot > new.replace("/", "\\").rfind("\\"):
                exts.add(new[dot:].lower())
            if isinstance(after, (int, float)) and after >= ENCRYPTED_ENTROPY:
                scrambled += 1
        elif kind == "deleted":
            deleted += 1
        elif kind == "modified":
            if isinstance(after, (int, float)) and after >= ENCRYPTED_ENTROPY and before < ENCRYPTED_ENTROPY:
                scrambled += 1
            else:
                modified += 1

    if scrambled:
        led.add("decoy_encrypted", "decoy", 75,
                f"{scrambled} tripwire decoy file{'s were' if scrambled > 1 else ' was'} overwritten with scrambled "
                f"(encrypted-looking) data: this is what ransomware does to documents")
        led.force_min(85, "a tripwire decoy was encrypted")
    if renamed:
        shown = ", ".join(sorted(exts)[:3]) or "a new extension"
        led.add("decoy_renamed", "decoy", 60,
                f"{renamed} decoy file{'s were' if renamed > 1 else ' was'} renamed to {shown}, the way ransomware marks files it has locked")
        led.force_min(80, "a tripwire decoy was renamed to a new extension")
    if deleted:
        led.add("decoy_deleted", "decoy", 50,
                f"{deleted} hidden decoy file{'s were' if deleted > 1 else ' was'} deleted; nobody should touch these files")
    if modified:
        led.add("decoy_modified", "decoy", 40,
                f"{modified} hidden decoy file{'s were' if modified > 1 else ' was'} changed; nobody should touch these files")

    hits = scrambled + renamed + deleted + modified
    if hits >= 2:
        led.add("many_decoys", "spread", 20, f"{hits} different decoys were hit within seconds of each other")
    if len(folders) >= 2:
        led.add("many_folders", "spread", 10, f"the decoys hit were in {len(folders)} different folders")

    ren = int(burst.get("renamed_new_ext") or 0)
    mod = int(burst.get("modified") or 0)
    window = burst.get("window_s") or 10
    if ren >= 10:
        led.add("rename_burst", "burst", 25, f"{ren} files in your folders were renamed to new extensions in {window} seconds")
    if mod >= 30:
        led.add("write_burst", "burst", 15, f"{mod} files in your folders were rewritten in {window} seconds")
    burst_exts = {str(x).lower() for x in (burst.get("new_exts") or [])}
    if (exts | burst_exts) & RANSOM_EXTENSIONS:
        led.add("ransom_ext", "extension", 10,
                f"the new extension ({', '.join(sorted((exts | burst_exts) & RANSOM_EXTENSIONS)[:3])}) is used by known ransomware families")

    if notes:
        led.add("ransom_note", "note", 30, f"a ransom-style note appeared: {notes[0]}")

    if suspect.get("name"):
        bits = []
        if suspect.get("open_in_folder"):
            bits.append("had files open in the watched folders")
        if isinstance(suspect.get("started_seconds_ago"), (int, float)) and suspect["started_seconds_ago"] < 600:
            bits.append(f"started {int(suspect['started_seconds_ago'])} seconds earlier")
        if suspect.get("user_writable"):
            bits.append("runs from a user-writable folder")
        if isinstance(suspect.get("write_mb"), (int, float)) and suspect["write_mb"] >= 0.01:
            bits.append(f"wrote {suspect['write_mb']:.1f} MB just before")
        text = f"most likely culprit: {suspect['name']} (PID {suspect.get('pid')})" + (f", which {', '.join(bits)}" if bits else "")
        if len(bits) >= 2 and hits:
            led.add("suspect", "suspect", 10, text)
        else:
            led.info("suspect", "suspect", text)
    elif hits:
        led.info("suspect_unknown", "suspect", "Sentinel could not tell which program did it (no process stood out)")

    if report.get("contained"):
        led.info("contained", "response", "Sentinel froze (suspended) the suspect immediately; it can do no more damage until you decide")

    result = led.result("no tripwire activity")
    result["hits"] = hits
    return result
