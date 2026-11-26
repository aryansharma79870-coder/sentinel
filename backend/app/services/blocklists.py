"""Local threat-intelligence lists (offline, user-editable).

Files live in ``backend/data``:

* ``known_bad_hashes.txt``    one MD5 / SHA-1 / SHA-256 per line, optional ``# name``
* ``blocklist_domains.txt``   one domain per line (matches the domain and subdomains)
* ``blocklist_ips.txt``       one IPv4/IPv6 address per line

Lines starting with ``#`` are comments. The files are re-read automatically when
they change, so you can append indicators from any feed without a restart.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"

_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_cache: dict = {}


def _load(name: str) -> dict:
    """Return {indicator(lowercase): label} for a list file, cached by mtime."""
    path = DATA_DIR / name
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return {}
    cached = _cache.get(name)
    if cached and cached[0] == mtime:
        return cached[1]

    entries: dict = {}
    try:
        for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            value, _, label = line.partition("#")
            value = value.strip().lower()
            if value:
                entries[value] = label.strip() or "listed indicator"
    except OSError:
        return {}
    _cache[name] = (mtime, entries)
    return entries


def lookup_hash(*hashes: str) -> dict | None:
    """Return {"hash", "label"} if any supplied hash is on the bad list."""
    known = _load("known_bad_hashes.txt")
    for h in hashes:
        h = (h or "").lower()
        if h and _HASH_RE.match(h) and h in known:
            return {"hash": h, "label": known[h]}
    return None


def lookup_domain(hostname: str) -> dict | None:
    """Match a hostname or any parent domain against the domain blocklist."""
    listed = _load("blocklist_domains.txt")
    if not listed or not hostname:
        return None
    labels = hostname.lower().strip(".").split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if candidate in listed:
            return {"domain": candidate, "label": listed[candidate]}
    return None


def lookup_ip(ip: str) -> dict | None:
    listed = _load("blocklist_ips.txt")
    key = (ip or "").lower().strip()
    if key in listed:
        return {"ip": key, "label": listed[key]}
    return None


# ── Editing (used by the "Block" response action) ────────────────────────────

import threading as _threading

_edit_lock = _threading.Lock()


def add_entry(name: str, value: str, label: str = "added by Sentinel") -> None:
    """Append an indicator to a list file unless it is already there."""
    value = value.strip().lower()
    path = DATA_DIR / name
    with _edit_lock:
        current = _load(name)
        if value in current:
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"\n{value}  # {label}\n")
        _cache.pop(name, None)


def remove_entry(name: str, value: str) -> None:
    """Remove an indicator from a list file (comments and other lines are kept)."""
    value = value.strip().lower()
    path = DATA_DIR / name
    with _edit_lock:
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return
        keep = [l for l in lines if l.split("#", 1)[0].strip().lower() != value]
        path.write_text("\n".join(keep).rstrip("\n") + "\n", encoding="utf-8")
        _cache.pop(name, None)
