"""
Check the web pages you actually visit, not only the links you copy.

Every few seconds this reads the newest entries from the local history of
Edge, Chrome, Brave and Firefox (every profile), and hands each new address to
a callback. Nothing leaves the computer except through Sentinel's own backend.

Privacy and safety choices:
  * Only http/https pages; local addresses (localhost, 192.168.x.x, ...) are skipped.
  * The query string and fragment (?token=...#...) are dropped before checking,
    so sign-in codes and personal parameters are never stored or looked up.
  * Each website (host) is checked at most once every 30 minutes.
  * History older than the moment the agent started is never read.
  * The backend never re-opens a visited page (see /scan/url source="browser").

History databases are locked while a browser runs, so they are copied to a
temporary file first (together with their write-ahead log) and read from there.
"""

from __future__ import annotations

import glob
import ipaddress
import os
import shutil
import sqlite3
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

POLL_SECONDS = 4.0
HOST_COOLDOWN_S = 30 * 60
CHROME_EPOCH_OFFSET_US = 11_644_473_600_000_000   # 1601-01-01 -> 1970-01-01 in microseconds

LOCAL = os.environ.get("LOCALAPPDATA", "")
ROAMING = os.environ.get("APPDATA", "")
CHROMIUM = {
    "Edge": os.path.join(LOCAL, "Microsoft", "Edge", "User Data"),
    "Chrome": os.path.join(LOCAL, "Google", "Chrome", "User Data"),
    "Brave": os.path.join(LOCAL, "BraveSoftware", "Brave-Browser", "User Data"),
}
FIREFOX = os.path.join(ROAMING, "Mozilla", "Firefox", "Profiles")


def now_us() -> int:
    return int(time.time() * 1_000_000)


def find_sources() -> list[dict]:
    """Every history database on this computer: [{browser, profile, path, kind}]."""
    out = []
    for name, root in CHROMIUM.items():
        if not root or not os.path.isdir(root):
            continue
        for hist in glob.glob(os.path.join(root, "*", "History")):
            profile = os.path.basename(os.path.dirname(hist))
            if profile == "System Profile" or profile.startswith("Guest"):
                continue
            out.append({"browser": name, "profile": profile, "path": hist, "kind": "chromium"})
    if FIREFOX and os.path.isdir(FIREFOX):
        for places in glob.glob(os.path.join(FIREFOX, "*", "places.sqlite")):
            out.append({"browser": "Firefox", "profile": os.path.basename(os.path.dirname(places)),
                        "path": places, "kind": "firefox"})
    return out


def clean_url(url: str) -> str | None:
    """http(s) page address without query/fragment, or None to skip it."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if host in ("localhost",) or host.endswith((".local", ".localhost", ".internal", ".lan", ".home.arpa")):
        return None
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return None
    except ValueError:
        pass
    path = parts.path or "/"
    return urlunsplit((parts.scheme, parts.netloc.lower(), path, "", ""))


def _read(src: dict, since_us: int) -> list[tuple[str, int]]:
    """(url, visit time in unix microseconds) newer than since_us, oldest first."""
    tmpdir = tempfile.mkdtemp(prefix="sentinel-hist-")
    try:
        dst = os.path.join(tmpdir, "h.sqlite")
        shutil.copy2(src["path"], dst)
        for suffix in ("-wal", "-journal"):
            if os.path.exists(src["path"] + suffix):
                try:
                    shutil.copy2(src["path"] + suffix, dst + suffix)
                except OSError:
                    pass
        con = sqlite3.connect(f"file:{dst}?mode=ro", uri=True, timeout=2)
        try:
            if src["kind"] == "chromium":
                rows = con.execute(
                    "SELECT u.url, v.visit_time FROM visits v JOIN urls u ON u.id = v.url "
                    "WHERE v.visit_time > ? ORDER BY v.visit_time LIMIT 500",
                    (since_us + CHROME_EPOCH_OFFSET_US,)).fetchall()
                return [(u, t - CHROME_EPOCH_OFFSET_US) for u, t in rows]
            rows = con.execute(
                "SELECT p.url, v.visit_date FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id "
                "WHERE v.visit_date > ? ORDER BY v.visit_date LIMIT 500", (since_us,)).fetchall()
            return [(u, t) for u, t in rows]
        finally:
            con.close()
    except (OSError, sqlite3.Error):
        return []
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


class HistoryWatcher(threading.Thread):
    """Calls ``on_visit(url, browser)`` for each newly visited website."""

    def __init__(self, on_visit, poll_s: float = POLL_SECONDS, cooldown_s: float = HOST_COOLDOWN_S,
                 sources: list[dict] | None = None, start_us: int | None = None):
        super().__init__(daemon=True, name="browser-history")
        self.on_visit = on_visit
        self.poll_s = poll_s
        self.cooldown_s = cooldown_s
        self._fixed_sources = sources
        self.sources: list[dict] = []
        self.marks: dict[str, int] = {}
        self.stamps: dict[str, float] = {}
        self.start_us = start_us if start_us is not None else now_us()
        self.recent_hosts: OrderedDict[str, float] = OrderedDict()
        self._stop = threading.Event()
        self.checked = 0

    def stop(self):
        self._stop.set()

    def refresh_sources(self):
        self.sources = self._fixed_sources if self._fixed_sources is not None else find_sources()
        for s in self.sources:
            self.marks.setdefault(s["path"], self.start_us)

    def _changed(self, path: str) -> bool:
        stamp = 0.0
        for suffix in ("", "-wal", "-journal"):
            try:
                stamp = max(stamp, os.path.getmtime(path + suffix))
            except OSError:
                pass
        if self.stamps.get(path) == stamp:
            return False
        self.stamps[path] = stamp
        return True

    def poll_once(self) -> int:
        """Read every source once; returns how many sites were handed on."""
        sent = 0
        for src in self.sources:
            if not self._changed(src["path"]):
                continue
            rows = _read(src, self.marks[src["path"]])
            if not rows:
                continue
            self.marks[src["path"]] = max(t for _, t in rows)
            for raw, _t in rows:
                url = clean_url(raw)
                if not url:
                    continue
                host = urlsplit(url).hostname
                last = self.recent_hosts.get(host)
                if last and time.time() - last < self.cooldown_s:
                    continue
                self.recent_hosts[host] = time.time()
                self.recent_hosts.move_to_end(host)
                while len(self.recent_hosts) > 5000:
                    self.recent_hosts.popitem(last=False)
                try:
                    self.on_visit(url, src["browser"])
                    sent += 1
                except Exception as exc:  # never let one page stop the watcher
                    print(f"[Auto-Browse] check failed for {url}: {exc}")
        self.checked += sent
        return sent

    def run(self):
        self.refresh_sources()
        names = sorted({f"{s['browser']} ({s['profile']})" for s in self.sources})
        print(f"[Auto-Browse] Watching history of: {', '.join(names) or 'no supported browser found'}")
        n = 0
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                print(f"[Auto-Browse] Monitor error: {exc}")
            n += 1
            if n % 75 == 0 and self._fixed_sources is None:       # pick up new profiles every ~5 min
                self.refresh_sources()
            self._stop.wait(self.poll_s)
