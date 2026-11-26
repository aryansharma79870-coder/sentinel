"""
Ransomware tripwire for the Sentinel agent.

How it works
------------
1. Plant: a few realistic decoy documents are written into the user's real
   Documents, Desktop and Pictures folders (found through Windows, so OneDrive
   redirection is respected). They are hidden, named to sort first and last
   (ransomware usually walks folders alphabetically) and kept as plain text so
   normal content has low entropy. Their fingerprints go in a manifest.
2. Watch: a file-system watcher on those folders reacts to any change to a
   decoy (rewritten, renamed, deleted) and also counts bursts of renames and
   rewrites, and ransom-note-looking files appearing.
3. Blame: a background sampler records how much every process wrote to disk
   over the last few seconds. When a decoy is hit, the heaviest recent writer
   (boosted if it has files open in those folders, started recently or runs
   from a user-writable folder) is named as the suspect.
4. Contain: for a confident hit (decoy encrypted or renamed), the suspect is
   frozen (suspended) at once. Freezing is reversible; the user decides from
   the dashboard whether to end it or unfreeze it. Windows and Sentinel's own
   processes are never frozen.
5. Re-arm: once the report is sent, damaged decoys are written back.

Standalone helpers:
    python agent/tripwire.py --status     show the planted decoys
    python agent/tripwire.py --remove     delete every decoy and the manifest
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import math
import os
import sys
import threading
import time
import uuid
from collections import deque
from pathlib import Path

import psutil
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fast_io import write_counters  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
try:
    from app.services.tripwire_analysis import RANSOM_EXTENSIONS, looks_like_ransom_note
except Exception:  # pragma: no cover - backend not importable
    RANSOM_EXTENSIONS = {".locked", ".encrypted", ".enc", ".crypt"}

    def looks_like_ransom_note(_name: str) -> bool:
        return False

STATE_DIR = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "Sentinel"
MANIFEST = STATE_DIR / "tripwire.json"

# Decoys: one sorts first ("!0_..."), one sorts last ("zz_..."), per folder.
DECOY_NAMES = {
    "documents": ["!0_Bank_Accounts_2026.csv", "zz_Passwords_Backup.txt"],
    "desktop": ["!0_Tax_Return_Draft.txt", "zz_Invoice_Archive.csv"],
    "pictures": ["!0_Photo_Album_Index.txt"],
}
FOLDER_IDS = {  # Windows Known Folder IDs
    "documents": "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}",
    "desktop": "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}",
    "pictures": "{33E28130-4E1E-4676-835A-98395C3BC3BB}",
    "downloads": "{374DE290-123F-4565-9164-39C4925E467B}",
}
FILE_ATTRIBUTE_HIDDEN = 0x2
# Hidden decoys keep your folders tidy and still catch ransomware that encrypts in
# place or writes a copy and deletes the original (the common patterns). Set
# SENTINEL_TRIPWIRE_HIDDEN=0 for visible decoys: Windows refuses "create new"
# overwrites of hidden files, so visible decoys also catch that rarer pattern.
HIDE_DECOYS = os.environ.get("SENTINEL_TRIPWIRE_HIDDEN", "1") != "0"
FILE_ATTRIBUTE_NORMAL = 0x80

BURST_WINDOW_S = 10.0
ENCRYPTED_ENTROPY = 7.2
SAMPLE_EVERY_S = 1.0
BLAME_WINDOW_S = 8.0

# Never freeze these (Windows, shells, sync clients, security tools).
NEVER_FREEZE = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe", "ctfmon.exe", "msmpeng.exe",
    "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe", "onedrive.exe", "msedge.exe",
    "taskmgr.exe", "conhost.exe", "runtimebroker.exe", "audiodg.exe", "memory compression", "nissrv.exe",
    "mpdefendercoreservice.exe", "securityhealthservice.exe", "trustedinstaller.exe", "tiworker.exe",
}
# Background programs that legitimately write a lot; they are never blamed.
NEVER_BLAME = NEVER_FREEZE | {"system idle process", "mscorsvw.exe", "msiexec.exe", "wuauclt.exe",
                              "dllhost.exe", "backgroundtaskhost.exe", "smartscreen.exe"}

REALISTIC = {
    ".csv": lambda i: "Date,Description,Account,Amount\n" + "".join(
        f"2026-{1 + n % 12:02d}-{1 + (n * 7) % 28:02d},Transfer {n:03d},XXXX-{(n * 37) % 9000 + 1000},{(n * 113) % 9000 / 7:.2f}\n"
        for n in range(i, i + 60)),
    ".txt": lambda i: "Personal notes (keep safe)\n\n" + "".join(
        f"{n:02d}. Account reference {(n * 7919) % 100000:05d}  -  see folder {n % 9}\n" for n in range(i, i + 50)),
}


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def known_folder(name: str) -> Path | None:
    """Real location of Documents / Desktop / Pictures (follows OneDrive redirection)."""
    if sys.platform == "win32":
        try:
            class GUID(ctypes.Structure):
                _fields_ = [("d1", ctypes.c_ulong), ("d2", ctypes.c_ushort), ("d3", ctypes.c_ushort), ("d4", ctypes.c_ubyte * 8)]
            guid = GUID()
            ctypes.windll.ole32.CLSIDFromString(ctypes.c_wchar_p(FOLDER_IDS[name]), ctypes.byref(guid))
            out = ctypes.c_wchar_p()
            if ctypes.windll.shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out)) == 0:
                path = Path(out.value)
                ctypes.windll.ole32.CoTaskMemFree(out)
                if path.is_dir():
                    return path
        except Exception:
            pass
    fallback = Path.home() / name.capitalize()
    return fallback if fallback.is_dir() else None


def entropy_of(path: Path, limit: int = 65536) -> float | None:
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit)
    except OSError:
        return None
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return round(-sum(c / n * math.log2(c / n) for c in counts if c), 3)


def sha256_of(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _set_hidden(path: Path, hidden: bool) -> None:
    if sys.platform == "win32":
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_HIDDEN if hidden else FILE_ATTRIBUTE_NORMAL)
        except Exception:
            pass


def _norm(p) -> str:
    return os.path.normcase(os.path.abspath(str(p)))


def load_manifest() -> dict:
    try:
        return json.loads(MANIFEST.read_text(encoding="utf-8"))
    except Exception:
        return {"decoys": {}}


def save_manifest(m: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = MANIFEST.with_suffix(".tmp")
    tmp.write_text(json.dumps(m, indent=1), encoding="utf-8")
    os.replace(tmp, MANIFEST)


def is_decoy(path) -> bool:
    """True for a tripwire decoy (so the normal file scanner ignores them)."""
    name = Path(str(path)).name
    return any(name == n for names in DECOY_NAMES.values() for n in names)


# ──────────────────────────────────────────────────────────────────────────────
# Planting
# ──────────────────────────────────────────────────────────────────────────────

def plant(folders: dict[str, Path] | None = None) -> dict:
    """Write (or repair) every decoy. Returns the manifest."""
    folders = folders if folders is not None else {k: known_folder(k) for k in DECOY_NAMES}
    m = load_manifest()
    decoys = m.setdefault("decoys", {})
    # Forget entries that are not decoys of the folders being armed now.
    wanted = {_norm(Path(f) / n) for k, f in folders.items() if f for n in DECOY_NAMES.get(k, [])}
    for stale in [k for k in decoys if k not in wanted]:
        decoys.pop(stale, None)
    for key, folder in folders.items():
        if not folder:
            continue
        for i, name in enumerate(DECOY_NAMES.get(key, [])):
            path = Path(folder) / name
            entry = decoys.get(_norm(path))
            if entry and path.is_file() and sha256_of(path) == entry.get("sha256"):
                continue
            seed = (sum(map(ord, name)) % 500) + i
            body = REALISTIC.get(path.suffix, REALISTIC[".txt"])(seed).encode("utf-8")
            try:
                if path.exists():
                    _set_hidden(path, False)
                    path.unlink()
                path.write_bytes(body)
                _set_hidden(path, HIDE_DECOYS)
            except OSError as exc:
                print(f"[Tripwire] Could not plant {path}: {exc}")
                continue
            decoys[_norm(path)] = {"path": str(path), "folder": key, "sha256": hashlib.sha256(body).hexdigest(),
                                   "size": len(body), "entropy": entropy_of(path), "planted_at": time.time()}
    m["host_id"] = m.get("host_id") or uuid.uuid4().hex[:12]
    save_manifest(m)
    return m


def remove_all() -> int:
    m = load_manifest()
    n = 0
    for entry in m.get("decoys", {}).values():
        p = Path(entry["path"])
        try:
            if p.exists():
                _set_hidden(p, False)
                p.unlink()
                n += 1
        except OSError:
            pass
    try:
        MANIFEST.unlink()
    except OSError:
        pass
    return n


# ──────────────────────────────────────────────────────────────────────────────
# Blame: who wrote the most just now?
# ──────────────────────────────────────────────────────────────────────────────

class WriteSampler(threading.Thread):
    """Keeps a short history of per-process disk writes."""

    def __init__(self):
        super().__init__(daemon=True, name="tripwire-sampler")
        self.history: deque = deque(maxlen=int(BLAME_WINDOW_S / SAMPLE_EVERY_S) + 4)
        self._stop = threading.Event()

    def snapshot(self) -> dict:
        # One system call for every process (~15 ms) instead of one per process (~2.5 s).
        return write_counters()

    def run(self):
        while not self._stop.is_set():
            try:
                self.history.append((time.time(), self.snapshot()))
            except Exception:
                pass
            self._stop.wait(SAMPLE_EVERY_S)

    def stop(self):
        self._stop.set()

    def top_writers(self, n: int = 6) -> list[tuple[int, str, int]]:
        """(pid, name, bytes written) over the blame window, heaviest first."""
        if not self.history:
            return []
        now = self.snapshot()
        cutoff = time.time() - BLAME_WINDOW_S
        base = next((snap for t, snap in self.history if t >= cutoff), self.history[0][1])
        rows = []
        for pid, (name, wb, wc) in now.items():
            prev = base.get(pid)
            delta = wb - prev[1] if prev and prev[0] == name else wb   # new process: everything counts
            if delta > 0:
                rows.append((pid, name, delta))
        rows.sort(key=lambda r: -r[2])
        return rows[:n]


def _user_writable(exe: str) -> bool:
    e = (exe or "").lower()
    return any(part in e for part in ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\", "\\documents\\", "\\users\\public\\"))


def _open_in(p: psutil.Process, folders: list[str], budget_s: float = 0.8) -> bool:
    """Does the process hold a file open in the watched folders? (open_files can stall on Windows: time-boxed)."""
    roots = [_norm(f) for f in folders]
    result = {"v": False}

    def work():
        try:
            result["v"] = any(any(_norm(of.path).startswith(r) for r in roots) for of in p.open_files())
        except Exception:
            pass
    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(budget_s)
    return result["v"]


def describe(pid: int, folders: list[str], write_bytes: int = 0, deep: bool = False) -> dict | None:
    try:
        p = psutil.Process(pid)
        name = p.name()
        try:
            exe = p.exe()
        except psutil.Error:
            exe = ""
        try:
            cmd = " ".join(p.cmdline())[:2000]
        except psutil.Error:
            cmd = ""
        open_in = _open_in(p, folders) if deep else False
        return {"pid": pid, "name": name, "exe": exe, "command_line": cmd,
                "started_seconds_ago": round(time.time() - p.create_time(), 1),
                "user_writable": _user_writable(exe), "open_in_folder": open_in,
                "write_mb": round(write_bytes / 1_048_576, 2)}
    except psutil.Error:
        return None


def blame(sampler: WriteSampler, folders: list[str]) -> list[dict]:
    """Rank likely culprits. Recent, user-folder, file-holding heavy writers rank first."""
    me = {os.getpid(), os.getppid()}
    out = []
    rows = sampler.top_writers(10)
    # Only the three heaviest eligible writers get the (slower) open-files check.
    deep_for = {pid for pid, name, _ in rows if pid not in me and (name or "").lower() not in NEVER_BLAME}
    deep_for = set([pid for pid, _, _ in rows if pid in deep_for][:3])
    for pid, name, wb in rows:
        if pid in me or pid in (0, 4) or (name or "").lower() in NEVER_BLAME:
            continue
        d = describe(pid, folders, wb, deep=pid in deep_for)
        if not d:
            continue
        if "sentinel_agent" in d["command_line"].lower() or "uvicorn" in d["command_line"].lower() or "run.py" in d["command_line"].lower():
            continue
        score = math.log10(max(wb, 1))
        score += 3 if d["open_in_folder"] else 0
        score += 2 if d["started_seconds_ago"] < 600 else 0
        score += 1 if d["user_writable"] else 0
        d["_rank"] = round(score, 2)
        out.append(d)
    out.sort(key=lambda d: -d["_rank"])
    return out[:4]


def freeze(suspect: dict) -> tuple[bool, str]:
    name = (suspect.get("name") or "").lower()
    if name in NEVER_FREEZE:
        return False, f"{suspect.get('name')} is a Windows or trusted system program, so it was not frozen"
    try:
        p = psutil.Process(suspect["pid"])
        if p.name().lower() != name:
            return False, "the suspect exited before it could be frozen"
        p.suspend()
        return True, f"froze {suspect.get('name')} (PID {suspect['pid']})"
    except psutil.NoSuchProcess:
        return False, "the suspect exited before it could be frozen"
    except psutil.Error as exc:
        return False, f"Windows would not allow freezing it ({type(exc).__name__})"


# ──────────────────────────────────────────────────────────────────────────────
# Watching
# ──────────────────────────────────────────────────────────────────────────────

class _Handler(FileSystemEventHandler):
    def __init__(self, wire: "Tripwire"):
        self.wire = wire

    def on_modified(self, event):
        if not event.is_directory:
            self.wire.on_event("modified", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self.wire.on_event("deleted", event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.wire.on_event("renamed", event.src_path, event.dest_path)

    def on_created(self, event):
        if not event.is_directory:
            self.wire.on_event("created", event.src_path)


class Tripwire:
    """Plants, watches and reports. ``report`` and ``status`` are callbacks (dict -> None)."""

    def __init__(self, report, status=None, auto_suspend: bool = True, folders: dict | None = None):
        self.report_cb = report
        self.status_cb = status
        self.auto_suspend = auto_suspend
        self.folders = folders if folders is not None else {k: known_folder(k) for k in DECOY_NAMES}
        self.sampler = WriteSampler()
        self.observer = Observer()
        self.lock = threading.Lock()
        self.pending: list[dict] = []
        self.flush_timer: threading.Timer | None = None
        self.recent: deque = deque()          # (time, kind, ext_changed, new_ext) for burst counting
        self.notes: list[str] = []
        self.manifest: dict = {}
        self.decoy_index: dict = {}
        self.rearm_timer: threading.Timer | None = None
        self.quiet_until = 0.0
        self.frozen: dict[int, tuple[float, dict]] = {}   # pid -> (when, suspect) frozen by us

    # -- lifecycle --------------------------------------------------------
    def start(self) -> "Tripwire":
        self.manifest = plant(self.folders)
        self.decoy_index = dict(self.manifest.get("decoys", {}))
        self.sampler.start()
        for folder in {str(f) for f in self.folders.values() if f}:
            try:
                self.observer.schedule(_Handler(self), folder, recursive=True)
            except Exception as exc:
                print(f"[Tripwire] Could not watch {folder}: {exc}")
        self.observer.start()
        print(f"[Tripwire] Armed: {len(self.decoy_index)} decoys in {', '.join(k for k, v in self.folders.items() if v)}"
              f" | auto-freeze {'on' if self.auto_suspend else 'off'}")
        self.send_status()
        return self

    def stop(self):
        for t in (self.flush_timer, self.rearm_timer):
            if t:
                t.cancel()
        self.sampler.stop()
        self.observer.stop()

    def send_status(self):
        if not self.status_cb:
            return
        decoys = [{"path": e["path"], "folder": e["folder"],
                   "intact": Path(e["path"]).is_file() and sha256_of(Path(e["path"])) == e.get("sha256")}
                  for e in self.decoy_index.values()]
        try:
            self.status_cb({"armed": bool(decoys), "intact": sum(1 for d in decoys if d["intact"]),
                            "decoys": decoys, "folders": [str(f) for f in self.folders.values() if f],
                            "auto_suspend": self.auto_suspend})
        except Exception as exc:
            print(f"[Tripwire] Status report failed: {exc}")

    # -- events -----------------------------------------------------------
    def on_event(self, kind: str, src: str, dest: str | None = None):
        now = time.time()
        src_n = _norm(src)
        with self.lock:
            # burst bookkeeping (all files in the watched folders)
            if kind == "renamed" and dest:
                old_ext, new_ext = Path(src).suffix.lower(), Path(dest).suffix.lower()
                self.recent.append((now, "renamed", old_ext != new_ext, new_ext))
            elif kind == "modified" and not is_decoy(src):
                self.recent.append((now, "modified", False, ""))
            while self.recent and now - self.recent[0][0] > BURST_WINDOW_S:
                self.recent.popleft()
            if kind == "created":
                from_name = Path(src).name
                if looks_like_ransom_note(from_name) and from_name not in self.notes:
                    self.notes.append(from_name)
                    self._schedule_flush()
                return
            if now < self.quiet_until:
                return              # our own re-arm writes

            entry = self.decoy_index.get(src_n)
            if not entry:
                return
            if kind == "modified":
                cur = Path(src)
                if sha256_of(cur) == entry.get("sha256"):
                    return          # touched but unchanged (e.g. attribute/indexer)
            ev = {"kind": kind, "path": entry["path"], "new_path": dest,
                  "entropy_before": entry.get("entropy")}
            if kind == "modified":
                ev["entropy_after"] = entropy_of(Path(src))
            elif kind == "renamed" and dest:
                ev["entropy_after"] = entropy_of(Path(dest))
            # one event per decoy per flush (the latest wins)
            self.pending = [p for p in self.pending if p["path"] != entry["path"]] + [ev]
            self._schedule_flush()

    def _schedule_flush(self):
        # Short delay so several decoys hit together arrive as one report.
        if self.flush_timer is None:
            self.flush_timer = threading.Timer(0.6, self.flush)
            self.flush_timer.daemon = True
            self.flush_timer.start()

    def flush(self):
        with self.lock:
            events, self.pending = self.pending, []
            notes, self.notes = self.notes, []
            self.flush_timer = None
            recent = list(self.recent)
        if not events and not notes:
            return
        renamed_now = sum(1 for r in recent if r[1] == "renamed" and r[2])
        if not events and renamed_now < 5:
            return              # a note-like file alone (e.g. a download) is not enough
        burst = {"window_s": int(BURST_WINDOW_S),
                 "modified": sum(1 for r in recent if r[1] == "modified"),
                 "renamed_new_ext": sum(1 for r in recent if r[1] == "renamed" and r[2]),
                 "new_exts": sorted({r[3] for r in recent if r[1] == "renamed" and r[2] and r[3]})[:6]}
        folders = [str(f) for f in self.folders.values() if f]
        # Events that land just after a freeze were written before it: they belong to the
        # program already frozen. Blaming the next-heaviest writer would freeze an innocent one.
        held = self._recently_frozen()
        if held:
            suspect, candidates = held, [held]
        else:
            candidates = blame(self.sampler, folders)
            suspect = candidates[0] if candidates else None

        confident = any(e["kind"] == "renamed" or (e.get("entropy_after") or 0) >= ENCRYPTED_ENTROPY for e in events)
        # A mass rename to a ransomware extension, or one plus a ransom note, is just as telling.
        from_ext = set(burst["new_exts"]) & RANSOM_EXTENSIONS
        if burst["renamed_new_ext"] >= 10 and (from_ext or notes):
            confident = True
        contained, note = False, None
        if held:
            contained, note = True, f"{held.get('name')} (PID {held.get('pid')}) was already frozen by Sentinel"
        elif suspect and self.auto_suspend and confident:
            contained, note = freeze(suspect)
            if contained:
                self.frozen[suspect["pid"]] = (time.time(), suspect)
        elif suspect and not confident:
            note = "not frozen automatically: the change did not look like encryption"
        print(f"[Tripwire] HIT: {len(events)} decoy(s) | suspect {suspect['name'] + ' pid ' + str(suspect['pid']) if suspect else 'unknown'}"
              f" | {note or ''}")

        clean = lambda d: {k: v for k, v in (d or {}).items() if not k.startswith("_")} or None  # noqa: E731
        payload = {"decoy_events": events, "decoys_total": len(self.decoy_index), "burst": burst,
                   "ransom_notes": notes, "suspect": clean(suspect),
                   "other_candidates": [clean(c) for c in candidates[1:4]],
                   "contained": contained, "contain_note": note}
        try:
            self.report_cb(payload)
        except Exception as exc:
            print(f"[Tripwire] Report failed: {exc}")
        self._schedule_rearm()

    def _recently_frozen(self, within_s: float = 60.0) -> dict | None:
        now = time.time()
        for pid, (when, suspect) in sorted(self.frozen.items(), key=lambda kv: -kv[1][0]):
            if now - when > within_s:
                continue
            try:
                p = psutil.Process(pid)
                if p.name().lower() == (suspect.get("name") or "").lower() and p.status() == psutil.STATUS_STOPPED:
                    return suspect
            except psutil.Error:
                pass
        self.frozen = {k: v for k, v in self.frozen.items() if now - v[0] <= within_s}
        return None

    def _schedule_rearm(self):
        if self.rearm_timer:
            self.rearm_timer.cancel()
        self.rearm_timer = threading.Timer(8.0, self.rearm)
        self.rearm_timer.daemon = True
        self.rearm_timer.start()

    def rearm(self):
        with self.lock:
            self.quiet_until = time.time() + 3.0
            self.manifest = plant(self.folders)
            self.decoy_index = dict(self.manifest.get("decoys", {}))
            self.quiet_until = time.time() + 2.0
        print("[Tripwire] Re-armed: damaged decoys rewritten.")
        self.send_status()


def main(argv: list[str]) -> int:
    if "--remove" in argv:
        print(f"Removed {remove_all()} decoy file(s).")
        return 0
    m = load_manifest()
    decoys = m.get("decoys", {})
    if not decoys:
        print("No decoys planted. They are planted when the Sentinel agent starts.")
        return 0
    for e in decoys.values():
        p = Path(e["path"])
        state = "intact" if p.is_file() and sha256_of(p) == e.get("sha256") else "CHANGED/MISSING"
        print(f"{state:16} {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
