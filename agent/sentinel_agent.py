"""
================================================================================
SENTINEL UNIFIED AUTO-MONITOR AGENT
================================================================================
Automatically grabs:
  1. FILES:   Watches Downloads, Desktop, and project folders for new/modified files.
  2. URLS:    Monitors the Windows clipboard; automatically scans copied URLs.
  3. PROCESS: Continuously checks running processes for suspicious spawns & high CPU.
  4. NETWORK: Checks active connections against known C2 ports.

NOTIFICATIONS:
  Displays an immediate on-screen floating alert card directly on your laptop
  screen via toast_popup.py + audio chime.
  Works reliably across Windows 10/11 without needing special permissions!

Usage:
  python agent/sentinel_agent.py
================================================================================
"""

import sys
import os
import io

# Fix Windows console CP1252 / Unicode encoding crashes
if sys.platform == "win32":
    # Under pythonw.exe (background launch) there is no console: stdout and
    # stderr are None, so route prints to a log file instead of crashing.
    if sys.stdout is None or sys.stderr is None:
        _log_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
        os.makedirs(_log_dir, exist_ok=True)
        _log = open(os.path.join(_log_dir, "agent.log"), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stdout or _log
        sys.stderr = sys.stderr or _log
    else:
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True)
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace", line_buffering=True)

import time
import re
import ctypes
import threading
import subprocess
from pathlib import Path

import requests
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Load the shared agent key from the backend environment file so the agent can
# authenticate without a secret being embedded in source control.
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent.parent / "backend" / ".env")
except Exception:
    pass

# Reuse the backend's pure analysis modules so the agent and server judge a
# process or connection identically (no duplicated rules to drift apart).
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
from app.services.network_analysis import analyze_connection, is_internal  # noqa: E402
from app.services.process_analysis import analyze_process  # noqa: E402

# Event-driven process monitoring (kernel trace / WMI events, polling fallback).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from process_events import NewProcess, ProcessEventWatcher  # noqa: E402
import tripwire  # noqa: E402
from browser_history import HistoryWatcher  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402

BACKEND_URL = os.getenv("SENTINEL_API", "http://localhost:8000")
AGENT_API_KEY = os.getenv("AGENT_API_KEY", "")
AGENT_HEADERS = {"X-Agent-Key": AGENT_API_KEY} if AGENT_API_KEY else {}
TOAST_SCRIPT = str(Path(__file__).parent / "toast_popup.py")

# Folders to watch for newly created or downloaded files
# The project's own folders are deliberately NOT watched: the backend rewrites
# its JSON caches there, which would make the agent scan its own output (and
# .env) in a loop.
# Ask Windows where Downloads and Desktop really are: with OneDrive folder backup
# the Desktop lives under OneDrive, not C:\Users\<you>\Desktop.
WATCH_FOLDERS = [str(p) for p in (tripwire.known_folder("downloads"), tripwire.known_folder("desktop")) if p]

# Never scan these: temp/partial downloads and files Sentinel itself writes.
SKIP_SUFFIXES = (".tmp", ".crdownload", ".part", ".partial", ".log", ".db",
                 ".sqlite", ".lnk", ".ini")
SKIP_NAMES = {".env", "desktop.ini", "thumbs.db"}
DEBOUNCE_SECONDS = 10.0
_recent_scans: dict[str, float] = {}
_recent_lock = threading.Lock()

# Only these risk levels trigger a desktop popup.
NOTIFY_LEVELS = ("high", "critical")


# ==============================================================================
# ON-SCREEN LAPTOP NOTIFICATION ENGINE
# ==============================================================================

def send_windows_notification(title: str, target: str, score: float = 0, level: str = "high", reason: str = ""):
    """
    Launches toast_popup.py in its own process.
    Floats on top of all windows at the bottom-right corner of the laptop screen.
    """
    clean_title = str(title).replace('"', "'")
    clean_target = str(target).replace('"', "'")
    clean_reason = str(reason).replace('"', "'")
    
    print(f"\n>>> [LAPTOP SCREEN ALERT] {clean_title} -> {clean_target} [{level.upper()} {score}/100]")
    try:
        subprocess.Popen(
            [sys.executable, TOAST_SCRIPT, clean_title, clean_target, str(score), str(level), clean_reason],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as e:
        print(f"[Notifier Launch Error] {e}")


# ==============================================================================
# 1. AUTO FILE WATCHER
# ==============================================================================

class SentinelFileHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        self._analyze_file(event.src_path)

    def on_modified(self, event):
        if event.is_directory:
            return
        self._analyze_file(event.src_path)

    def _analyze_file(self, file_path_str: str):
        file_path = Path(file_path_str)
        name_lower = file_path.name.lower()
        if (
            file_path.name.startswith("~")
            or name_lower in SKIP_NAMES
            or name_lower.endswith(SKIP_SUFFIXES)
            or tripwire.is_decoy(file_path)
        ):
            return

        # Debounce: one save usually fires several created/modified events.
        now = time.time()
        with _recent_lock:
            if now - _recent_scans.get(str(file_path), 0) < DEBOUNCE_SECONDS:
                return
            _recent_scans[str(file_path)] = now
            if len(_recent_scans) > 2000:
                cutoff = now - DEBOUNCE_SECONDS
                for key in [k for k, t in _recent_scans.items() if t < cutoff]:
                    del _recent_scans[key]

        time.sleep(1.0)
        try:
            if not file_path.exists() or file_path.stat().st_size == 0:
                return
        except OSError:
            return

        print(f"\n[Auto-File] Intercepted new file: {file_path.name}")
        try:
            with open(file_path, "rb") as f:
                res = requests.post(
                    f"{BACKEND_URL}/scan/file",
                    files={"file": (file_path.name, f)},
                    data={"source_path": str(file_path.resolve())},
                    headers=AGENT_HEADERS,
                    timeout=20,
                )
            if res.status_code == 200:
                data = res.json()
                score = data.get("risk_score", 0)
                level = data.get("risk_level", "low")
                reason = data.get("reasoning", "")
                print(f"[Auto-File] Completed: {file_path.name} -> Score: {score}/100 [{level.upper()}]")
                # Only high/critical findings interrupt the user. Everything
                # else is still recorded and visible on the dashboard. A repeat
                # detection of the same file does not pop up again.
                if level in NOTIFY_LEVELS and not data.get("duplicate") and not data.get("trusted"):
                    send_windows_notification("Sentinel Threat Detected", file_path.name, score, level, reason)
            else:
                print(f"[Auto-File] Backend returned status code: {res.status_code}")
        except Exception as e:
            print(f"[Auto-File] Scan error: {e}")


def start_file_watcher():
    observer = Observer()
    handler = SentinelFileHandler()
    count = 0
    for folder in WATCH_FOLDERS:
        if os.path.exists(folder):
            try:
                observer.schedule(handler, folder, recursive=False)
                print(f"[Auto-File] Watching folder: {folder}")
                count += 1
            except Exception as e:
                print(f"[Auto-File] Notice: Could not watch {folder}: {e}")
    if count > 0:
        observer.start()
    return observer


# ==============================================================================
# 2. AUTO URL MONITOR (CLIPBOARD GRABBER)
# ==============================================================================

CF_UNICODETEXT = 13
user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

# On 64-bit Windows ctypes defaults these return types to c_int, which silently
# truncates the 64-bit clipboard handle/pointer. The truncated pointer then
# crashes the whole agent with an Access Violation (0xC0000005) as soon as the
# clipboard is read. Declare the real types so the full pointer is preserved.
user32.OpenClipboard.argtypes = [ctypes.c_void_p]
user32.OpenClipboard.restype = ctypes.c_int
user32.GetClipboardData.argtypes = [ctypes.c_uint]
user32.GetClipboardData.restype = ctypes.c_void_p
user32.CloseClipboard.argtypes = []
user32.CloseClipboard.restype = ctypes.c_int
kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
kernel32.GlobalLock.restype = ctypes.c_void_p
kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
kernel32.GlobalUnlock.restype = ctypes.c_void_p


def get_clipboard_text():
    """Reads clipboard text using Win32 API with retry fallback."""
    for _ in range(6):
        if user32.OpenClipboard(0):
            break
        time.sleep(0.04)
    else:
        return None

    try:
        h = user32.GetClipboardData(CF_UNICODETEXT)
        if not h:
            return None
        p = kernel32.GlobalLock(h)
        if not p:
            return None
        text = ctypes.c_wchar_p(p).value
        kernel32.GlobalUnlock(h)
        return text
    except Exception:
        return None
    finally:
        user32.CloseClipboard()


def run_url_grabber():
    print("[Auto-URL] Monitoring clipboard for copied URLs...")
    last_clip = ""
    url_regex = re.compile(r"(https?://[^\s<>\"']+|www\.[a-zA-Z0-9-]+\.[a-zA-Z]{2,}[^\s<>\"']*)", re.IGNORECASE)

    while True:
        try:
            current = get_clipboard_text()
            if current and current.strip() and current != last_clip:
                last_clip = current
                raw_text = current.strip()
                matches = url_regex.findall(raw_text)

                if not matches and re.match(r"^[a-zA-Z0-9-]+\.(com|xyz|org|net|io|top|info|tk|gq)(/[^\s]*)?$", raw_text, re.IGNORECASE):
                    matches = [raw_text]

                for raw_url in set(matches):
                    url = raw_url if raw_url.startswith(("http://", "https://")) else f"http://{raw_url}"
                    print(f"\n[Auto-URL] Grabbed URL from clipboard: {url}")
                    try:
                        res = requests.post(
                            f"{BACKEND_URL}/scan/url",
                            json={"url": url, "source": "clipboard"},
                            headers=AGENT_HEADERS,
                            timeout=15,
                        )
                        if res.status_code == 200:
                            data = res.json()
                            score = data.get("risk_score", 0)
                            level = data.get("risk_level", "low")
                            reason = data.get("reasoning", "")
                            print(f"[Auto-URL] Completed: {url} -> Score: {score}/100 [{level.upper()}]")
                            if level in NOTIFY_LEVELS and not data.get("duplicate") and not data.get("trusted"):
                                send_windows_notification("Sentinel URL Threat", url, score, level, reason)
                    except Exception as err:
                        print(f"[Auto-URL] Scan request error: {err}")
        except Exception:
            pass
        time.sleep(0.8)


# ==============================================================================
# 3. AUTO PROCESS MONITOR  (event-driven; context: parent chain, command line, path)
# ==============================================================================
#
# Windows notifies the agent the moment a process starts (see process_events.py):
# kernel-trace when running as administrator (catches everything), otherwise
# WMI creation events checked every 0.5 s. A slow safety sweep every 60 s
# catches anything an event source might have dropped.

REPORT_MIN_SCORE = 25.0   # only suspicious activity is sent to the backend
SAFETY_SWEEP_SECONDS = 60

_proc_seen: dict = {}            # (pid, name) -> first time seen
_proc_lock = threading.Lock()
_report_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="sentinel-report")
PROCESS_WATCHER = None


def _process_chain(ppid):
    """Names of the parent, grandparent, ... (nearest first)."""
    names, cur, guard = [], ppid, set()
    while cur and cur not in guard and len(names) < 6:
        guard.add(cur)
        try:
            p = psutil.Process(cur)
            names.append((p.name() or "").lower())
            cur = p.ppid()
        except (psutil.Error, OSError):
            break
    return names


def _report_process(pid, name, parent_name, cmd, exe, result):
    print(f"\n[Auto-Process] Suspicious: {name} (PID {pid}) score {result['score']}: {result['reasoning'][:140]}")
    try:
        res = requests.post(
            f"{BACKEND_URL}/scan/process",
            json={
                "process_name": name,
                "parent_process": parent_name or None,
                "pid": pid,
                "command_line": (cmd or "")[:8000] or None,
                "exe_path": exe,
            },
            headers=AGENT_HEADERS,
            timeout=20,
        )
        if res.status_code == 200:
            data = res.json()
            if data.get("risk_level") in NOTIFY_LEVELS and not data.get("duplicate") and not data.get("trusted"):
                send_windows_notification(
                    "Sentinel Process Alert", name,
                    data.get("risk_score", 0), data["risk_level"], data.get("reasoning", ""),
                )
        else:
            print(f"[Auto-Process] Backend returned status {res.status_code}")
    except Exception as err:
        print(f"[Auto-Process] Scan request error: {err}")


def handle_new_process(np, chain=None):
    """Analyse one newly started process (called from the event watcher thread).

    ``chain`` (parent, grandparent, ...) may be supplied by a sweep that already
    has the whole process table; otherwise it is looked up live.
    """
    name = np.name or ""
    key = (np.pid, name.lower())
    with _proc_lock:
        if key in _proc_seen:
            return
        _proc_seen[key] = time.time()

    cmd, exe = np.cmdline, np.exe
    if (not cmd or not exe) and np.source != "sweep":   # enrich live events that lacked details
        try:
            p = psutil.Process(np.pid)
            cmd = cmd or " ".join(p.cmdline())
            exe = exe or p.exe()
        except (psutil.Error, OSError):
            pass

    if chain is None:
        chain = _process_chain(np.ppid) if np.ppid else []
    parent_name = chain[0] if chain else ""
    result = analyze_process(name, parent_name, cmd or "", exe, ancestors=chain[1:])
    if result["score"] < REPORT_MIN_SCORE:
        return
    # Report off the watcher thread so a slow backend never delays the next event.
    _report_pool.submit(_report_process, np.pid, name, parent_name, cmd, exe, result)


def _sweep():
    """Check every running process once (startup, then the periodic safety net)."""
    alive = set()
    table = [p.info for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"])]
    names = {i["pid"]: (i["name"] or "").lower() for i in table}
    parents = {i["pid"]: i.get("ppid") or 0 for i in table}

    def chain_of(pid):   # parent chain from the snapshot: no extra Windows calls
        out, cur, guard = [], parents.get(pid, 0), {pid}
        while cur and cur not in guard and len(out) < 6:
            guard.add(cur)
            out.append(names.get(cur, ""))
            cur = parents.get(cur, 0)
        return out

    for info in table:
        alive.add((info["pid"], (info["name"] or "").lower()))
        handle_new_process(NewProcess(pid=info["pid"], name=info["name"] or "", ppid=info.get("ppid"),
                                      cmdline=" ".join(info.get("cmdline") or []) or None,
                                      exe=info.get("exe"), source="sweep"), chain=chain_of(info["pid"]))
    with _proc_lock:   # forget exited processes (also handles PID reuse)
        for k in [k for k in _proc_seen if k not in alive and time.time() - _proc_seen[k] > 30]:
            _proc_seen.pop(k, None)


def run_process_monitor():
    global PROCESS_WATCHER
    print("[Auto-Process] Checking programs already running...")
    try:
        _sweep()
    except Exception as e:
        print(f"[Auto-Process] Initial sweep error: {e}")

    PROCESS_WATCHER = ProcessEventWatcher(handle_new_process, log=print)
    mode = PROCESS_WATCHER.start()
    print(f"[Auto-Process] Live process monitoring: {mode}"
          + ("" if mode == "kernel-trace" else "  (run as administrator to catch even sub-second processes)"))

    while True:
        time.sleep(SAFETY_SWEEP_SECONDS)
        try:
            _sweep()
        except Exception as e:
            print(f"[Auto-Process] Safety sweep error: {e}")


# ==============================================================================
# 4. AUTO NETWORK MONITOR  (process context + beacon detection)
# ==============================================================================

def compute_beacon(times):
    """Regular connection timing: returns {count, mean_interval, cv} or None."""
    if len(times) < 6:
        return None
    gaps = [b - a for a, b in zip(times, times[1:])]
    mean = sum(gaps) / len(gaps)
    if mean < 10:
        return None   # faster than our polling resolution can judge
    var = sum((g - mean) ** 2 for g in gaps) / len(gaps)
    return {"count": len(times), "mean_interval": round(mean, 1), "cv": round((var ** 0.5) / mean, 3)}


def run_network_monitor():
    print("[Auto-Network] Analysing connections (port, process, beaconing)...")
    known = set()                 # connections already counted
    history = {}                  # (process, ip, port) -> [first-seen times of each new connection]
    reported = {}                 # (process, ip, port) -> highest score already reported

    while True:
        try:
            now = time.time()
            proc_info = {}
            for p in psutil.process_iter(["pid", "name", "exe"]):
                proc_info[p.info["pid"]] = (p.info["name"] or "", p.info.get("exe") or "")

            live = set()
            for conn in psutil.net_connections(kind="inet"):
                try:
                    if not (conn.raddr and conn.status == "ESTABLISHED"):
                        continue
                    dest_ip, dest_port = conn.raddr
                    ckey = (conn.laddr, conn.raddr, conn.pid)
                    live.add(ckey)
                    pname, ppath = proc_info.get(conn.pid, ("", ""))
                    hkey = (pname.lower(), dest_ip, dest_port)

                    if ckey not in known:
                        known.add(ckey)
                        times = history.setdefault(hkey, [])
                        times.append(now)
                        del times[:-20]

                    if is_internal(dest_ip):
                        continue
                    beacon = compute_beacon(history.get(hkey, []))
                    result = analyze_connection(dest_ip, dest_port, "TCP", process_name=pname,
                                                process_path=ppath, beacon=beacon)
                    if result["score"] < REPORT_MIN_SCORE or result["score"] <= reported.get(hkey, 0) + 5:
                        continue
                    reported[hkey] = result["score"]

                    print(f"\n[Auto-Network] Suspicious: {pname or '?'} -> {dest_ip}:{dest_port} score {result['score']}: {result['reasoning'][:140]}")
                    try:
                        res = requests.post(
                            f"{BACKEND_URL}/scan/network",
                            json={
                                "destination_ip": dest_ip,
                                "destination_port": dest_port,
                                "process_name": pname or None,
                                "process_path": ppath or None,
                                "beacon": beacon,
                            },
                            headers=AGENT_HEADERS,
                            timeout=20,
                        )
                        if res.status_code == 200:
                            data = res.json()
                            if data.get("risk_level") in NOTIFY_LEVELS and not data.get("duplicate") and not data.get("trusted"):
                                send_windows_notification(
                                    "Sentinel Network Alert", f"{pname or 'a program'} -> {dest_ip}:{dest_port}",
                                    data.get("risk_score", 0), data["risk_level"], data.get("reasoning", ""),
                                )
                        else:
                            print(f"[Auto-Network] Backend returned status {res.status_code}")
                    except Exception as err:
                        print(f"[Auto-Network] Scan request error: {err}")
                except Exception:
                    continue

            known &= live
            # Drop stale history so memory stays bounded.
            for k in [k for k, t in history.items() if t and now - t[-1] > 1800]:
                history.pop(k, None)
                reported.pop(k, None)
        except Exception as e:
            print(f"[Auto-Network] Monitor error: {e}")
        time.sleep(5.0)


# ==============================================================================
# 4b. WEBSITES YOU VISIT (browser history)
# ==============================================================================

def check_visited(url: str, browser: str):
    res = requests.post(f"{BACKEND_URL}/scan/url", json={"url": url, "source": "browser", "browser": browser},
                        headers=AGENT_HEADERS, timeout=30)
    if res.status_code != 200:
        print(f"[Auto-Browse] Backend returned status {res.status_code} for {url}")
        return
    data = res.json()
    level = data.get("risk_level", "low")
    print(f"[Auto-Browse] {browser}: {url} -> {data.get('risk_score', 0)}/100 [{level.upper()}]")
    if level in NOTIFY_LEVELS and not data.get("duplicate") and not data.get("trusted"):
        send_windows_notification("Dangerous website visited", url, data.get("risk_score", 0), level,
                                  f"You opened this in {browser}. " + data.get("reasoning", ""))


def start_browser_watch():
    if os.getenv("SENTINEL_BROWSER_HISTORY", "1") == "0":
        print("[Auto-Browse] Disabled (SENTINEL_BROWSER_HISTORY=0).")
        return None
    pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="browse-check")
    watcher = HistoryWatcher(lambda url, browser: pool.submit(check_visited, url, browser))
    watcher.start()
    return watcher


# ==============================================================================
# 5. RANSOMWARE TRIPWIRE
# ==============================================================================

def _tripwire_report(payload: dict):
    res = requests.post(f"{BACKEND_URL}/scan/tripwire", json=payload, headers=AGENT_HEADERS, timeout=20)
    if res.status_code != 200:
        print(f"[Tripwire] Backend returned status {res.status_code}: {res.text[:200]}")
        return
    data = res.json()
    print(f"[Tripwire] Case filed: {data.get('target')} -> {data.get('risk_score')}/100 [{str(data.get('risk_level')).upper()}]")
    if data.get("risk_level") in ("moderate", "high", "critical") and not data.get("duplicate") and not data.get("trusted"):
        frozen = " Sentinel froze it." if payload.get("contained") else ""
        send_windows_notification("Ransomware Tripwire", data.get("target", "unknown program"),
                                  data.get("risk_score", 0), data.get("risk_level", "high"),
                                  "A hidden decoy file was tampered with, the way ransomware encrypts documents." + frozen)


def _tripwire_status(status: dict):
    requests.post(f"{BACKEND_URL}/scan/tripwire/status", json=status, headers=AGENT_HEADERS, timeout=10)


def start_tripwire():
    if os.getenv("SENTINEL_TRIPWIRE", "1") == "0":
        print("[Tripwire] Disabled (SENTINEL_TRIPWIRE=0).")
        return None
    try:
        wire = tripwire.Tripwire(_tripwire_report, _tripwire_status,
                                 auto_suspend=os.getenv("SENTINEL_TRIPWIRE_FREEZE", "1") != "0").start()
    except Exception as exc:
        print(f"[Tripwire] Could not start: {exc}")
        return None

    def heartbeat():
        while True:
            time.sleep(60)
            wire.send_status()
    threading.Thread(target=heartbeat, daemon=True, name="tripwire-heartbeat").start()
    return wire


# ==============================================================================
# MAIN RUNNER
# ==============================================================================

def main():
    print("=" * 70)
    print("        SENTINEL AUTOMATIC SYSTEM MONITORING AGENT")
    print("=" * 70)
    print(f"Backend Target: {BACKEND_URL}")
    print(f"Authentication:  {'agent API key' if AGENT_HEADERS else 'MISSING AGENT_API_KEY (scan requests will be rejected)'}")
    print("Active Monitors: [Files, URLs/Clipboard, Visited websites, Processes, Network, Ransomware tripwire]")
    print("Screen Alerts:   Direct Floating Dark-Mode Card + Audio Chime")
    print("=" * 70)

    if not AGENT_HEADERS:
        print("\n[Sentinel Agent] WARNING: no AGENT_API_KEY found in backend/.env.")
        print("  The backend now requires authentication for scan endpoints.")
        print("  Add AGENT_API_KEY=<random-string> to backend/.env and restart the agent.")

    # One startup confirmation so the user knows protection is on. Set
    # SENTINEL_QUIET=1 to suppress it (e.g. when auto-started at login).
    if os.getenv("SENTINEL_QUIET") != "1":
        send_windows_notification(
            "Sentinel Protection Active",
            "Your Laptop System",
            0,
            "low",
            "Sentinel is watching Files, Clipboard URLs, Processes & Network."
        )

    observer = start_file_watcher()

    t_url = threading.Thread(target=run_url_grabber, daemon=True)
    t_url.start()

    t_proc = threading.Thread(target=run_process_monitor, daemon=True)
    t_proc.start()

    t_net = threading.Thread(target=run_network_monitor, daemon=True)
    t_net.start()

    wire = start_tripwire()
    browse = start_browser_watch()

    print("\n[Sentinel Agent] Auto-monitoring active and running.")
    print("  -> Copy ANY URL (e.g. http://paypa1-security.xyz/login) to trigger URL alert")
    print("  -> Create ANY file in Downloads or Desktop to trigger File alert")
    print("  -> Press Ctrl+C in this terminal to stop.")
    print("=" * 70 + "\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[Sentinel Agent] Stopping monitors...")
        if observer:
            observer.stop()
            observer.join()
        if wire:
            wire.stop()
        if browse:
            browse.stop()
        print("[Sentinel Agent] Stopped.")


if __name__ == "__main__":
    main()
