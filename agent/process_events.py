"""Process-creation events for the Sentinel agent.

Polling the process list every few seconds misses anything that starts and
exits in between, which is exactly how droppers and one-shot commands behave.
This module asks Windows to *tell* the agent when a process starts:

  1. kernel-trace   Win32_ProcessStartTrace. Backed by the kernel, catches every
                    process however short-lived. Needs administrator rights.
  2. wmi-events     __InstanceCreationEvent on Win32_Process, checked by WMI
                    every 0.5 s. No admin needed. The command line and path are
                    captured at the moment of detection, even if the process
                    exits right after.
  3. polling        Last resort (no pywin32 / WMI broken): a 2-second snapshot diff.

The watcher picks the best mode that works and reports it in ``mode``.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

import psutil

WBEM_E_TIMED_OUT = -2147209215          # 0x80043001: NextEvent timed out, keep waiting
WMI_INTERVAL = 0.5                      # seconds between WMI's own checks (wmi-events mode)
POLL_INTERVAL = 2.0


@dataclass
class NewProcess:
    pid: int
    name: str
    ppid: int | None = None
    cmdline: str | None = None
    exe: str | None = None
    source: str = "unknown"
    seen_at: float = field(default_factory=time.time)


def _get(obj, attr, default=None):
    try:
        value = getattr(obj, attr)
    except Exception:
        return default
    return default if value is None else value


def from_target_instance(ti) -> NewProcess:
    """Win32_Process instance (wmi-events mode) -> NewProcess."""
    return NewProcess(
        pid=int(_get(ti, "ProcessId", 0) or 0),
        name=str(_get(ti, "Name", "") or ""),
        ppid=int(_get(ti, "ParentProcessId", 0) or 0) or None,
        cmdline=_get(ti, "CommandLine"),
        exe=_get(ti, "ExecutablePath"),
        source="wmi-events",
    )


def from_start_trace(evt) -> NewProcess:
    """Win32_ProcessStartTrace event (kernel-trace mode) -> NewProcess, enriched if still alive."""
    np = NewProcess(
        pid=int(_get(evt, "ProcessID", 0) or 0),
        name=str(_get(evt, "ProcessName", "") or ""),
        ppid=int(_get(evt, "ParentProcessID", 0) or 0) or None,
        source="kernel-trace",
    )
    try:   # the trace has no command line; read it now if the process still exists
        p = psutil.Process(np.pid)
        np.cmdline = " ".join(p.cmdline()) or None
        np.exe = p.exe() or None
    except (psutil.Error, OSError):
        pass
    return np


class ProcessEventWatcher:
    """Calls ``callback(NewProcess)`` for every process that starts."""

    def __init__(self, callback, log=print, prefer_trace: bool = True):
        self.callback = callback
        self.log = log
        self.prefer_trace = prefer_trace
        self.mode = "starting"
        self.events = 0
        self.errors = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()

    # -- lifecycle ---------------------------------------------------------
    def start(self, wait: float = 10.0) -> str:
        self._thread = threading.Thread(target=self._run, name="sentinel-process-events", daemon=True)
        self._thread.start()
        self._ready.wait(wait)
        return self.mode

    def stop(self) -> None:
        self._stop.set()

    def _emit(self, np: NewProcess) -> None:
        if not np.pid or not np.name:
            return
        self.events += 1
        try:
            self.callback(np)
        except Exception as exc:   # a bad callback must never kill the watcher
            self.errors += 1
            self.log(f"[Process-Events] handler error: {exc}")

    # -- modes -------------------------------------------------------------
    def _run(self) -> None:
        try:
            import pythoncom
            import pywintypes
            import win32com.client
        except Exception:
            self.log("[Process-Events] pywin32 not available, falling back to polling")
            return self._poll()

        pythoncom.CoInitialize()
        try:
            wmi = win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")
            queries = []
            if self.prefer_trace:
                queries.append(("kernel-trace", "SELECT * FROM Win32_ProcessStartTrace", from_start_trace, False))
            queries.append(("wmi-events",
                            f"SELECT * FROM __InstanceCreationEvent WITHIN {WMI_INTERVAL} WHERE TargetInstance ISA 'Win32_Process'",
                            lambda e: from_target_instance(e.TargetInstance), True))

            for mode, query, convert, _ in queries:
                try:
                    watcher = wmi.ExecNotificationQuery(query)
                    # Access problems surface on the first NextEvent, so probe once.
                    try:
                        first = watcher.NextEvent(200)
                    except pywintypes.com_error as exc:
                        if exc.hresult != WBEM_E_TIMED_OUT and _hresult(exc) != WBEM_E_TIMED_OUT:
                            raise
                        first = None
                except pywintypes.com_error as exc:
                    self.log(f"[Process-Events] {mode} unavailable ({_describe(exc)}), trying next mode")
                    continue

                self.mode = mode
                self._ready.set()
                self.log(f"[Process-Events] watching new processes via {mode}"
                         + (" (every process, however short)" if mode == "kernel-trace" else f" (WMI checks every {WMI_INTERVAL}s)"))
                if first is not None:
                    self._emit(convert(first))
                while not self._stop.is_set():
                    try:
                        evt = watcher.NextEvent(1000)
                    except pywintypes.com_error as exc:
                        if _hresult(exc) == WBEM_E_TIMED_OUT:
                            continue
                        self.log(f"[Process-Events] {mode} stopped ({_describe(exc)}), falling back to polling")
                        break
                    self._emit(convert(evt))
                else:
                    return
                break
        except Exception as exc:
            self.log(f"[Process-Events] WMI failed ({exc}), falling back to polling")
        finally:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass
        if not self._stop.is_set():
            self._poll()

    def _poll(self) -> None:
        self.mode = "polling"
        # Take the baseline BEFORE announcing readiness: the snapshot can take
        # seconds on Windows, and anything that starts during it must not be
        # mistaken for a process that was already running.
        known = {(p.pid, _ctime(p)) for p in psutil.process_iter()}
        self._ready.set()
        self.log(f"[Process-Events] polling every {POLL_INTERVAL}s (short-lived processes may be missed)")
        while not self._stop.is_set():
            time.sleep(POLL_INTERVAL)
            current = {}
            for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline"]):
                current[(p.pid, _ctime(p))] = p
            for key, p in current.items():
                if key not in known:
                    info = p.info
                    self._emit(NewProcess(pid=info["pid"], name=info["name"] or "", ppid=info.get("ppid"),
                                          cmdline=" ".join(info.get("cmdline") or []) or None,
                                          exe=info.get("exe"), source="polling"))
            known = set(current)


def _ctime(p) -> float:
    try:
        return p.create_time()
    except (psutil.Error, OSError):
        return 0.0


def _hresult(exc) -> int | None:
    """The real WMI error code lives in excepinfo[5] for COM exceptions."""
    try:
        code = exc.excepinfo[5] if exc.excepinfo else None
        return code if code is not None else exc.hresult
    except Exception:
        return getattr(exc, "hresult", None)


def _describe(exc) -> str:
    code = _hresult(exc)
    if code in (-2147217405, -2147024891):   # WBEM_E_ACCESS_DENIED, E_ACCESSDENIED
        return "needs administrator rights"
    return f"error 0x{(code or 0) & 0xFFFFFFFF:08X}"


if __name__ == "__main__":   # quick manual check: python process_events.py
    w = ProcessEventWatcher(lambda np: print(f"  + {np.name} pid={np.pid} parent={np.ppid} via {np.source}: {(np.cmdline or '')[:90]}"))
    print("mode:", w.start())
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        w.stop()
