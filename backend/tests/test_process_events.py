"""Event-driven process monitoring (agent/process_events.py)."""
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "agent"))

import process_events as pe  # noqa: E402


def test_wmi_target_instance_is_parsed():
    ti = SimpleNamespace(ProcessId=4242, Name="powershell.exe", ParentProcessId=100,
                         CommandLine="powershell -enc AAAA", ExecutablePath=r"C:\Windows\powershell.exe")
    np = pe.from_target_instance(ti)
    assert (np.pid, np.name, np.ppid, np.cmdline, np.source) == (4242, "powershell.exe", 100, "powershell -enc AAAA", "wmi-events")


def test_missing_fields_do_not_crash():
    np = pe.from_target_instance(SimpleNamespace(ProcessId=7, Name="x.exe"))
    assert np.pid == 7 and np.ppid is None and np.cmdline is None


def test_kernel_trace_event_is_parsed():
    evt = SimpleNamespace(ProcessID=999999, ProcessName="evil.exe", ParentProcessID=4)
    np = pe.from_start_trace(evt)   # process no longer exists: still reported by name
    assert np.pid == 999999 and np.name == "evil.exe" and np.source == "kernel-trace"


def test_a_failing_handler_never_kills_the_watcher():
    calls = []

    def bad(np):
        calls.append(np)
        raise RuntimeError("boom")

    w = pe.ProcessEventWatcher(bad, log=lambda m: None)
    w._emit(pe.NewProcess(pid=1, name="a.exe"))
    w._emit(pe.NewProcess(pid=2, name="b.exe"))
    assert len(calls) == 2 and w.errors == 2 and w.events == 2


def test_empty_events_are_ignored():
    got = []
    w = pe.ProcessEventWatcher(got.append, log=lambda m: None)
    w._emit(pe.NewProcess(pid=0, name=""))
    assert got == []


def test_polling_fallback_finds_new_processes(monkeypatch):
    monkeypatch.setattr(pe, "POLL_INTERVAL", 0.3)
    got = []
    w = pe.ProcessEventWatcher(got.append, log=lambda m: None)
    t = threading.Thread(target=w._poll, daemon=True)
    t.start()
    assert w._ready.wait(30), "baseline snapshot never finished"
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)", "sentinel-poll-probe"])
    try:
        deadline = time.time() + 18
        while time.time() < deadline and not any("sentinel-poll-probe" in (n.cmdline or "") for n in got):
            time.sleep(0.2)
        assert any("sentinel-poll-probe" in (n.cmdline or "") for n in got)
        assert w.mode == "polling"
    finally:
        w.stop()
        proc.kill()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows event sources")
def test_live_windows_events_catch_a_short_process():
    pytest.importorskip("win32com.client")
    got = []
    w = pe.ProcessEventWatcher(got.append, log=lambda m: None)
    mode = w.start()
    if mode == "polling":
        pytest.skip("WMI events unavailable on this machine")
    try:
        time.sleep(0.5)
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1.2)", "sentinel-event-probe"])
        proc.wait(timeout=10)
        deadline = time.time() + 6
        while time.time() < deadline and not any("sentinel-event-probe" in (n.cmdline or "") for n in got):
            time.sleep(0.2)
        hit = [n for n in got if "sentinel-event-probe" in (n.cmdline or "")]
        assert hit, f"no event for a 1.2 s process in mode {mode}"
        assert hit[0].ppid and hit[0].source in ("wmi-events", "kernel-trace")
    finally:
        w.stop()
