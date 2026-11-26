import sys
import time
from pathlib import Path
import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

SUSPICIOUS_SPAWN_PATTERNS = {
    ("winword.exe", "cmd.exe"), ("winword.exe", "powershell.exe"),
    ("excel.exe", "cmd.exe"), ("excel.exe", "powershell.exe"),
    ("outlook.exe", "cmd.exe"), ("outlook.exe", "powershell.exe"),
}

CPU_ALERT_THRESHOLD_PERCENT = 80.0
CPU_SUSTAINED_SECONDS = 10
_high_cpu_since = {}


def _check_spawn_pattern(proc: psutil.Process):
    try:
        parent = proc.parent()
        if parent is None:
            return None
        pair = (parent.name().lower(), proc.name().lower())
        if pair in SUSPICIOUS_SPAWN_PATTERNS:
            return {"reason": f"'{parent.name()}' (pid {parent.pid}) spawned '{proc.name()}' "
                               f"(pid {proc.pid}) -- a pattern associated with macro-based malware"}
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return None


def _check_sustained_cpu(proc: psutil.Process):
    try:
        cpu = proc.cpu_percent(interval=0.1)
        pid = proc.pid
        now = time.time()
        if cpu >= CPU_ALERT_THRESHOLD_PERCENT:
            if pid not in _high_cpu_since:
                _high_cpu_since[pid] = now
            elif now - _high_cpu_since[pid] >= CPU_SUSTAINED_SECONDS:
                return {"reason": f"'{proc.name()}' (pid {pid}) sustained {cpu:.0f}% CPU for over {CPU_SUSTAINED_SECONDS}s"}
        else:
            _high_cpu_since.pop(pid, None)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return None


def scan_processes_once() -> list[dict]:
    findings = []
    for proc in psutil.process_iter(["pid", "name"]):
        spawn_finding = _check_spawn_pattern(proc)
        if spawn_finding:
            findings.append({"type": "suspicious_spawn", **spawn_finding})
        cpu_finding = _check_sustained_cpu(proc)
        if cpu_finding:
            findings.append({"type": "sustained_high_cpu", **cpu_finding})
    return findings


def _raise_alert(finding: dict):
    from app.services.alerting import publish_alert
    print(f"[Sentinel Process Monitor] ALERT ({finding['type']}): {finding['reason']}")
    score = 65.0 if finding["type"] == "suspicious_spawn" else 40.0
    level = "high" if finding["type"] == "suspicious_spawn" else "moderate"
    publish_alert("process_anomaly", finding["reason"][:80], score, level, finding["reason"])


def run_monitor(poll_interval_seconds: int = 5):
    print("[Sentinel Process Monitor] Watching running processes...")
    try:
        while True:
            findings = scan_processes_once()
            for f in findings:
                _raise_alert(f)
            time.sleep(poll_interval_seconds)
    except KeyboardInterrupt:
        print("[Sentinel Process Monitor] Stopped.")


if __name__ == "__main__":
    run_monitor()
