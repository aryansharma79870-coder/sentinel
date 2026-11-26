"""Measure how many short-lived processes each monitoring method catches.

    backend\\venv\\Scripts\\python.exe agent\\measure_process_capture.py [--trials 10]

Starts harmless processes (Python sleeping for a set time, tagged on the command
line) and runs two detectors side by side on the very same processes:

  * the OLD agent method: a full process-list snapshot every 4 seconds
  * the NEW event watcher (kernel-trace when admin, otherwise WMI events)

Prints the catch rate per lifetime. Nothing harmful runs; each test process just
sleeps and exits.
"""

from __future__ import annotations

import argparse
import random
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))
from process_events import ProcessEventWatcher   # noqa: E402

LIFETIMES = [0.1, 0.3, 0.7, 1.5, 3.0, 6.0]
TAG = "sentinel-capture-probe"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=10)
    args = ap.parse_args()

    event_seen: set[str] = set()
    poll_seen: set[str] = set()
    lock = threading.Lock()

    def on_event(np):
        if TAG in (np.cmdline or ""):
            with lock:
                event_seen.add(np.cmdline.split(TAG + "-", 1)[1].split()[0])

    watcher = ProcessEventWatcher(on_event, log=lambda m: print(m))
    mode = watcher.start()

    stop = threading.Event()

    def old_poller():
        while not stop.is_set():
            for p in psutil.process_iter(["cmdline"]):
                try:
                    cmd = " ".join(p.info["cmdline"] or [])
                except Exception:
                    continue
                if TAG in cmd:
                    with lock:
                        poll_seen.add(cmd.split(TAG + "-", 1)[1].split()[0])
            stop.wait(4.0)

    threading.Thread(target=old_poller, daemon=True).start()
    time.sleep(1.5)

    plan = [(life, i) for life in LIFETIMES for i in range(args.trials)]
    random.shuffle(plan)
    print(f"Running {len(plan)} probe processes (mode: {mode}) ...")
    for life, i in plan:
        ident = f"{life}-{i}"
        subprocess.Popen([sys.executable, "-c", "import sys,time; time.sleep(float(sys.argv[1]))", str(life), f"{TAG}-{ident}"],
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        time.sleep(life + random.uniform(0.2, 0.9))
    time.sleep(6)
    stop.set()
    watcher.stop()

    print(f"\nProcess lifetime   old 4s polling   new event watcher ({mode})")
    total_old = total_new = 0
    for life in LIFETIMES:
        ids = {f"{life}-{i}" for i in range(args.trials)}
        o = len(ids & poll_seen)
        n = len(ids & event_seen)
        total_old += o
        total_new += n
        print(f"  {life:>5.1f} s          {o:>3}/{args.trials:<3} {o / args.trials:>5.0%}      {n:>3}/{args.trials:<3} {n / args.trials:>5.0%}")
    t = len(plan)
    print(f"  {'all':>7}          {total_old:>3}/{t:<3} {total_old / t:>5.0%}      {total_new:>3}/{t:<3} {total_new / t:>5.0%}")
    print("\n(The Python interpreter itself adds ~50-100 ms to each lifetime.)")


if __name__ == "__main__":
    main()
