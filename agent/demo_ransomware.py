"""
SAFE ransomware simulator for demonstrating Sentinel's tripwire.

It behaves like ransomware on the surface, but it only ever touches:
  * its own throwaway folder:  Documents/Sentinel ransomware demo/
  * Sentinel's own decoy files (read from the tripwire manifest), which the
    agent rewrites automatically a few seconds later.
None of your real files are opened, changed or deleted.

What it does:
  1. creates 30 dummy documents in its demo folder
  2. "encrypts" them (random bytes) and renames them to .locked, quickly
  3. scrambles Sentinel's decoys the same way
  4. drops a HOW_TO_DECRYPT_FILES.txt note in its demo folder
  5. keeps "working" for a minute, so you can watch Sentinel freeze it

Usage (with the backend and agent running):
    python agent/demo_ransomware.py
    python agent/demo_ransomware.py --cleanup     remove the demo folder
"""

import os
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import tripwire  # noqa: E402

DOCS = tripwire.known_folder("documents") or Path.home() / "Documents"
DEMO = DOCS / "Sentinel ransomware demo"


def cleanup() -> None:
    if DEMO.exists():
        shutil.rmtree(DEMO, ignore_errors=True)
        print(f"Removed {DEMO}")
    else:
        print("Nothing to clean up.")


def main() -> int:
    if "--cleanup" in sys.argv:
        cleanup()
        return 0
    decoys = [Path(e["path"]) for e in tripwire.load_manifest().get("decoys", {}).values()]
    if not decoys:
        print("No tripwire decoys found. Start the Sentinel agent first (it plants them).")
        return 1

    print(f"[demo] PID {os.getpid()} - safe ransomware simulator")
    DEMO.mkdir(parents=True, exist_ok=True)
    files = []
    for i in range(30):
        f = DEMO / f"Report_{i:02d}.txt"
        f.write_text(("Quarterly report line %d\n" % i) * 8000, encoding="utf-8")
        files.append(f)
    print(f"[demo] created {len(files)} dummy documents in {DEMO}")
    time.sleep(3)

    for f in files:
        f.write_bytes(os.urandom(f.stat().st_size))
        f.rename(f.with_suffix(f.suffix + ".locked"))
        time.sleep(0.03)
    print("[demo] 'encrypted' and renamed them to .locked")

    for d in decoys:
        try:
            with open(d, "r+b") as fh:            # encrypt in place, as most ransomware does
                fh.write(os.urandom(max(2048, d.stat().st_size)))
            print(f"[demo] scrambled decoy {d.name}")
        except OSError as exc:
            print(f"[demo] could not touch {d.name}: {exc}")
        time.sleep(0.2)

    (DEMO / "HOW_TO_DECRYPT_FILES.txt").write_text(
        "This is a Sentinel demo. Nothing was really encrypted.\n", encoding="utf-8")
    print("[demo] dropped a ransom note")

    print("[demo] continuing to 'encrypt' for 60 s (Sentinel should freeze me now)...")
    for n in range(120):
        (DEMO / "progress.bin").write_bytes(os.urandom(64 * 1024))
        print(f"[demo] still running {n / 2:.1f}s", flush=True)
        time.sleep(0.5)
    print("[demo] finished without being stopped; cleaning up")
    cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
