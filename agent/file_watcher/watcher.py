"""
Sentinel background agent.
Watches a target folder (e.g. Downloads) continuously. The moment a new file
appears, it's sent to the backend /scan/file endpoint for analysis -- this is
the "runs in the background and analyzes everything" piece of the system.
"""

import time
import requests
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

BACKEND_URL = "http://localhost:8000/scan/file"
WATCH_FOLDER = str(Path.home() / "Downloads")


class SentinelFileHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        file_path = Path(event.src_path)

        # Give the OS a moment to finish writing the file before reading it
        time.sleep(1)

        try:
            with open(file_path, "rb") as f:
                files = {"file": (file_path.name, f)}
                response = requests.post(BACKEND_URL, files=files, timeout=30)

            if response.status_code == 200:
                result = response.json()
                print(f"[Sentinel] Scanned {file_path.name}: "
                      f"risk={result['risk_score']} level={result['risk_level']}")
            else:
                print(f"[Sentinel] Scan failed for {file_path.name}: {response.status_code}")

        except Exception as e:
            print(f"[Sentinel] Error scanning {file_path.name}: {e}")


def run_agent():
    print(f"[Sentinel] Watching {WATCH_FOLDER} for new files...")
    event_handler = SentinelFileHandler()
    observer = Observer()
    observer.schedule(event_handler, WATCH_FOLDER, recursive=False)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()


if __name__ == "__main__":
    run_agent()
