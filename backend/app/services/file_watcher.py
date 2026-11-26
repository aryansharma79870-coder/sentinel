"""
============================================================
SENTINEL - AUTOMATIC FILE MONITOR
============================================================

This module continuously watches the Windows Downloads
folder for newly created or modified files.

When a file appears:

    Windows Downloads
            |
            v
      watchdog detects it
            |
            v
    Wait until writing finishes
            |
            v
    POST file to Sentinel
            |
            v
       /scan/file
            |
            v
    Existing Sentinel analysis
            |
            +--> SHA-256
            +--> Entropy
            +--> File type
            +--> Strings
            +--> YARA
            +--> PE analysis
            +--> VirusTotal
            |
            v
       Risk score
            |
            v
    PostgreSQL / Redis
            |
            v
       Socket.IO
            |
            v
      React Dashboard

IMPORTANT:

This watcher does NOT implement its own malware
detection logic.

It uses the existing Sentinel file-analysis endpoint.

That keeps the architecture clean:

    WATCHER = detects files

    BACKEND = analyzes files

    DASHBOARD = displays results
============================================================
"""

import os
import time
from pathlib import Path
from threading import Lock

import requests

from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


# ============================================================
# CONFIGURATION
# ============================================================

# ------------------------------------------------------------
# Folder to monitor
# ------------------------------------------------------------

# By default Sentinel watches the current Windows user's
# Downloads folder.
#
# Example:
#
# C:\Users\ASUS\Downloads
#
# You can override this with:
#
# SENTINEL_FILE_WATCH_PATH
#
# Example PowerShell:
#
# $env:SENTINEL_FILE_WATCH_PATH="C:\TestFiles"
#
# ------------------------------------------------------------

DEFAULT_WATCH_PATH = (
    Path.home()
    / "Downloads"
)

WATCH_PATH = Path(
    os.getenv(
        "SENTINEL_FILE_WATCH_PATH",
        str(DEFAULT_WATCH_PATH)
    )
).expanduser().resolve()


# ------------------------------------------------------------
# Sentinel backend
# ------------------------------------------------------------

# Existing Sentinel file-analysis endpoint.
#
# The backend already exposes:
#
#     POST /scan/file
#
# The watcher sends the detected file to that endpoint.
# ------------------------------------------------------------

SENTINEL_API_URL = os.getenv(
    "SENTINEL_FILE_SCAN_URL",
    "http://127.0.0.1:8000/scan/file"
)


# ------------------------------------------------------------
# Timing configuration
# ------------------------------------------------------------

# Wait this long before checking whether a new file is ready.
#
# This is important because when you download a large file,
# Windows may create the file first and continue writing it.
INITIAL_WAIT_SECONDS = 1.0


# Maximum time we wait for a file to become stable.
MAX_STABILITY_WAIT_SECONDS = 30.0


# How frequently we check whether the file size changed.
STABILITY_CHECK_SECONDS = 1.0


# ------------------------------------------------------------
# Request timeout
# ------------------------------------------------------------

# Maximum time allowed for one request to the Sentinel API.
API_TIMEOUT_SECONDS = 120


# ------------------------------------------------------------
# Duplicate protection
# ------------------------------------------------------------

# Windows applications can generate several filesystem events
# for the same file.
#
# We therefore remember recently submitted paths.
#
# The dictionary contains:
#
#     file path -> last submission time
#
# ------------------------------------------------------------

recently_processed = {}

recently_processed_lock = Lock()


# Do not process the same path again within this many seconds.
DUPLICATE_WINDOW_SECONDS = 10


# ============================================================
# FILE FILTERS
# ============================================================

# Temporary download files should not be scanned immediately.
#
# Examples:
#
#     .crdownload
#     .part
#     .tmp
#
# Once the browser finishes downloading, the final file normally
# receives its real extension and an event will be generated.
# ------------------------------------------------------------

IGNORED_EXTENSIONS = {
    ".crdownload",
    ".part",
    ".tmp",
    ".download",
}


# Temporary Windows files beginning with these names are ignored.
IGNORED_PREFIXES = {
    "~$",
}


# ============================================================
# HELPER - PRINT
# ============================================================

def log(message):
    """
    Print all watcher messages with a consistent prefix.
    """

    print(
        f"[FILE WATCHER] {message}",
        flush=True
    )


# ============================================================
# HELPER - SHOULD IGNORE FILE
# ============================================================

def should_ignore_file(file_path):
    """
    Decide whether a filesystem path should be ignored.

    Reasons include:

        - directory
        - temporary download file
        - temporary Office file
        - hidden temporary file
    """

    try:

        path = Path(file_path)

    except Exception:

        return True


    # --------------------------------------------------------
    # Ignore directories
    # --------------------------------------------------------

    if path.is_dir():

        return True


    # --------------------------------------------------------
    # Ignore temporary extensions
    # --------------------------------------------------------

    if path.suffix.lower() in IGNORED_EXTENSIONS:

        return True


    # --------------------------------------------------------
    # Ignore temporary filename prefixes
    # --------------------------------------------------------

    for prefix in IGNORED_PREFIXES:

        if path.name.startswith(prefix):

            return True


    return False


# ============================================================
# HELPER - CHECK FILE STABILITY
# ============================================================

def wait_until_file_is_stable(file_path):
    """
    Wait until a file stops changing size.

    Why?

    Suppose a 500 MB executable is downloaded.

    Windows may produce:

        on_created
             |
             v
        file exists
             |
             v
        download still writing
             |
             v
        watcher scans incomplete file  <-- BAD

    Instead we wait until:

        size 1
          ==
        size 2

    for a stability check.

    Returns:

        True  -> file is ready
        False -> file disappeared / timeout
    """

    path = Path(file_path)

    start_time = time.time()

    last_size = None


    # --------------------------------------------------------
    # Initial delay
    # --------------------------------------------------------

    time.sleep(
        INITIAL_WAIT_SECONDS
    )


    while True:

        # ----------------------------------------------------
        # Check timeout
        # ----------------------------------------------------

        elapsed = (
            time.time()
            - start_time
        )

        if elapsed > MAX_STABILITY_WAIT_SECONDS:

            log(
                f"File did not become stable within "
                f"{MAX_STABILITY_WAIT_SECONDS} seconds: "
                f"{path.name}"
            )

            return False


        # ----------------------------------------------------
        # File may have disappeared
        # ----------------------------------------------------

        if not path.exists():

            log(
                f"File disappeared before scanning: "
                f"{path.name}"
            )

            return False


        # ----------------------------------------------------
        # Make sure it is still a file
        # ----------------------------------------------------

        if not path.is_file():

            return False


        try:

            current_size = path.stat().st_size

        except OSError:

            # File may temporarily be locked by Windows.
            time.sleep(
                STABILITY_CHECK_SECONDS
            )

            continue


        # ----------------------------------------------------
        # First measurement
        # ----------------------------------------------------

        if last_size is None:

            last_size = current_size

            time.sleep(
                STABILITY_CHECK_SECONDS
            )

            continue


        # ----------------------------------------------------
        # File size did not change
        # ----------------------------------------------------

        if current_size == last_size:

            return True


        # ----------------------------------------------------
        # File is still changing
        # ----------------------------------------------------

        last_size = current_size

        time.sleep(
            STABILITY_CHECK_SECONDS
        )


# ============================================================
# HELPER - DUPLICATE CHECK
# ============================================================

def was_recently_processed(file_path):
    """
    Prevent duplicate scanning caused by multiple Windows
    filesystem events.
    """

    path_string = str(
        Path(file_path).resolve()
    )

    now = time.time()


    with recently_processed_lock:

        previous_time = (
            recently_processed.get(
                path_string
            )
        )


        # ----------------------------------------------------
        # Recently processed
        # ----------------------------------------------------

        if previous_time is not None:

            if (
                now - previous_time
                < DUPLICATE_WINDOW_SECONDS
            ):

                return True


        # ----------------------------------------------------
        # Mark as processed
        # ----------------------------------------------------

        recently_processed[
            path_string
        ] = now


        # ----------------------------------------------------
        # Cleanup old entries
        # ----------------------------------------------------

        expired_paths = [

            stored_path

            for stored_path, timestamp

            in recently_processed.items()

            if (
                now - timestamp
                > DUPLICATE_WINDOW_SECONDS * 10
            )

        ]


        for stored_path in expired_paths:

            recently_processed.pop(
                stored_path,
                None
            )


    return False


# ============================================================
# SEND FILE TO SENTINEL
# ============================================================

def send_file_to_sentinel(file_path):
    """
    Upload one file to Sentinel's existing file-analysis API.

    Endpoint:

        POST /scan/file

    The backend is responsible for the actual analysis.
    """

    path = Path(file_path)


    # --------------------------------------------------------
    # Validate path
    # --------------------------------------------------------

    if not path.exists():

        log(
            f"File no longer exists: {path}"
        )

        return


    if not path.is_file():

        return


    # --------------------------------------------------------
    # Duplicate protection
    # --------------------------------------------------------

    if was_recently_processed(path):

        log(
            f"Skipping duplicate event: "
            f"{path.name}"
        )

        return


    # --------------------------------------------------------
    # Wait for complete file
    # --------------------------------------------------------

    log(
        f"New file detected: "
        f"{path.name}"
    )

    log(
        "Waiting for file writing to finish..."
    )


    stable = wait_until_file_is_stable(
        path
    )


    if not stable:

        log(
            f"Could not safely scan: "
            f"{path.name}"
        )

        return


    # --------------------------------------------------------
    # Read file
    # --------------------------------------------------------

    try:

        with open(
            path,
            "rb"
        ) as file:

            file_data = file.read()

    except PermissionError:

        log(
            f"Permission denied: "
            f"{path.name}"
        )

        return

    except OSError as error:

        log(
            f"Could not read {path.name}: "
            f"{error}"
        )

        return


    # --------------------------------------------------------
    # Empty file
    # --------------------------------------------------------

    if not file_data:

        log(
            f"Skipping empty file: "
            f"{path.name}"
        )

        return


    log(
        f"Scanning {path.name} "
        f"({len(file_data):,} bytes)"
    )


    # --------------------------------------------------------
    # Multipart upload
    # --------------------------------------------------------

    try:

        response = requests.post(

            SENTINEL_API_URL,

            files={
                "file": (
                    path.name,
                    file_data,
                    "application/octet-stream"
                )
            },

            timeout=API_TIMEOUT_SECONDS

        )


    except requests.exceptions.ConnectionError:

        log(
            "Could not connect to Sentinel backend."
        )

        log(
            f"Expected backend endpoint: "
            f"{SENTINEL_API_URL}"
        )

        return


    except requests.exceptions.Timeout:

        log(
            f"Sentinel API timed out while scanning "
            f"{path.name}"
        )

        return


    except requests.RequestException as error:

        log(
            f"HTTP request failed: "
            f"{error}"
        )

        return


    # --------------------------------------------------------
    # Backend response
    # --------------------------------------------------------

    log(
        f"Sentinel response: "
        f"HTTP {response.status_code}"
    )


    # --------------------------------------------------------
    # Try to parse JSON
    # --------------------------------------------------------

    try:

        result = response.json()

    except ValueError:

        result = {
            "raw_response": response.text
        }


    # --------------------------------------------------------
    # Successful scan
    # --------------------------------------------------------

    if response.ok:

        risk_level = result.get(
            "risk_level",
            "unknown"
        )

        risk_score = result.get(
            "risk_score",
            result.get(
                "score",
                "unknown"
            )
        )


        log(
            f"Scan completed: "
            f"{path.name}"
        )

        log(
            f"Risk: "
            f"{risk_level} "
            f"({risk_score})"
        )


        # Print the backend reasoning if available.
        reasoning = result.get(
            "reasoning"
        )

        if reasoning:

            log(
                f"Reason: {reasoning}"
            )


        # If the backend already generated an alert,
        # it will travel through Redis -> Socket.IO.
        if risk_level in {
            "high",
            "critical"
        }:

            log(
                "🚨 Suspicious file detected. "
                "Sentinel alert should appear "
                "on the dashboard."
            )


        return


    # --------------------------------------------------------
    # Backend returned an error
    # --------------------------------------------------------

    log(
        f"File scan failed for "
        f"{path.name}"
    )

    log(
        f"Backend response: "
        f"{result}"
    )


# ============================================================
# WATCHDOG EVENT HANDLER
# ============================================================

class SentinelFileHandler(
    FileSystemEventHandler
):
    """
    Receives Windows filesystem events.

    We monitor:

        on_created
        on_modified

    This allows Sentinel to notice:

        new downloads
        copied files
        extracted files
        files modified after creation
    """


    # --------------------------------------------------------
    # FILE CREATED
    # --------------------------------------------------------

    def on_created(self, event):

        if event.is_directory:

            return


        file_path = Path(
            event.src_path
        )


        if should_ignore_file(
            file_path
        ):

            return


        log(
            f"CREATE event: "
            f"{file_path.name}"
        )


        send_file_to_sentinel(
            file_path
        )


    # --------------------------------------------------------
    # FILE MODIFIED
    # --------------------------------------------------------

    def on_modified(self, event):

        if event.is_directory:

            return


        file_path = Path(
            event.src_path
        )


        if should_ignore_file(
            file_path
        ):

            return


        # Modified events are extremely common.
        # The duplicate protection prevents the same file
        # from being uploaded repeatedly.
        #
        # We still support modified events because a file may
        # be created and then modified later.
        send_file_to_sentinel(
            file_path
        )


# ============================================================
# START MONITORING
# ============================================================

def start_file_monitor():
    """
    Start the Sentinel automatic file monitor.
    """

    print()
    print("=" * 70)
    print(" SENTINEL AUTOMATIC FILE MONITOR")
    print("=" * 70)

    log(
        f"Watching: {WATCH_PATH}"
    )

    log(
        f"API: {SENTINEL_API_URL}"
    )

    log(
        "Monitoring CREATE and MODIFY events."
    )

    log(
        "Press Ctrl+C to stop."
    )

    print("=" * 70)
    print()


    # --------------------------------------------------------
    # Make sure watched folder exists
    # --------------------------------------------------------

    if not WATCH_PATH.exists():

        log(
            f"Watch folder does not exist: "
            f"{WATCH_PATH}"
        )

        log(
            "Creating the folder..."
        )

        try:

            WATCH_PATH.mkdir(
                parents=True,
                exist_ok=True
            )

        except OSError as error:

            log(
                f"Could not create watch folder: "
                f"{error}"
            )

            return


    # --------------------------------------------------------
    # Create watchdog handler
    # --------------------------------------------------------

    event_handler = SentinelFileHandler()


    # --------------------------------------------------------
    # Create observer
    # --------------------------------------------------------

    observer = Observer()


    observer.schedule(
        event_handler,
        str(WATCH_PATH),
        recursive=True
    )


    # --------------------------------------------------------
    # Start observer
    # --------------------------------------------------------

    observer.start()


    log(
        "✅ File monitor started successfully."
    )


    try:

        while True:

            time.sleep(1)


    except KeyboardInterrupt:

        log(
            "Stopping file monitor..."
        )


    finally:

        observer.stop()

        observer.join()

        log(
            "File monitor stopped."
        )


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    start_file_monitor()