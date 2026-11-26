
"""
Sentinel - Process Monitoring

This module discovers running processes and performs
basic suspicious-process detection.

Current detection techniques:

1. Process discovery
2. Suspicious executable location detection
3. Suspicious command-line detection
4. Continuous process monitoring
5. Automatic alert creation
"""

from app.services.process_monitor import SUSPICIOUS_COMMAND_PATTERNS
import os
import time
import psutil

from app.services.alerting import publish_alert


# =========================================================
# SUSPICIOUS PROCESS LOCATIONS
# =========================================================

# These directories are normally writable by users.
#
# Attackers can sometimes place malicious executables in
# these locations and execute them.
#
# We intentionally DO NOT include the entire AppData folder
# because many legitimate Windows applications run from there.

SUSPICIOUS_LOCATIONS = [
    os.path.expandvars(r"%TEMP%"),
    os.path.expandvars(r"%USERPROFILE%\Downloads"),
    os.path.expandvars(r"%PUBLIC%"),
]


# =========================================================
# SUSPICIOUS COMMAND-LINE PATTERNS
# =========================================================

# These command-line patterns can be abused to execute
# scripts, commands, or other programs.
#
# IMPORTANT:
# These commands are NOT automatically malicious.
#
# For example, PowerShell and cmd.exe are legitimate
# Windows tools. Therefore, these are treated only as
# suspicious indicators.



# =========================================================
# PROCESS DISCOVERY
# =========================================================

def get_running_processes():
    """
    Get information about currently running processes.

    Returns:
        list:
            Basic information about every process that
            Sentinel can access.
    """

    processes = []

    # Iterate through all currently running processes.
    for process in psutil.process_iter(
        [
            "pid",
            "name",
            "exe",
            "username",
            "cmdline",
        ]
    ):

        try:
            info = process.info

            # Store only the information Sentinel needs.
            processes.append(
                {
                    "pid": info.get("pid"),
                    "name": info.get("name"),
                    "exe": info.get("exe"),
                    "username": info.get("username"),
                    "cmdline": info.get("cmdline"),
                }
            )

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess,
        ):
            # A process may disappear while we are reading it.
            #
            # Windows may also deny access to protected
            # processes.
            continue

    return processes


# =========================================================
# SUSPICIOUS LOCATION DETECTION
# =========================================================

def check_suspicious_location(executable_path):
    """
    Check whether a process executable is running from a
    suspicious/user-writable directory.

    Args:
        executable_path:
            Full path to the executable.

    Returns:
        dict:
            {
                "suspicious": True/False,
                "reason": "..."
            }
    """

    # Some processes do not expose an executable path.
    if not executable_path:
        return {
            "suspicious": False,
            "reason": None,
        }

    # Normalize the executable path.
    executable_path = os.path.normcase(
        os.path.abspath(executable_path)
    )

    # Check every suspicious directory.
    for location in SUSPICIOUS_LOCATIONS:

        # Ignore empty environment-variable results.
        if not location:
            continue

        # Normalize the suspicious directory.
        location = os.path.normcase(
            os.path.abspath(location)
        )

        # Check whether the executable is inside the
        # suspicious directory.
        if executable_path.startswith(location + os.sep):

            return {
                "suspicious": True,
                "reason": (
                    "Executable is running from suspicious "
                    f"user-writable location: {location}"
                ),
            }

    # No suspicious location was found.
    return {
        "suspicious": False,
        "reason": None,
    }


# =========================================================
# SUSPICIOUS COMMAND-LINE DETECTION
# =========================================================

def check_suspicious_command_line(cmdline):
    """
    Analyze the command line of a running process.

    Args:
        cmdline:
            Process command line returned by psutil.

    Returns:
        dict:
            {
                "suspicious": True/False,
                "indicators": [...],
                "score": number
            }
    """

    # Some processes do not expose a command line.
    if not cmdline:
        return {
            "suspicious": False,
            "indicators": [],
            "score": 0,
        }

    # Convert the command-line list into one string.
    #
    # Example:
    #
    # ["powershell.exe", "-EncodedCommand", "ABC123"]
    #
    # becomes:
    #
    # "powershell.exe -encodedcommand abc123"

    command = " ".join(cmdline).lower()

    indicators = []
    score = 0

    # Check every suspicious command-line pattern.
    for pattern, points in SUSPICIOUS_COMMAND_PATTERNS.items():

        if pattern in command:

            # Record the detected indicator.
            indicators.append(
                f"Suspicious command-line indicator: {pattern}"
            )

            # Add its score.
            score += points

    return {
        "suspicious": len(indicators) > 0,
        "indicators": indicators,
        "score": score,
    }


# =========================================================
# ANALYZE ALL RUNNING PROCESSES
# =========================================================

def analyze_running_processes():
    """
    Analyze every currently running process.

    Each process is checked for:

    1. Suspicious executable location
    2. Suspicious command-line indicators

    Returns:
        list:
            Only processes containing suspicious indicators.
    """

    suspicious_processes = []

    # Get all running processes.
    processes = get_running_processes()

    # Analyze every process.
    for process in processes:

        # -------------------------------------------------
        # CHECK 1: EXECUTABLE LOCATION
        # -------------------------------------------------

        location_result = check_suspicious_location(
            process.get("exe")
        )

        # -------------------------------------------------
        # CHECK 2: COMMAND LINE
        # -------------------------------------------------

        command_result = check_suspicious_command_line(
            process.get("cmdline")
        )

        # -------------------------------------------------
        # COMBINE INDICATORS
        # -------------------------------------------------

        indicators = []

        # Add suspicious-location indicator if found.
        if location_result["suspicious"]:
            indicators.append(
                location_result["reason"]
            )

        # Add command-line indicators.
        indicators.extend(
            command_result["indicators"]
        )

        # Start with command-line score.
        risk_score = command_result["score"]

        # Add 20 points for a suspicious executable location.
        if location_result["suspicious"]:
            risk_score += 20

        # -------------------------------------------------
        # DETERMINE RISK LEVEL
        # -------------------------------------------------

        if risk_score >= 60:
            risk_level = "critical"

        elif risk_score >= 40:
            risk_level = "high"

        elif risk_score >= 20:
            risk_level = "moderate"

        else:
            risk_level = "low"

        # -------------------------------------------------
        # SAVE SUSPICIOUS PROCESS
        # -------------------------------------------------

        if indicators:

            suspicious_processes.append(
                {
                    **process,
                    "indicators": indicators,
                    "risk_score": risk_score,
                    "risk_level": risk_level,
                }
            )

    return suspicious_processes


# =========================================================
# CONTINUOUS PROCESS MONITORING
# =========================================================

def monitor_processes(interval=2):
    """
    Continuously monitor running processes.

    The function remembers processes that were already
    running and detects newly started processes.

    Args:
        interval:
            Number of seconds between process scans.
    """

    # -----------------------------------------------------
    # INITIAL PROCESS SNAPSHOT
    # -----------------------------------------------------

    existing_processes = get_running_processes()

    # Store the PIDs of processes that already exist.
    known_pids = {
        process["pid"]
        for process in existing_processes
        if process.get("pid") is not None
    }

    print(
        "[PROCESS MONITOR] "
        f"Monitoring started. "
        f"Tracking {len(known_pids)} processes."
    )

    # -----------------------------------------------------
    # CONTINUOUS MONITORING LOOP
    # -----------------------------------------------------

    while True:

        try:

            # Get the latest process list.
            current_processes = get_running_processes()

            # -------------------------------------------------
            # FIND NEW PROCESSES
            # -------------------------------------------------

            for process in current_processes:

                pid = process.get("pid")

                # Ignore processes without a PID.
                if pid is None:
                    continue

                # If this PID was not previously known,
                # a new process has appeared.
                if pid not in known_pids:

                    print(
                        "[PROCESS MONITOR] "
                        f"New process detected: "
                        f"{process.get('name')} "
                        f"(PID: {pid})"
                    )

                    # -------------------------------------------------
                    # ANALYZE EXECUTABLE LOCATION
                    # -------------------------------------------------

                    location_result = check_suspicious_location(
                        process.get("exe")
                    )

                    # -------------------------------------------------
                    # ANALYZE COMMAND LINE
                    # -------------------------------------------------

                    command_result = check_suspicious_command_line(
                        process.get("cmdline")
                    )

                    # -------------------------------------------------
                    # COMBINE INDICATORS
                    # -------------------------------------------------

                    indicators = []

                    if location_result["suspicious"]:

                        indicators.append(
                            location_result["reason"]
                        )

                    indicators.extend(
                        command_result["indicators"]
                    )

                    # Calculate combined risk score.
                    risk_score = command_result["score"]

                    if location_result["suspicious"]:
                        risk_score += 20

                    # -------------------------------------------------
                    # DETERMINE RISK LEVEL
                    # -------------------------------------------------

                    if risk_score >= 60:
                        risk_level = "critical"

                    elif risk_score >= 40:
                        risk_level = "high"

                    elif risk_score >= 20:
                        risk_level = "moderate"

                    else:
                        risk_level = "low"

                    # -------------------------------------------------
                    # REPORT SUSPICIOUS PROCESS
                    # -------------------------------------------------

                    if indicators:

                        # Create a readable explanation.
                        reasoning = "; ".join(indicators)

                        print(
                            "[PROCESS MONITOR] "
                            f"Suspicious process detected: "
                            f"{process.get('name')} "
                            f"(PID: {pid})"
                        )

                        print(
                            "[PROCESS MONITOR] "
                            f"Risk: {risk_level} "
                            f"({risk_score})"
                        )

                        print(
                            "[PROCESS MONITOR] "
                            f"Indicators: {indicators}"
                        )

                        # -------------------------------------------------
                        # SEND ALERT TO SENTINEL ALERTING SYSTEM
                        # -------------------------------------------------

                        try:

                            alert = publish_alert(
                                incident_type="suspicious_process",
                                target=(
                                    f"{process.get('name')} "
                                    f"(PID: {pid})"
                                ),
                                risk_score=risk_score,
                                risk_level=risk_level,
                                reasoning=reasoning,
                            )

                            print(
                                "[PROCESS MONITOR] "
                                "Alert saved successfully. "
                                f"Incident ID: {alert['id']}"
                            )

                        except Exception as error:

                            print(
                                "[PROCESS MONITOR] "
                                "Could not create alert: "
                                f"{error}"
                            )

                    # -------------------------------------------------
                    # REMEMBER THIS PROCESS
                    # -------------------------------------------------

                    known_pids.add(pid)

            # -----------------------------------------------------
            # WAIT BEFORE NEXT SCAN
            # -----------------------------------------------------

            time.sleep(interval)

        except KeyboardInterrupt:

            print(
                "\n[PROCESS MONITOR] "
                "Monitoring stopped."
            )

            break

        except Exception as error:

            # An unexpected error should not permanently stop
            # the monitoring system.
            print(
                "[PROCESS MONITOR] "
                f"Monitoring error: {error}"
            )

            time.sleep(interval)
