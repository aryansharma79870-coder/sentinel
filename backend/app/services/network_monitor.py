# ============================================================
# SENTINEL - NETWORK MONITORING
# ============================================================
#
# Current capabilities:
#
# 1. Read active network connections
# 2. Identify the process using the connection
# 3. Identify local IP and port
# 4. Identify remote IP and port
# 5. Identify connection status
# 6. Continuously monitor new connections
# 7. Detect connections to suspicious ports
# 8. Calculate a risk score
# 9. Assign a risk level
#
# NEW CAPABILITIES:
#
# 10. Maintain network connection history
# 11. Track first-seen time
# 12. Track last-seen time
# 13. Track connection count
# 14. Identify known vs new network destinations
# 15. Build a simple behavioral baseline
#
# NOT YET IMPLEMENTED:
#
# - PostgreSQL alert creation
# - Redis alert publishing
# - Dashboard alerts
# - Traffic-volume analysis
# - DNS monitoring
# - DNS typosquatting
# - Threat-intelligence lookup
#
# We are adding these one at a time so every component
# can be tested independently.
#
# ============================================================


import json
import os
import time

import psutil


# ============================================================
# SUSPICIOUS PORTS
# ============================================================
#
# These ports are treated as INDICATORS.
#
# A connection to one of these ports does NOT automatically
# mean that the connection is malicious.
#
# A legitimate application can use these ports.
#
# Therefore, these are signals that contribute to our risk
# score rather than definitive malware detections.
#
# ============================================================

SUSPICIOUS_PORTS = {
    21: 15,       # FTP
    23: 20,       # Telnet
    25: 10,       # SMTP
    110: 10,      # POP3
    135: 15,      # Microsoft RPC
    139: 15,      # NetBIOS
    445: 20,      # SMB
    1433: 20,     # Microsoft SQL Server
    3306: 20,     # MySQL
    3389: 25,     # RDP
    4444: 30,     # Common security-testing/malware indicator
    5900: 20,     # VNC
}


# ============================================================
# NETWORK HISTORY FILE
# ============================================================
#
# Sentinel needs memory.
#
# Without history:
#
#     Connection appears
#             ↓
#     Sentinel checks it
#             ↓
#     Done
#
# With history:
#
#     Connection appears
#             ↓
#     Sentinel checks history
#             ↓
#     Known or new?
#             ↓
#     Update connection statistics
#
# The history is stored as JSON so it is easy to inspect
# during development.
#
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.dirname(
            os.path.abspath(__file__)
        )
    )
)

HISTORY_FILE = os.path.join(
    BASE_DIR,
    "network_history.json"
)


# ============================================================
# LOAD NETWORK HISTORY
# ============================================================

def load_network_history():
    """
    Load previously observed network connections.

    If the history file does not exist, Sentinel starts
    with an empty history.

    Example history entry:

        {
            "chrome.exe|142.250.1.1|443": {
                "process_name": "chrome.exe",
                "remote_ip": "142.250.1.1",
                "remote_port": 443,
                "first_seen": 1234567890,
                "last_seen": 1234567999,
                "connection_count": 10
            }
        }
    """

    if not os.path.exists(HISTORY_FILE):
        print(
            "[NETWORK HISTORY] "
            "No history file found. "
            "Starting new baseline."
        )

        return {}

    try:
        with open(
            HISTORY_FILE,
            "r",
            encoding="utf-8"
        ) as file:

            history = json.load(file)

        print(
            "[NETWORK HISTORY] "
            f"Loaded {len(history)} historical connections."
        )

        return history

    except (
        json.JSONDecodeError,
        OSError
    ) as error:

        print(
            "[NETWORK HISTORY] "
            f"Could not load history: {error}"
        )

        return {}


# ============================================================
# SAVE NETWORK HISTORY
# ============================================================

def save_network_history(history):
    """
    Save network history to disk.

    We save after updating the baseline so that information
    survives even after Sentinel is stopped.
    """

    try:

        with open(
            HISTORY_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                history,
                file,
                indent=4
            )

    except OSError as error:

        print(
            "[NETWORK HISTORY] "
            f"Could not save history: {error}"
        )


# ============================================================
# CREATE BASELINE ID
# ============================================================
#
# This identifies a behavioral network destination.
#
# We intentionally use:
#
#     process + remote IP + remote port
#
# instead of the complete connection ID.
#
# Why?
#
# Local ports change frequently.
#
# Example:
#
#     chrome.exe
#     192.168.1.10:52001
#             ↓
#     google:443
#
# Later:
#
#     chrome.exe
#     192.168.1.10:52055
#             ↓
#     google:443
#
# These are effectively the same destination behavior.
#
# ============================================================

def create_baseline_id(connection):
    """
    Create an identifier used for behavioral history.
    """

    process_name = (
        connection.get("process_name")
        or "Unknown process"
    )

    remote_ip = (
        connection.get("remote_ip")
        or "None"
    )

    remote_port = (
        connection.get("remote_port")
        or "None"
    )

    return (
        f"{process_name}|"
        f"{remote_ip}|"
        f"{remote_port}"
    )


# ============================================================
# UPDATE NETWORK HISTORY
# ============================================================

def update_network_history(
    connection,
    history
):
    """
    Update the baseline using one observed connection.

    Returns:

        is_new_connection
        history_entry

    Example:

        Chrome connects to:

            142.250.1.1:443

        First time:

            NEW

        Later:

            KNOWN

        Every observation increases connection_count.
    """

    baseline_id = create_baseline_id(
        connection
    )

    current_time = time.time()

    # --------------------------------------------------------
    # Check whether this connection has been observed before.
    # --------------------------------------------------------

    is_new_connection = (
        baseline_id not in history
    )

    # --------------------------------------------------------
    # Create a new baseline entry.
    # --------------------------------------------------------

    if is_new_connection:

        history[baseline_id] = {

            "process_name": (
                connection.get(
                    "process_name"
                )
                or "Unknown process"
            ),

            "pid": connection.get("pid"),

            "remote_ip": (
                connection.get(
                    "remote_ip"
                )
            ),

            "remote_port": (
                connection.get(
                    "remote_port"
                )
            ),

            "first_seen": current_time,

            "last_seen": current_time,

            "connection_count": 1,
        }

    # --------------------------------------------------------
    # Existing connection.
    # --------------------------------------------------------

    else:

        history_entry = history[
            baseline_id
        ]

        history_entry[
            "last_seen"
        ] = current_time

        history_entry[
            "connection_count"
        ] += 1

        # PID can change after an application restarts.
        # Keep the latest PID available.

        history_entry[
            "pid"
        ] = connection.get("pid")

    # --------------------------------------------------------
    # Save updated history.
    # --------------------------------------------------------

    save_network_history(
        history
    )

    return (
        is_new_connection,
        history[baseline_id]
    )


# ============================================================
# FORMAT TIME
# ============================================================

def format_timestamp(timestamp):
    """
    Convert Unix timestamp into readable local time.
    """

    try:

        return time.strftime(
            "%Y-%m-%d %H:%M:%S",
            time.localtime(timestamp)
        )

    except (
        TypeError,
        ValueError
    ):

        return "Unknown"


# ============================================================
# GET PROCESS NAME
# ============================================================

def get_process_name(pid):
    """
    Convert a process ID (PID) into a process name.

    Example:

        PID 1234
            ↓
        chrome.exe

    Some Windows processes cannot be accessed by a normal
    user, so we safely return None in those cases.
    """

    if not pid:
        return None

    try:

        process = psutil.Process(pid)

        return process.name()

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess,
    ):

        return None


# ============================================================
# GET NETWORK CONNECTIONS
# ============================================================

def get_network_connections():
    """
    Get currently visible IPv4 and IPv6 network connections.

    Returns a list of dictionaries.
    """

    connections = []

    try:

        raw_connections = psutil.net_connections(
            kind="inet"
        )

    except (
        psutil.AccessDenied,
        psutil.Error,
    ):

        print(
            "[NETWORK MONITOR] "
            "Could not access network connections."
        )

        return connections

    # --------------------------------------------------------
    # Process every connection.
    # --------------------------------------------------------

    for connection in raw_connections:

        # ----------------------------------------------------
        # Process ID
        # ----------------------------------------------------

        pid = connection.pid

        # ----------------------------------------------------
        # Local address
        # ----------------------------------------------------

        local_ip = None
        local_port = None

        if connection.laddr:

            local_ip = connection.laddr.ip
            local_port = connection.laddr.port

        # ----------------------------------------------------
        # Remote address
        # ----------------------------------------------------

        remote_ip = None
        remote_port = None

        if connection.raddr:

            remote_ip = connection.raddr.ip
            remote_port = connection.raddr.port

        # ----------------------------------------------------
        # Find process name.
        # ----------------------------------------------------

        process_name = get_process_name(
            pid
        )

        # ----------------------------------------------------
        # Store clean connection information.
        # ----------------------------------------------------

        connection_data = {

            "pid": pid,

            "process_name": process_name,

            "local_ip": local_ip,

            "local_port": local_port,

            "remote_ip": remote_ip,

            "remote_port": remote_port,

            "status": connection.status,
        }

        connections.append(
            connection_data
        )

    return connections


# ============================================================
# CREATE CONNECTION ID
# ============================================================

def create_connection_id(connection):
    """
    Create a unique identifier for a currently active
    network connection.

    This is used to detect when an active connection appears
    or disappears between two monitoring cycles.
    """

    return (

        connection["pid"],

        connection["process_name"],

        connection["local_ip"],

        connection["local_port"],

        connection["remote_ip"],

        connection["remote_port"],

        connection["status"],
    )


# ============================================================
# FORMAT CONNECTION
# ============================================================

def format_connection(connection):
    """
    Convert a connection dictionary into readable text.
    """

    process_name = (
        connection["process_name"]
    )

    if process_name is None:
        process_name = "Unknown process"

    pid = connection["pid"]

    local_ip = connection["local_ip"]

    local_port = connection["local_port"]

    remote_ip = connection["remote_ip"]

    remote_port = connection["remote_port"]

    status = connection["status"]

    return (

        f"{process_name} "

        f"(PID: {pid}) | "

        f"{local_ip}:{local_port} -> "

        f"{remote_ip}:{remote_port} | "

        f"{status}"
    )


# ============================================================
# ANALYZE ONE NETWORK CONNECTION
# ============================================================

def analyze_connection(connection):
    """
    Analyze one network connection.

    Current detection rule:

        Is the remote destination port suspicious?

    The baseline information is intentionally handled
    separately from this function.

    Later, additional detection signals will be added here.
    """

    indicators = []

    risk_score = 0

    # --------------------------------------------------------
    # Get remote destination port.
    # --------------------------------------------------------

    remote_port = connection.get(
        "remote_port"
    )

    # --------------------------------------------------------
    # Suspicious port detection.
    # --------------------------------------------------------

    if remote_port in SUSPICIOUS_PORTS:

        score = SUSPICIOUS_PORTS[
            remote_port
        ]

        indicators.append(
            f"Connection to suspicious port: "
            f"{remote_port}"
        )

        risk_score += score

    # --------------------------------------------------------
    # Convert score into risk level.
    # --------------------------------------------------------

    if risk_score >= 60:

        risk_level = "critical"

    elif risk_score >= 40:

        risk_level = "high"

    elif risk_score >= 20:

        risk_level = "moderate"

    else:

        risk_level = "low"

    return {

        "indicators": indicators,

        "risk_score": risk_score,

        "risk_level": risk_level,
    }


# ============================================================
# MONITOR NETWORK CONNECTIONS
# ============================================================

def monitor_network(interval=2):
    """
    Continuously monitor network connections.

    Flow:

        Get current connections
                ↓
        Compare with previous snapshot
                ↓
        New active connection?
                ↓
        Update baseline
                ↓
        Analyze connection
                ↓
        Print result
    """

    print(

        "\n"
        "============================================================\n"
        " SENTINEL NETWORK MONITOR\n"
        "============================================================\n"
        f" Monitoring interval: {interval} seconds\n"
        " Monitoring started...\n"
        " Press Ctrl+C to stop.\n"
        "============================================================\n"
    )

    # ========================================================
    # LOAD EXISTING BASELINE
    # ========================================================

    network_history = (
        load_network_history()
    )

    # ========================================================
    # INITIAL SNAPSHOT
    # ========================================================

    initial_connections = (
        get_network_connections()
    )

    previous_connections = set()

    for connection in initial_connections:

        connection_id = (
            create_connection_id(
                connection
            )
        )

        previous_connections.add(
            connection_id
        )

    print(

        "[NETWORK MONITOR] "
        f"Initial connections: "
        f"{len(previous_connections)}"
    )

    print(

        "[NETWORK HISTORY] "
        f"Baseline entries: "
        f"{len(network_history)}"
    )

    # ========================================================
    # CONTINUOUS MONITORING LOOP
    # ========================================================

    while True:

        try:

            # ------------------------------------------------
            # Get current connections.
            # ------------------------------------------------

            current_connections = (
                get_network_connections()
            )

            # ------------------------------------------------
            # Create connection map.
            # ------------------------------------------------

            current_connections_map = {}

            for connection in current_connections:

                connection_id = (
                    create_connection_id(
                        connection
                    )
                )

                current_connections_map[
                    connection_id
                ] = connection

            current_connections_set = set(
                current_connections_map.keys()
            )

            # ------------------------------------------------
            # Find NEW active connections.
            # ------------------------------------------------

            new_connections = (

                current_connections_set
                -
                previous_connections
            )

            # =================================================
            # PROCESS NEW CONNECTIONS
            # =================================================

            for connection_id in new_connections:

                connection = (
                    current_connections_map[
                        connection_id
                    ]
                )

                print(
                    "\n"
                    "[NETWORK MONITOR] "
                    "New connection detected"
                )

                print(
                    "[NETWORK MONITOR] "
                    f"{format_connection(connection)}"
                )

                # --------------------------------------------
                # Update behavioral baseline.
                # --------------------------------------------

                (
                    is_new_baseline,
                    history_entry
                ) = update_network_history(

                    connection,

                    network_history
                )

                # --------------------------------------------
                # Display baseline information.
                # --------------------------------------------

                if is_new_baseline:

                    print(

                        "[NETWORK BASELINE] "
                        "NEW destination observed"
                    )

                    print(

                        "[NETWORK BASELINE] "
                        f"First seen: "
                        f"{format_timestamp(
                            history_entry[
                                "first_seen"
                            ]
                        )}"
                    )

                else:

                    print(

                        "[NETWORK BASELINE] "
                        "Known destination"
                    )

                print(

                    "[NETWORK BASELINE] "
                    f"Seen count: "
                    f"{history_entry[
                        'connection_count'
                    ]}"
                )

                # --------------------------------------------
                # Run detection engine.
                # --------------------------------------------

                analysis = (
                    analyze_connection(
                        connection
                    )
                )

                # --------------------------------------------
                # Print detection result.
                # --------------------------------------------

                if analysis["indicators"]:

                    print(

                        "[NETWORK DETECTION] "
                        f"Indicators: "
                        f"{analysis['indicators']}"
                    )

                    print(

                        "[NETWORK DETECTION] "
                        f"Risk: "
                        f"{analysis['risk_level']} "
                        f"({analysis['risk_score']})"
                    )

                else:

                    print(

                        "[NETWORK DETECTION] "
                        "No suspicious indicators."
                    )

            # ------------------------------------------------
            # Save current snapshot.
            # ------------------------------------------------

            previous_connections = (
                current_connections_set
            )

            # ------------------------------------------------
            # Wait before next scan.
            # ------------------------------------------------

            time.sleep(
                interval
            )

        except KeyboardInterrupt:

            print(

                "\n"
                "[NETWORK MONITOR] "
                "Monitoring stopped."
            )

            break

        except Exception as error:

            print(

                "[NETWORK MONITOR] "
                f"Monitoring error: {error}"
            )

            time.sleep(
                interval
            )


# ============================================================
# TEST DETECTION RULE
# ============================================================

def test_suspicious_port_detection():
    """
    Test the suspicious-port detection engine using a
    fake connection.

    This does NOT create real network traffic.
    """

    fake_connection = {

        "pid": 12345,

        "process_name": "sentinel_test.exe",

        "local_ip": "192.168.1.10",

        "local_port": 50000,

        "remote_ip": "192.0.2.10",

        "remote_port": 4444,

        "status": "ESTABLISHED",
    }

    print(

        "\n"
        "============================================================"
    )

    print(

        "\n[NETWORK TEST] "
        "Testing suspicious port detection..."
    )

    print(

        "[NETWORK TEST] "
        f"{format_connection(fake_connection)}"
    )

    analysis = (
        analyze_connection(
            fake_connection
        )
    )

    print(

        "[NETWORK TEST] "
        f"Indicators: "
        f"{analysis['indicators']}"
    )

    print(

        "[NETWORK TEST] "
        f"Risk score: "
        f"{analysis['risk_score']}"
    )

    print(

        "[NETWORK TEST] "
        f"Risk level: "
        f"{analysis['risk_level']}"
    )

    print(

        "============================================================"
    )


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    # --------------------------------------------------------
    # First test the detection engine.
    # --------------------------------------------------------

    test_suspicious_port_detection()

    # --------------------------------------------------------
    # Then start real network monitoring.
    # --------------------------------------------------------

    monitor_network(
        interval=2
    )