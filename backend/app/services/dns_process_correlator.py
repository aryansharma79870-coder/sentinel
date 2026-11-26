"""
Sentinel - DNS <-> Process Correlation
=======================================

Purpose
-------
This module connects DNS activity with running processes.

The basic flow is:

    DNS Domain
        |
        v
    Resolved IP address
        |
        v
    Active network connection
        |
        v
    PID
        |
        v
    Process name


IMPORTANT WINDOWS LIMITATION
----------------------------
Sentinel currently gets DNS cache information from:

    ipconfig /displaydns

The Windows DNS cache does NOT tell us which process originally
requested a DNS lookup.

Therefore this module performs behavioral correlation:

    Domain -> IP -> Active Connection -> Process

This means the result is a correlation signal.

It does NOT guarantee that the identified process originally
made the DNS query.

Later, if we want exact DNS-to-process attribution, we can use
Windows ETW or packet-level monitoring with Npcap/Scapy.


Features
--------
1. Read Windows DNS cache.
2. Resolve domains using the operating system DNS resolver.
3. Read active network connections using psutil.
4. Map remote IP addresses to processes.
5. Correlate domains with processes.
6. Analyze one domain interactively.
7. Run an automatic DNS/process correlation test.
8. Display useful debugging information.


Required package
----------------
psutil

Install with:

    pip install psutil
"""


# ============================================================
# IMPORTS
# ============================================================

import re
import socket
import subprocess
from datetime import datetime
from typing import Dict, List, Optional, Set

import psutil


# ============================================================
# CONFIGURATION
# ============================================================

# Maximum number of domains processed during one automatic
# correlation run.
MAX_DOMAINS_TO_CHECK = 100

# Timeout used when resolving a domain.
DNS_RESOLUTION_TIMEOUT = 5


# ============================================================
# DOMAIN HELPERS
# ============================================================

def normalize_domain(domain: str) -> str:
    """
    Normalize a domain name.

    Example:

        Google.COM.
            |
            v
        google.com

    Normalization is important because DNS data may contain:

        - uppercase characters
        - trailing dots
        - spaces
    """

    if not domain:
        return ""

    domain = domain.strip().lower()

    # Windows DNS records can sometimes end with a dot.
    domain = domain.rstrip(".")

    return domain


def is_ip_address(value: str) -> bool:
    """
    Check whether a string is an IPv4 or IPv6 address.

    Returns:

        True  -> valid IP
        False -> not an IP
    """

    if not value:
        return False

    # --------------------------------------------------------
    # IPv4
    # --------------------------------------------------------

    try:

        socket.inet_pton(
            socket.AF_INET,
            value
        )

        return True

    except OSError:
        pass

    # --------------------------------------------------------
    # IPv6
    # --------------------------------------------------------

    try:

        socket.inet_pton(
            socket.AF_INET6,
            value
        )

        return True

    except OSError:
        pass

    return False


# ============================================================
# WINDOWS DNS CACHE
# ============================================================

def get_dns_cache_entries() -> Dict[str, Set[str]]:
    """
    Read the Windows DNS cache.

    Command:

        ipconfig /displaydns

    The function tries to extract:

        Record Name
        A / IPv4 records
        AAAA / IPv6 records

    Example result:

        {
            "google.com": {
                "142.250.183.14"
            },

            "github.com": {
                "140.82.112.4"
            }
        }

    Windows output formatting can differ between systems,
    therefore this parser intentionally does not depend on
    an exact number of dots or spaces.
    """

    dns_entries: Dict[str, Set[str]] = {}

    # --------------------------------------------------------
    # Run Windows DNS cache command.
    # --------------------------------------------------------

    try:

        result = subprocess.run(
            [
                "ipconfig",
                "/displaydns"
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=10,
        )

    except FileNotFoundError:

        print(
            "[DNS-PROCESS] ERROR: "
            "ipconfig command was not found."
        )

        return dns_entries

    except subprocess.TimeoutExpired:

        print(
            "[DNS-PROCESS] ERROR: "
            "ipconfig /displaydns timed out."
        )

        return dns_entries

    except Exception as error:

        print(
            f"[DNS-PROCESS] ERROR reading DNS cache: "
            f"{error}"
        )

        return dns_entries

    # --------------------------------------------------------
    # Capture stdout.
    # --------------------------------------------------------

    output = result.stdout

    # --------------------------------------------------------
    # If stdout is empty, print useful diagnostics.
    # --------------------------------------------------------

    if not output.strip():

        print(
            "[DNS-PROCESS] Windows returned an empty DNS cache."
        )

        if result.stderr.strip():

            print()
            print(
                "[DNS-PROCESS] Windows error:"
            )

            print(
                result.stderr.strip()
            )

        return dns_entries

    # --------------------------------------------------------
    # Current DNS record.
    # --------------------------------------------------------

    current_domain: Optional[str] = None

    # --------------------------------------------------------
    # Process each line.
    # --------------------------------------------------------

    for raw_line in output.splitlines():

        line = raw_line.strip()

        if not line:
            continue

        # ====================================================
        # FIND RECORD NAME
        # ====================================================

        #
        # Example:
        #
        # Record Name . . . . . : google.com
        #
        # Instead of trying to match the exact amount of dots,
        # we simply look for "Record Name".
        #

        if "Record Name" in line:

            parts = line.split(
                ":",
                1
            )

            if len(parts) == 2:

                domain = normalize_domain(
                    parts[1]
                )

                if domain:

                    current_domain = domain

                    if current_domain not in dns_entries:

                        dns_entries[
                            current_domain
                        ] = set()

                    continue

        # ====================================================
        # FIND IP ADDRESS
        # ====================================================

        #
        # We intentionally do not require an exact string such
        # as:
        #
        # A (Host) Record
        #
        # because Windows formatting/language can vary.
        #
        # Instead, if we have a current DNS record and the
        # value after ":" is an IP address, we save it.
        #

        if current_domain and ":" in line:

            value = line.split(
                ":",
                1
            )[1].strip()

            # Remove possible surrounding quotes.
            value = value.strip(
                '"'
            )

            if is_ip_address(value):

                dns_entries[
                    current_domain
                ].add(value)

    # --------------------------------------------------------
    # Remove empty domains.
    # --------------------------------------------------------

    dns_entries = {
        domain: ips
        for domain, ips in dns_entries.items()
        if domain and ips
    }

    return dns_entries


# ============================================================
# DOMAIN DNS RESOLUTION
# ============================================================

def resolve_domain(domain: str) -> Set[str]:
    """
    Resolve a domain using the operating system resolver.

    Example:

        google.com
             |
             v
        socket.getaddrinfo()
             |
             v
        142.250.xxx.xxx

    This is used as a fallback when the domain isn't currently
    present in the Windows DNS cache.
    """

    domain = normalize_domain(
        domain
    )

    if not domain:
        return set()

    # If the input is already an IP address,
    # there is nothing to resolve.
    if is_ip_address(domain):

        return {
            domain
        }

    resolved_ips: Set[str] = set()

    try:

        results = socket.getaddrinfo(
            domain,
            None,
            socket.AF_UNSPEC
        )

        for result in results:

            # getaddrinfo returns a tuple where index 4
            # contains the socket address.
            sockaddr = result[4]

            if not sockaddr:
                continue

            ip = sockaddr[0]

            if is_ip_address(ip):

                resolved_ips.add(
                    ip
                )

    except socket.gaierror:

        # DNS resolution failed.
        pass

    except Exception:

        # Don't allow one failed lookup to stop Sentinel.
        pass

    return resolved_ips


# ============================================================
# PROCESS INFORMATION
# ============================================================

def get_process_details(pid: int) -> Dict:
    """
    Get information about a process.

    Returns:

        {
            "pid": 1234,
            "process_name": "chrome.exe",
            "exe": "C:\\...\\chrome.exe",
            "username": "..."
        }

    Some Windows processes cannot be inspected without
    administrator privileges.

    Therefore every property is handled safely.
    """

    process_info = {
        "pid": pid,
        "process_name": "Unknown",
        "exe": "",
        "username": "",
    }

    try:

        process = psutil.Process(
            pid
        )

    except (
        psutil.NoSuchProcess,
        psutil.AccessDenied,
        psutil.ZombieProcess,
    ):

        return process_info

    # --------------------------------------------------------
    # Process name
    # --------------------------------------------------------

    try:

        process_info[
            "process_name"
        ] = process.name()

    except Exception:
        pass

    # --------------------------------------------------------
    # Executable path
    # --------------------------------------------------------

    try:

        process_info[
            "exe"
        ] = process.exe()

    except Exception:
        pass

    # --------------------------------------------------------
    # Username
    # --------------------------------------------------------

    try:

        process_info[
            "username"
        ] = process.username()

    except Exception:
        pass

    return process_info


# ============================================================
# ACTIVE NETWORK CONNECTIONS
# ============================================================

def get_active_network_connections() -> List[Dict]:
    """
    Read active internet/network connections.

    psutil gives us:

        PID
        local address
        remote address
        connection status

    Example:

        chrome.exe
        PID: 1234
        Local: 192.168.1.10:52000
        Remote: 142.250.xxx.xxx:443
        Status: ESTABLISHED

    This is the main bridge between:

        IP address

    and:

        process.
    """

    connections: List[Dict] = []

    try:

        raw_connections = psutil.net_connections(
            kind="inet"
        )

    except Exception as error:

        print(
            "[DNS-PROCESS] ERROR reading network "
            f"connections: {error}"
        )

        return connections

    # --------------------------------------------------------
    # Process every connection.
    # --------------------------------------------------------

    for connection in raw_connections:

        # ----------------------------------------------------
        # We only care about connections that have a remote
        # endpoint.
        # ----------------------------------------------------

        if not connection.raddr:
            continue

        # ----------------------------------------------------
        # PID is required to identify the process.
        # ----------------------------------------------------

        pid = connection.pid

        if pid is None:
            continue

        # ----------------------------------------------------
        # Remote IP and port.
        # ----------------------------------------------------

        try:

            remote_ip = connection.raddr.ip
            remote_port = connection.raddr.port

        except AttributeError:

            # Compatibility fallback.
            try:

                remote_ip = connection.raddr[0]
                remote_port = connection.raddr[1]

            except Exception:
                continue

        # ----------------------------------------------------
        # Local IP and port.
        # ----------------------------------------------------

        local_ip = ""
        local_port = 0

        if connection.laddr:

            try:

                local_ip = connection.laddr.ip
                local_port = connection.laddr.port

            except AttributeError:

                try:

                    local_ip = connection.laddr[0]
                    local_port = connection.laddr[1]

                except Exception:
                    pass

        # ----------------------------------------------------
        # Get process information.
        # ----------------------------------------------------

        process_info = get_process_details(
            pid
        )

        # ----------------------------------------------------
        # Store connection.
        # ----------------------------------------------------

        connections.append(
            {
                "pid": pid,

                "process_name": process_info[
                    "process_name"
                ],

                "exe": process_info[
                    "exe"
                ],

                "username": process_info[
                    "username"
                ],

                "local_ip": local_ip,

                "local_port": local_port,

                "remote_ip": remote_ip,

                "remote_port": remote_port,

                "status": str(
                    connection.status
                ),
            }
        )

    return connections


# ============================================================
# IP -> PROCESS INDEX
# ============================================================

def build_ip_process_index(
    connections: List[Dict],
) -> Dict[str, List[Dict]]:
    """
    Build a fast lookup table:

        remote IP
             |
             v
        processes connected to it

    Example:

        {
            "142.250.183.14": [
                {
                    "pid": 1234,
                    "process_name": "chrome.exe"
                }
            ]
        }

    This prevents us from scanning every connection repeatedly.
    """

    index: Dict[
        str,
        List[Dict]
    ] = {}

    for connection in connections:

        remote_ip = connection.get(
            "remote_ip"
        )

        if not remote_ip:
            continue

        if remote_ip not in index:

            index[
                remote_ip
            ] = []

        index[
            remote_ip
        ].append(
            connection
        )

    return index


# ============================================================
# DNS <-> PROCESS CORRELATION
# ============================================================

def correlate_domain_with_processes(
    domain: str,
    dns_ips: Optional[Set[str]] = None,
    ip_process_index: Optional[
        Dict[str, List[Dict]]
    ] = None,
) -> Dict:
    """
    Correlate a domain with currently connected processes.

    Flow:

        google.com
            |
            v
        IP address
            |
            v
        active connection
            |
            v
        PID
            |
            v
        chrome.exe
    """

    domain = normalize_domain(
        domain
    )

    # --------------------------------------------------------
    # Get IPs from supplied DNS cache information.
    # --------------------------------------------------------

    if dns_ips is None:

        dns_ips = set()

    else:

        dns_ips = set(
            dns_ips
        )

    # --------------------------------------------------------
    # Fallback:
    #
    # If DNS cache didn't contain the domain, perform a normal
    # DNS resolution.
    # --------------------------------------------------------

    if not dns_ips:

        dns_ips = resolve_domain(
            domain
        )

    # --------------------------------------------------------
    # If no process index was supplied, create one.
    # --------------------------------------------------------

    if ip_process_index is None:

        connections = (
            get_active_network_connections()
        )

        ip_process_index = (
            build_ip_process_index(
                connections
            )
        )

    matched_processes: List[Dict] = []

    # --------------------------------------------------------
    # Search for processes connected to every resolved IP.
    # --------------------------------------------------------

    for ip in dns_ips:

        processes = (
            ip_process_index.get(
                ip,
                []
            )
        )

        for connection in processes:

            matched_processes.append(
                {
                    "pid": connection.get(
                        "pid"
                    ),

                    "process_name": connection.get(
                        "process_name",
                        "Unknown"
                    ),

                    "exe": connection.get(
                        "exe",
                        ""
                    ),

                    "username": connection.get(
                        "username",
                        ""
                    ),

                    "remote_ip": ip,

                    "remote_port": connection.get(
                        "remote_port"
                    ),

                    "local_ip": connection.get(
                        "local_ip"
                    ),

                    "local_port": connection.get(
                        "local_port"
                    ),

                    "status": connection.get(
                        "status"
                    ),
                }
            )

    # --------------------------------------------------------
    # Remove duplicates.
    # --------------------------------------------------------

    unique_matches = {}

    for process in matched_processes:

        key = (
            process.get("pid"),
            process.get("remote_ip"),
            process.get("remote_port"),
        )

        unique_matches[
            key
        ] = process

    matched_processes = list(
        unique_matches.values()
    )

    return {
        "domain": domain,

        "resolved_ips": sorted(
            dns_ips
        ),

        "matched_processes":
            matched_processes,

        "correlated":
            bool(
                matched_processes
            ),

        "timestamp":
            datetime.now().isoformat(),
    }


# ============================================================
# CORRELATE COMPLETE DNS CACHE
# ============================================================

def correlate_dns_cache_with_processes(
    dns_entries: Dict[str, Set[str]],
) -> List[Dict]:
    """
    Correlate many DNS domains with active processes.

    Important performance design:

    We take ONE network snapshot.

        psutil.net_connections()

    Then create:

        IP -> Process

    Once.

    Then we reuse it for all DNS domains.
    """

    # --------------------------------------------------------
    # Get current network connections once.
    # --------------------------------------------------------

    connections = (
        get_active_network_connections()
    )

    # --------------------------------------------------------
    # Build IP -> process lookup.
    # --------------------------------------------------------

    ip_process_index = (
        build_ip_process_index(
            connections
        )
    )

    results: List[Dict] = []

    # --------------------------------------------------------
    # Limit number of domains.
    # --------------------------------------------------------

    domains = list(
        dns_entries.keys()
    )[
        :MAX_DOMAINS_TO_CHECK
    ]

    # --------------------------------------------------------
    # Correlate every domain.
    # --------------------------------------------------------

    for domain in domains:

        result = (
            correlate_domain_with_processes(
                domain=domain,

                dns_ips=dns_entries.get(
                    domain,
                    set()
                ),

                ip_process_index=
                    ip_process_index,
            )
        )

        results.append(
            result
        )

    return results


# ============================================================
# PRINT CORRELATION RESULT
# ============================================================

def print_correlation_result(
    result: Dict
) -> None:
    """
    Print a human-readable correlation result.
    """

    print()
    print(
        "=" * 70
    )

    print(
        "SENTINEL DNS <-> PROCESS CORRELATION"
    )

    print(
        "=" * 70
    )

    # --------------------------------------------------------
    # Domain
    # --------------------------------------------------------

    print(
        f"Domain: "
        f"{result.get('domain', 'Unknown')}"
    )

    print(
        f"Timestamp: "
        f"{result.get('timestamp', 'Unknown')}"
    )

    # --------------------------------------------------------
    # DNS resolution
    # --------------------------------------------------------

    print()
    print(
        "DNS RESOLUTION"
    )

    resolved_ips = result.get(
        "resolved_ips",
        []
    )

    if resolved_ips:

        for ip in resolved_ips:

            print(
                f"  - {ip}"
            )

    else:

        print(
            "  - No IP address found"
        )

    # --------------------------------------------------------
    # Process correlation
    # --------------------------------------------------------

    print()
    print(
        "PROCESS CORRELATION"
    )

    processes = result.get(
        "matched_processes",
        []
    )

    if not processes:

        print(
            "  - No active process connection "
            "matched these IP addresses."
        )

        print()

        print(
            "[INFO] This does NOT mean the domain is safe."
        )

        print(
            "[INFO] The connection may have already "
            "closed."
        )

    else:

        for process in processes:

            print()

            print(
                f"  Process: "
                f"{process.get('process_name', 'Unknown')}"
            )

            print(
                f"  PID: "
                f"{process.get('pid', 'Unknown')}"
            )

            print(
                f"  Remote IP: "
                f"{process.get('remote_ip', 'Unknown')}"
            )

            print(
                f"  Remote Port: "
                f"{process.get('remote_port', 'Unknown')}"
            )

            print(
                f"  Status: "
                f"{process.get('status', 'Unknown')}"
            )

            if process.get("exe"):

                print(
                    f"  Executable: "
                    f"{process.get('exe')}"
                )

            if process.get("username"):

                print(
                    f"  User: "
                    f"{process.get('username')}"
                )

    print()

    print(
        "=" * 70
    )


# ============================================================
# PROCESS CORRELATION SCORING
# ============================================================

def calculate_process_correlation_score(
    local_dns_score: int,
    threat_intel_score: int,
    process_count: int,
) -> int:
    """
    Calculate a temporary combined score.

    Current logic:

        Local DNS score
             +
        VirusTotal score
             +
        10 points if a process is actively connected

    Maximum = 100.

    Example:

        Local DNS       = 35
        VirusTotal      = 20
        Process found   = +10

        Total            = 65
    """

    score = (
        local_dns_score
        + threat_intel_score
    )

    if process_count > 0:

        score += 10

    return min(
        score,
        100
    )


def get_correlation_risk_level(
    score: int
) -> str:
    """
    Convert a numeric score into a Sentinel risk level.

        70+ = CRITICAL
        50+ = HIGH
        20+ = MODERATE
        <20 = LOW
    """

    if score >= 70:

        return "CRITICAL"

    if score >= 50:

        return "HIGH"

    if score >= 20:

        return "MODERATE"

    return "LOW"


def should_generate_process_alert(
    local_dns_score: int,
    threat_intel_score: int,
    process_count: int,
) -> bool:
    """
    Decide whether DNS + process correlation is strong enough
    to generate an alert.

    Current rules:

    1. Strong VirusTotal result + process
       -> ALERT

    2. Suspicious DNS + process
       -> ALERT

    3. Combined score >= 50
       -> ALERT

    These rules are intentionally simple for now.

    Later we will move this into the central Sentinel
    risk engine.
    """

    # --------------------------------------------------------
    # Strong threat intelligence + active process.
    # --------------------------------------------------------

    if (
        process_count > 0
        and threat_intel_score >= 40
    ):

        return True

    # --------------------------------------------------------
    # Suspicious DNS + active process.
    # --------------------------------------------------------

    if (
        process_count > 0
        and local_dns_score >= 25
    ):

        return True

    # --------------------------------------------------------
    # Combined score.
    # --------------------------------------------------------

    combined_score = (
        calculate_process_correlation_score(
            local_dns_score,
            threat_intel_score,
            process_count,
        )
    )

    if combined_score >= 50:

        return True

    return False


# ============================================================
# AUTOMATIC CORRELATION TEST
# ============================================================

def run_correlation_test() -> None:
    """
    Run a complete automatic DNS/process correlation test.

    Steps:

        1. Read DNS cache.
        2. Read active network connections.
        3. Build IP -> process index.
        4. Correlate domains.
        5. Display domains with process matches.

    If Windows DNS cache is empty, we automatically show
    useful diagnostics instead of simply failing.
    """

    print()
    print(
        "=" * 70
    )

    print(
        "SENTINEL DNS <-> PROCESS CORRELATION TEST"
    )

    print(
        "=" * 70
    )

    # ========================================================
    # STEP 1
    # ========================================================

    print()
    print(
        "[1] Reading Windows DNS cache..."
    )

    dns_entries = (
        get_dns_cache_entries()
    )

    if not dns_entries:

        print()
        print(
            "[WARNING] No DNS cache entries were found."
        )

        print()
        print(
            "This does NOT mean DNS monitoring is broken."
        )

        print(
            "Windows may currently have an empty DNS cache."
        )

        print()
        print(
            "[INFO] We will still test the "
            "process/network side."
        )

    else:

        print(
            f"[OK] Found "
            f"{len(dns_entries)} "
            f"DNS domains."
        )

    # ========================================================
    # STEP 2
    # ========================================================

    print()
    print(
        "[2] Reading active network connections..."
    )

    connections = (
        get_active_network_connections()
    )

    print(
        f"[OK] Found "
        f"{len(connections)} "
        f"active process connections."
    )

    # ========================================================
    # STEP 3
    # ========================================================

    print()
    print(
        "[3] Building IP -> Process index..."
    )

    ip_process_index = (
        build_ip_process_index(
            connections
        )
    )

    print(
        f"[OK] Indexed "
        f"{len(ip_process_index)} "
        f"remote IP addresses."
    )

    # ========================================================
    # STEP 4
    # ========================================================

    if not dns_entries:

        print()
        print(
            "[4] DNS correlation skipped because "
            "the Windows DNS cache is empty."
        )

        print()
        print(
            "Try opening a few websites first, "
            "then run option 1 again."
        )

        return

    print()
    print(
        "[4] Correlating DNS domains with processes..."
    )

    results = []

    for domain in list(
        dns_entries.keys()
    )[
        :MAX_DOMAINS_TO_CHECK
    ]:

        result = (
            correlate_domain_with_processes(

                domain=domain,

                dns_ips=dns_entries[
                    domain
                ],

                ip_process_index=
                    ip_process_index,
            )
        )

        results.append(
            result
        )

    # ========================================================
    # STEP 5
    # ========================================================

    correlated_results = [
        result
        for result in results
        if result.get(
            "correlated"
        )
    ]

    print()
    print(
        f"[OK] Correlated "
        f"{len(correlated_results)} "
        f"domains with active processes."
    )

    # ========================================================
    # NO MATCH
    # ========================================================

    if not correlated_results:

        print()
        print(
            "[INFO] No DNS domain currently has "
            "a matching active process."
        )

        print()
        print(
            "This can happen because:"
        )

        print(
            "  1. The connection is already closed."
        )

        print(
            "  2. The process is using a different IP."
        )

        print(
            "  3. The DNS record is stale."
        )

        print(
            "  4. Windows does not expose the "
            "process-to-DNS relationship directly."
        )

        return

    # ========================================================
    # DISPLAY MATCHES
    # ========================================================

    for result in correlated_results:

        print_correlation_result(
            result
        )


# ============================================================
# INTERACTIVE DOMAIN ANALYZER
# ============================================================

def interactive_mode() -> None:
    """
    Analyze one specific domain.

    Example:

        google.com

    Sentinel will:

        1. Check Windows DNS cache.
        2. If necessary, resolve the domain.
        3. Get active connections.
        4. Find matching processes.
        5. Display the result.
    """

    print()
    print(
        "=" * 70
    )

    print(
        "SENTINEL DNS <-> PROCESS INTERACTIVE ANALYZER"
    )

    print(
        "=" * 70
    )

    domain = input(
        "\nEnter domain: "
    ).strip()

    domain = normalize_domain(
        domain
    )

    if not domain:

        print(
            "[ERROR] Domain cannot be empty."
        )

        return

    # ========================================================
    # STEP 1
    # ========================================================

    print()
    print(
        "[1] Checking Windows DNS cache..."
    )

    dns_entries = (
        get_dns_cache_entries()
    )

    dns_ips = dns_entries.get(
        domain,
        set()
    )

    if dns_ips:

        print(
            f"[OK] Found {len(dns_ips)} "
            f"cached IP address(es)."
        )

    else:

        print(
            "[INFO] Domain was not found "
            "in Windows DNS cache."
        )

    # ========================================================
    # STEP 2
    # ========================================================

    if not dns_ips:

        print()
        print(
            "[2] Performing normal DNS resolution..."
        )

        dns_ips = resolve_domain(
            domain
        )

        if dns_ips:

            print(
                f"[OK] Resolved "
                f"{len(dns_ips)} "
                f"IP address(es)."
            )

        else:

            print(
                "[ERROR] Could not resolve domain."
            )

            return

    else:

        print(
            "[2] DNS resolution already available "
            "from cache."
        )

    # ========================================================
    # STEP 3
    # ========================================================

    print()
    print(
        "[3] Reading active network connections..."
    )

    connections = (
        get_active_network_connections()
    )

    print(
        f"[OK] Found "
        f"{len(connections)} "
        f"connections."
    )

    # ========================================================
    # STEP 4
    # ========================================================

    print()
    print(
        "[4] Building IP -> Process index..."
    )

    ip_process_index = (
        build_ip_process_index(
            connections
        )
    )

    print(
        f"[OK] Indexed "
        f"{len(ip_process_index)} "
        f"remote IP addresses."
    )

    # ========================================================
    # STEP 5
    # ========================================================

    print()
    print(
        "[5] Correlating domain with processes..."
    )

    result = (
        correlate_domain_with_processes(

            domain=domain,

            dns_ips=dns_ips,

            ip_process_index=
                ip_process_index,
        )
    )

    # ========================================================
    # DISPLAY RESULT
    # ========================================================

    print_correlation_result(
        result
    )


# ============================================================
# MAIN MENU
# ============================================================

def main() -> None:
    """
    Main Sentinel DNS/process correlation menu.
    """

    while True:

        print()
        print(
            "=" * 70
        )

        print(
            "SENTINEL - DNS <-> PROCESS MONITORING"
        )

        print(
            "=" * 70
        )

        print()
        print(
            "1. Run automatic DNS/process correlation test"
        )

        print(
            "2. Analyze a specific domain"
        )

        print(
            "3. Exit"
        )

        print()

        choice = input(
            "Select option: "
        ).strip()

        # ----------------------------------------------------
        # OPTION 1
        # ----------------------------------------------------

        if choice == "1":

            run_correlation_test()

        # ----------------------------------------------------
        # OPTION 2
        # ----------------------------------------------------

        elif choice == "2":

            interactive_mode()

        # ----------------------------------------------------
        # OPTION 3
        # ----------------------------------------------------

        elif choice == "3":

            print()
            print(
                "[DNS-PROCESS] Exiting "
                "Sentinel DNS <-> Process Monitor..."
            )

            break

        # ----------------------------------------------------
        # INVALID OPTION
        # ----------------------------------------------------

        else:

            print()
            print(
                "[ERROR] Invalid option."
            )


# ============================================================
# PROGRAM ENTRY POINT
# ============================================================

if __name__ == "__main__":

    main()