"""Network connection analysis: ports, address type, process context, beaconing.

Pure module (imports only the ledger and blocklists) so the agent can reuse it.
A port number alone is weak evidence (8888 is Jupyter), so the verdict comes
from combining the port, WHO is connecting, and HOW they connect.
"""

from __future__ import annotations

import ipaddress

from app.services import blocklists
from app.services.scoring import Ledger

# port -> (points, plain-language meaning). Weak ports score low on purpose.
PORT_INTEL: dict[int, tuple[int, str]] = {
    4444: (40, "the default Metasploit / reverse-shell port"),
    31337: (40, "the classic 'elite' backdoor port (Back Orifice)"),
    1337: (22, "a port popular with hacking tools"),
    12345: (35, "the NetBus trojan port"),
    54321: (30, "a known backdoor port"),
    1604: (35, "the DarkComet RAT port"),
    5555: (25, "a port used by remote-access trojans and Android debug bridges"),
    6667: (30, "an IRC port, historically used for botnet control"),
    6697: (28, "an IRC (TLS) port, historically used for botnet control"),
    9001: (28, "a Tor relay port"),
    9030: (22, "a Tor directory port"),
    9050: (28, "the Tor SOCKS proxy port"),
    9150: (28, "the Tor Browser proxy port"),
    3389: (20, "Remote Desktop to an outside address"),
    445: (22, "SMB file sharing to an outside address (data theft / worm spread)"),
    139: (20, "NetBIOS file sharing to an outside address"),
    23: (20, "unencrypted Telnet"),
    5900: (18, "VNC remote control"),
    7777: (12, "a port often used by game servers and some trojans"),
    8888: (6, "a common development port (Jupyter, proxies)"),
    4443: (10, "a non-standard 'HTTPS-like' port"),
}

SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
                "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "installutil.exe", "regasm.exe",
                "regsvcs.exe", "msbuild.exe", "wmic.exe", "cmstp.exe", "odbcconf.exe"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe", "visio.exe"}
# Programs that legitimately open connections to the web.
EXPECTED_WEB = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "iexplore.exe", "svchost.exe",
                "teams.exe", "slack.exe", "discord.exe", "onedrive.exe", "code.exe", "spotify.exe", "zoom.exe",
                "outlook.exe", "thunderbird.exe", "git.exe", "git-remote-https.exe", "node.exe", "python.exe",
                "pythonw.exe", "claude.exe", "curl.exe", "wget.exe", "ssh.exe", "windowsupdate.exe", "msmpeng.exe"}
TEMP_DIRS = ("\\appdata\\local\\temp", "\\windows\\temp", "\\users\\public", "\\downloads", "\\$recycle.bin", "\\programdata")

_INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                  ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
                   "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10")]


def is_internal(ip: str) -> bool:
    """Home/office/loopback addresses. Documentation ranges count as external."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _INTERNAL_NETS)


def analyze_connection(ip: str, port: int, protocol: str = "TCP", *, process_name: str | None = None,
                       process_path: str | None = None, beacon: dict | None = None) -> dict:
    """Score one outbound connection. ``beacon`` = {count, mean_interval, cv}."""
    led = Ledger(caps={"port": 45, "context": 50, "reputation": 100, "behaviour": 40})
    proc = (process_name or "").lower().strip()
    path = (process_path or "").lower().replace("/", "\\")
    internal = is_internal(ip)
    facts = {"internal": internal, "process": proc or None}

    hit = blocklists.lookup_ip(ip)
    if hit:
        led.add("ip_blocklist", "reputation", 100, f"the destination is on your local IP blocklist ({hit['label']})")
        led.force_min(100.0, f"the destination is on your local IP blocklist ({hit['label']})")

    if internal:
        # Same-network traffic is almost never an incident by itself.
        if port in PORT_INTEL and PORT_INTEL[port][0] >= 30 and proc in SCRIPT_HOSTS | OFFICE:
            led.add("internal_odd", "port", 15, f"{proc} connects to a local machine on {port} ({PORT_INTEL[port][1]})")
        else:
            led.info("internal", "context", "connection stays inside your local network")
    else:
        if port in PORT_INTEL:
            pts, meaning = PORT_INTEL[port]
            led.add("port", "port", pts, f"connects out on port {port}, {meaning}")

        if proc in SCRIPT_HOSTS:
            led.add("scripthost_net", "context", 32, f"{proc} (a script/admin tool) is making an outbound connection to the internet")
        elif proc in OFFICE and port not in (80, 443):
            led.add("office_net", "context", 30, f"{proc} is connecting out on an unusual port ({port})")
        elif proc and proc not in EXPECTED_WEB and port not in (80, 443, 53, 8080, 8443):
            led.add("odd_proc_port", "context", 8, f"{proc} connects out on a non-standard port ({port})")

        if path and any(d in path for d in TEMP_DIRS) and proc not in EXPECTED_WEB:
            led.add("temp_net", "context", 15, "a program running from a temporary or download folder is connecting to the internet")

    if beacon and beacon.get("count", 0) >= 6 and beacon.get("cv") is not None and beacon["cv"] < 0.25:
        led.add("beacon", "behaviour", 30,
                f"connects at a regular interval (every ~{beacon.get('mean_interval', 0):.0f}s, {beacon['count']} times): "
                "a 'beacon' pattern used by remote-control malware")
        facts["beacon"] = beacon

    r = led.result(empty="nothing suspicious about this connection")
    r["facts"] = facts
    return r
