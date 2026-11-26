"""
Sentinel System Monitoring API.
Provides endpoints for live Process monitoring, Network connection monitoring,
and interactive threat simulations for presentations and testing.
"""

import time

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
import psutil

from app.core.config import settings
from app.core.security import get_current_user
from app.models.models import User
from app.services.alerting import publish_alert
from app.services.network_analysis import analyze_connection
from app.services.process_analysis import analyze_process

router = APIRouter(prefix="/monitor", tags=["monitor"])

# Friendly names for well-known ports shown on the network map.
PORT_NAMES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 80: "HTTP",
    110: "POP3", 123: "NTP", 135: "Windows RPC", 137: "NetBIOS name", 138: "NetBIOS datagram", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB file sharing", 465: "SMTPS", 587: "SMTP submit", 993: "IMAPS",
    995: "POP3S", 1433: "SQL Server", 1900: "SSDP / UPnP", 3306: "MySQL", 3389: "Remote Desktop",
    5040: "Windows CDP", 5353: "mDNS", 5355: "LLMNR", 5357: "WS-Discovery", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 7680: "Delivery Optimization", 8000: "Sentinel API", 8080: "HTTP alt",
    8443: "HTTPS alt", 5173: "Sentinel dashboard", 9050: "Tor SOCKS", 27017: "MongoDB", 4444: "Metasploit default",
}
# Services that are risky when reachable from other machines.
RISKY_EXPOSED = {21: "FTP", 23: "Telnet", 3389: "Remote Desktop", 5900: "VNC", 6379: "Redis",
                 27017: "MongoDB", 5432: "PostgreSQL", 3306: "MySQL", 1433: "SQL Server", 4444: "Metasploit default"}


_CACHE_TTL = 3.0
_cache: dict[str, tuple[float, dict]] = {}


def _cache_get(key: str):
    """Collecting process data costs seconds on Windows; share it briefly."""
    hit = _cache.get(key)
    return hit[1] if hit and time.monotonic() - hit[0] < _CACHE_TTL else None


def _cache_put(key: str, value: dict) -> dict:
    _cache[key] = (time.monotonic(), value)
    return value


@router.get("/processes")
def get_live_processes(current_user: User = Depends(get_current_user)):
    """Running programs, each judged by context (parent, command line, location).

    A program is only flagged when its behaviour is suspicious; merely being
    ``powershell.exe`` or ``cmd.exe`` is not. Each flagged row says why.
    """
    cached = _cache_get("processes")
    if cached is not None:
        return cached

    snapshot = []
    names: dict[int, str] = {}
    parents: dict[int, int] = {}
    for proc in psutil.process_iter(["pid", "ppid", "name", "cpu_percent", "memory_info", "exe", "cmdline"]):
        try:
            info = proc.info
            names[info["pid"]] = (info["name"] or "").lower()
            parents[info["pid"]] = info.get("ppid") or 0
            snapshot.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    def ancestors_of(pid: int, limit: int = 5) -> list[str]:
        chain, seen, cur = [], {pid}, parents.get(pid, 0)
        while cur and cur not in seen and len(chain) < limit + 1:
            seen.add(cur)
            chain.append(names.get(cur, ""))
            cur = parents.get(cur, 0)
        return chain[1:]   # chain[0] is the direct parent, passed separately

    processes = []
    for info in snapshot:
        name = info["name"] or "unknown"
        mem = info["memory_info"]
        mem_mb = round((mem.rss if mem else 0) / (1024 * 1024), 1)
        cpu = info["cpu_percent"] or 0.0
        cmdline = " ".join(info["cmdline"] or []) if info.get("cmdline") else ""

        analysis = analyze_process(
            name, names.get(info.get("ppid")), cmdline, info.get("exe"),
            ancestors=ancestors_of(info["pid"]),
        )
        score, level = analysis["score"], analysis["level"]
        reason = analysis["reasoning"] if score >= 25 else None
        if level in ("low",) and cpu > 90.0:
            level, reason = "moderate", "using more than 90% CPU"

        processes.append({
            "pid": info["pid"],
            "name": name,
            "cpu": cpu,
            "memory_mb": mem_mb,
            "status": "Suspicious" if level in ("moderate", "high", "critical") else "Normal",
            "risk_level": level,
            "risk_score": score,
            "reason": reason,
        })

    # Suspicious first (worst first), then by highest memory
    processes.sort(key=lambda p: (p["risk_score"] >= 25, p["risk_score"], p["memory_mb"]), reverse=True)
    return _cache_put("processes", {
        "count": len(processes),
        "processes": processes[:40],
    })


@router.get("/network")
def get_live_network(current_user: User = Depends(get_current_user)):
    """Return the real established connections observed on this host, in context.

    An empty list is a valid result. This endpoint never substitutes
    synthetic connections, because fabricated telemetry in a security
    product is misleading.
    """
    connections = []
    error = None

    try:
        names = {}
        for p in psutil.process_iter(["pid", "name", "exe"]):
            names[p.info["pid"]] = (p.info["name"] or "", p.info.get("exe") or "")

        for c in psutil.net_connections(kind="inet"):
            if c.raddr and c.status == "ESTABLISHED":
                dest_ip, dest_port = c.raddr
                pname, ppath = names.get(c.pid, ("", ""))
                analysis = analyze_connection(dest_ip, dest_port, "TCP", process_name=pname, process_path=ppath)
                score, level = analysis["score"], analysis["level"]
                flagged = level in ("moderate", "high", "critical")
                connections.append({
                    "local_addr": f"{c.laddr.ip}:{c.laddr.port}",
                    "remote_addr": f"{dest_ip}:{dest_port}",
                    "port": dest_port,
                    "protocol": "TCP",
                    "status": c.status,
                    "pid": c.pid,
                    "process": pname or None,
                    "suspicious": flagged,
                    "risk_level": level,
                    "risk_score": score,
                    "reason": analysis["reasoning"] if flagged else None,
                })
        connections.sort(key=lambda c: (c["risk_score"], c["suspicious"]), reverse=True)
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"

    payload = {
        "count": len(connections),
        "connections": connections[:40],
        "available": error is None,
        "source": "psutil.net_connections",
    }
    if error:
        payload["error"] = error
    return payload


def _zone(ip: str) -> str:
    """loopback | local | internet (documentation ranges count as internet)."""
    from app.services.network_analysis import is_internal
    if ip.startswith("127.") or ip in ("::1", "0:0:0:0:0:0:0:1"):
        return "loopback"
    return "local" if is_internal(ip) else "internet"


@router.get("/topology")
def get_topology(current_user: User = Depends(get_current_user)):
    """Everything needed to draw this computer on a network map, from live data.

    * ``host``: hostname and the network interfaces that are up (with addresses)
    * ``listening``: ports this computer accepts connections on, and whether they
      are reachable from other machines or only from this one
    * ``connections``: every established connection, with the program that owns
      it, the remote port, its network zone and a context-aware risk verdict
    Nothing is simulated: an empty list is a valid answer.
    """
    cached = _cache_get("topology")
    if cached is not None:
        return cached

    import socket as _socket

    procs: dict[int, tuple[str, str]] = {}
    for p in psutil.process_iter(["pid", "name", "exe"]):
        try:
            procs[p.info["pid"]] = (p.info["name"] or "", p.info.get("exe") or "")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # ── interfaces ────────────────────────────────────────────────────
    interfaces = []
    try:
        stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            if name in stats and not stats[name].isup:
                continue
            for a in addrs:
                if a.family not in (_socket.AF_INET, _socket.AF_INET6):
                    continue
                ip = a.address.split("%")[0]
                if ip.startswith("fe80"):
                    continue   # link-local IPv6 adds noise, not information
                interfaces.append({
                    "name": name,
                    "ip": ip,
                    "family": "IPv4" if a.family == _socket.AF_INET else "IPv6",
                    "zone": _zone(ip),
                    "speed_mbps": stats[name].speed if name in stats else None,
                })
    except Exception:
        pass

    listening: dict[tuple, dict] = {}
    connections = []
    error = None
    try:
        for c in psutil.net_connections(kind="inet"):
            pname, ppath = procs.get(c.pid, ("", ""))
            if c.status == "LISTEN" and c.laddr:
                addr, port = c.laddr.ip, c.laddr.port
                exposure = ("this computer only" if addr.startswith("127.") or addr == "::1"
                            else "all networks" if addr in ("0.0.0.0", "::") else f"interface {addr}")
                key = (port, pname.lower())
                entry = listening.setdefault(key, {
                    "port": port, "process": pname or None, "pid": c.pid,
                    "service": PORT_NAMES.get(port), "addresses": [], "exposure": exposure,
                })
                if addr not in entry["addresses"]:
                    entry["addresses"].append(addr)
                if exposure == "all networks":
                    entry["exposure"] = "all networks"
                continue

            if c.raddr and c.status == "ESTABLISHED":
                rip, rport = c.raddr
                a = analyze_connection(rip, rport, "TCP", process_name=pname, process_path=ppath)
                connections.append({
                    "local_port": c.laddr.port if c.laddr else None,
                    "remote_ip": rip,
                    "remote_port": rport,
                    "service": PORT_NAMES.get(rport),
                    "pid": c.pid,
                    "process": pname or "unknown",
                    "zone": _zone(rip),
                    "risk_level": a["level"],
                    "risk_score": a["score"],
                    "reason": a["reasoning"] if a["score"] >= 25 else None,
                })
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"

    listen_list = []
    for entry in listening.values():
        note = None
        if entry["exposure"] == "all networks" and entry["port"] in RISKY_EXPOSED:
            note = f"{RISKY_EXPOSED[entry['port']]} is reachable from other machines on your network"
        entry["note"] = note
        listen_list.append(entry)
    listen_list.sort(key=lambda e: (e["note"] is None, e["exposure"] != "all networks", e["port"]))
    connections.sort(key=lambda c: (-c["risk_score"], c["zone"] != "internet", c["process"]))

    try:
        boot = psutil.boot_time()
    except Exception:
        boot = None

    payload = {
        "host": {
            "hostname": _socket.gethostname(),
            "interfaces": interfaces,
            "boot_time": boot,
        },
        "listening": listen_list[:60],
        "connections": connections[:150],
        "counts": {
            "connections": len(connections),
            "listening": len(listen_list),
            "exposed": sum(1 for e in listen_list if e["exposure"] == "all networks"),
            "flagged": sum(1 for c in connections if c["risk_score"] >= 25),
            "internet": sum(1 for c in connections if c["zone"] == "internet"),
        },
        "available": error is None,
    }
    if error:
        payload["error"] = error
    return _cache_put("topology", payload)


class SimulationRequest(BaseModel):
    threat_type: str  # "process", "network", "url", "file"


@router.post("/simulate")
def simulate_threat(
    payload: SimulationRequest,
    current_user: User = Depends(get_current_user),
):
    """
    Create a clearly-labelled demo incident for presentations.

    Disabled unless ENV=development, and every created incident is marked
    with a [SIMULATED] prefix so demo data can never be mistaken for a real
    detection in the incident history or in evaluation results.
    """
    if settings.ENV.strip().lower() != "development":
        raise HTTPException(
            status_code=403,
            detail="Threat simulation is disabled outside development (set ENV=development).",
        )

    threat_type = payload.threat_type.lower().strip()

    if threat_type == "process":
        target = "powershell.exe (spawned by winword.exe - PID 4820)"
        score = 85.0
        level = "critical"
        reason = "Macro Malware Pattern: Microsoft Word spawned an unauthorized PowerShell child process with hidden window flags."
        inc_type = "process_anomaly"

    elif threat_type == "network":
        target = "198.51.100.24:4444 (C2 Beacon, documentation address)"
        score = 80.0
        level = "high"
        reason = "Suspicious outbound connection detected to known Metasploit/CobaltStrike default C2 port 4444."
        inc_type = "network_anomaly"

    elif threat_type == "file":
        target = "invoice_payment_receipt.pdf.exe"
        score = 90.0
        level = "critical"
        reason = "Double extension anomaly: File signature matches Windows PE Executable disguised with .pdf icon; suspicious imports VirtualAlloc detected."
        inc_type = "malicious_file"

    else:  # url
        target = "http://paypa1-account-security-update.xyz/login"
        score = 85.0
        level = "high"
        reason = "Typosquatting detected: mimics 'paypal' with edit distance 1; suspicious keywords 'login', 'account', 'security' in path."
        inc_type = "phishing_url"

    alert = publish_alert(
        inc_type,
        f"[SIMULATED] {target}",
        score,
        level,
        f"[Demo simulation] {reason}",
    )
    return {
        "status": "simulated",
        "simulated": True,
        "alert": alert,
    }



@router.get("/tripwire")
def tripwire(current_user: User = Depends(get_current_user)):
    """Whether the ransomware tripwire is armed, and where its decoys are."""
    from app.services import tripwire_state
    return tripwire_state.snapshot()
