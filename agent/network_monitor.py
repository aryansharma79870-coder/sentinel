import sys
import time
import threading
from pathlib import Path
from collections import defaultdict, deque

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR

SUSPICIOUS_PORTS = {6667, 6697, 4444, 31337, 12345, 54321}
EXFIL_WINDOW_SECONDS = 30
EXFIL_BYTE_THRESHOLD = 20_000_000

_flow_bytes = defaultdict(lambda: deque())
_lock = threading.Lock()


def _record_flow(dest_ip: str, size: int):
    now = time.time()
    with _lock:
        dq = _flow_bytes[dest_ip]
        dq.append((now, size))
        while dq and now - dq[0][0] > EXFIL_WINDOW_SECONDS:
            dq.popleft()
        total = sum(s for _, s in dq)
    return total


def _handle_packet(packet):
    if IP not in packet:
        return
    dst_ip = packet[IP].dst
    size = len(packet)

    if TCP in packet:
        dport = packet[TCP].dport
        if dport in SUSPICIOUS_PORTS:
            _raise_alert("network_anomaly", f"{dst_ip}:{dport}", 60, "moderate",
                         f"outbound connection to port {dport}, historically associated with malware C2 traffic")

    total_recent_bytes = _record_flow(dst_ip, size)
    if total_recent_bytes > EXFIL_BYTE_THRESHOLD:
        _raise_alert("network_anomaly", dst_ip, 70, "high",
                     f"{total_recent_bytes / 1_000_000:.1f} MB sent to {dst_ip} in the last "
                     f"{EXFIL_WINDOW_SECONDS}s -- unusual volume, possible data exfiltration")

    if packet.haslayer(DNSQR):
        queried_domain = packet[DNSQR].qname.decode(errors="ignore").rstrip(".")
        _check_dns_query(queried_domain)


def _check_dns_query(domain: str):
    from app.services.url_analysis import typosquat_check
    result = typosquat_check(domain)
    if result.get("is_typosquat"):
        _raise_alert("network_anomaly", domain, 75, "high",
                     f"DNS lookup for '{domain}' mimics known brand '{result['mimics']}' "
                     f"(edit distance {result['edit_distance']}) -- likely phishing infrastructure")


def _raise_alert(incident_type, target, score, level, reasoning):
    from app.services.alerting import publish_alert
    print(f"[Sentinel Network Monitor] ALERT ({level}, {score}): {target} -- {reasoning}")
    publish_alert(incident_type, target, score, level, reasoning)


def run_monitor(interface: str = None):
    print(f"[Sentinel Network Monitor] Starting capture on interface: {interface or 'default'}")
    print("[Sentinel Network Monitor] Requires admin/root privileges to see raw packets.")
    sniff(iface=interface, prn=_handle_packet, store=False)


if __name__ == "__main__":
    run_monitor()
