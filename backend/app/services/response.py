"""Response actions: trust, quarantine, end process, block, and undo.

Everything here acts on THIS computer (the one running the backend, which in
Sentinel's design is the same machine the agent watches). Each action is
guarded so a mistake cannot hurt the system:

* Quarantine only moves a file whose SHA-256 still matches the scanned file, only
  for paths reported by the agent (never a path typed by a dashboard user), and
  never inside Windows or Program Files. The vault copy is XOR-encoded so it can
  never be run by accident. Restore puts it back without overwriting anything.
* Ending a process checks the PID still belongs to the same program, and refuses
  genuine Windows system processes and Sentinel itself.
* Blocking always adds the domain/IP to Sentinel's own blocklist (works without
  admin rights). When the backend runs as administrator it also adds a Windows
  Firewall rule (IP) or a hosts-file entry (domain). Both are undoable.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import psutil
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.models import Incident, ResponseAction, TrustRule, User, utcnow
from app.services import blocklists
from app.services.url_deep import is_trusted_apex, split_host

XOR_KEY = 0xA5
MAX_QUARANTINE_BYTES = 512 * 1024 * 1024

# Genuine Windows processes that must never be ended (when they run from Windows).
PROTECTED_PROCESSES = {"system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
                       "lsass.exe", "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe", "lsaiso.exe",
                       "msmpeng.exe", "registry", "memory compression", "sihost.exe", "ctfmon.exe"}


class ActionError(Exception):
    """A user-facing reason an action could not be performed."""


# ──────────────────────────────────────────────────────────────────────────────
# Trust
# ──────────────────────────────────────────────────────────────────────────────

def _latest(evidence: dict | None) -> dict:
    if not isinstance(evidence, dict):
        return {}
    inner = evidence.get("latest_scan")
    return inner if isinstance(inner, dict) else evidence


def trust_target(incident_type: str, evidence: dict | None) -> tuple[str, str, str] | None:
    """What "trust this" means for an incident: (kind, value, human label)."""
    scan = _latest(evidence)
    if incident_type == "malicious_file":
        sha = ((scan.get("hashes") or {}).get("sha256") or scan.get("sha256") or "").lower()
        if re.fullmatch(r"[0-9a-f]{64}", sha):
            return "file_hash", sha, f"the file {scan.get('filename') or 'with this fingerprint'} (SHA-256 {sha[:12]}…)"
    elif incident_type == "phishing_url":
        facts = (scan.get("structure_analysis") or {}).get("facts") or {}
        domain = (facts.get("registered_domain") or scan.get("domain") or "").lower().strip(".")
        if not domain and scan.get("url"):
            domain = split_host((re.sub(r"^\w+://", "", scan["url"]).split("/")[0]).split("@")[-1].split(":")[0])[1]
        if domain:
            return "domain", domain, f"links on {domain}"
    elif incident_type in ("process_anomaly", "ransomware"):
        exe = (scan.get("exe_path") or "").lower().replace("/", "\\")
        name = (scan.get("process_name") or "").lower()
        if exe:
            return "program", exe, f"the program {exe}"
        if name:
            return "program", f"name:{name}", f"any program named {name}"
    elif incident_type == "network_anomaly":
        ip = scan.get("destination_ip")
        proc = (scan.get("process_name") or "").lower()
        if ip:
            return "connection", f"{proc}|{ip}", f"{proc or 'any program'} connecting to {ip}"
    return None


def match_trust(db: Session, principal: User | None, incident_type: str, evidence: dict | None) -> TrustRule | None:
    """Return the trust rule covering this detection, if any."""
    target = trust_target(incident_type, evidence)
    if not target:
        return None
    kind, value, _ = target
    q = db.query(TrustRule).filter(TrustRule.kind == kind, TrustRule.value == value)
    if principal is None:
        q = q.filter(TrustRule.owner_id.is_(None))
    else:
        q = q.filter(or_(TrustRule.owner_id.is_(None), TrustRule.owner_id == principal.id))
    return q.first()


def create_trust(db: Session, incident: Incident, user: User, note: str | None) -> TrustRule:
    target = trust_target(incident.incident_type, incident.evidence)
    if not target:
        raise ActionError("Sentinel can't tell what to trust for this incident (no fingerprint, domain, program or address recorded).")
    kind, value, label = target
    existing = db.query(TrustRule).filter(
        TrustRule.kind == kind, TrustRule.value == value,
        TrustRule.owner_id.is_(None) if incident.owner_id is None else TrustRule.owner_id == incident.owner_id,
    ).first()
    rule = existing or TrustRule(owner_id=incident.owner_id, kind=kind, value=value, label=label,
                                 created_by=user.email, source_incident_id=incident.id, hits=0)
    if note:
        rule.note = note[:2000]
    if not existing:
        db.add(rule)
    _close_incident(incident, user.email, f"Trusted: future detections of {label} will be closed automatically.")
    db.commit()
    db.refresh(rule)
    return rule


def _close_incident(incident: Incident, who: str, text: str, status: str = "false_positive") -> None:
    incident.status = status
    notes = list(incident.notes or [])
    notes.append({"at": utcnow().isoformat(), "by": who, "note": text})
    incident.notes = notes
    incident.updated_at = utcnow()


def _note(incident: Incident, who: str, text: str) -> None:
    notes = list(incident.notes or [])
    notes.append({"at": utcnow().isoformat(), "by": who, "note": text})
    incident.notes = notes
    incident.updated_at = utcnow()


# ──────────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────────

def quarantine_dir() -> Path:
    base = Path(settings.QUARANTINE_DIR) if settings.QUARANTINE_DIR else Path(__file__).resolve().parent.parent.parent / "data" / "quarantine"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _protected_roots() -> list[str]:
    roots = []
    for var in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        v = os.environ.get(var)
        if v:
            roots.append(os.path.normcase(os.path.abspath(v)))
    pd = os.environ.get("ProgramData")
    if pd:
        roots.append(os.path.normcase(os.path.join(pd, "Microsoft")))
    # Never quarantine Sentinel's own code.
    roots.append(os.path.normcase(str(Path(__file__).resolve().parent.parent.parent)))
    return roots


def _xor_copy(src: Path, dst: Path) -> str:
    """Copy src to dst XOR-encoding every byte; returns SHA-256 of the ORIGINAL bytes."""
    h = hashlib.sha256()
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        for chunk in iter(lambda: fi.read(1024 * 1024), b""):
            h.update(chunk)
            fo.write(bytes(b ^ XOR_KEY for b in chunk))
    return h.hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd: list[str]) -> tuple[bool, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        out = (p.stdout or p.stderr or "").strip()
        return p.returncode == 0, out[:300]
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _hosts_path() -> Path:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return Path(root) / "System32" / "drivers" / "etc" / "hosts"


# ──────────────────────────────────────────────────────────────────────────────
# Actions
# ──────────────────────────────────────────────────────────────────────────────

def available_actions(incident: Incident) -> list[dict]:
    """What the dashboard may offer for this incident, with reasons when not."""
    scan = _latest(incident.evidence)
    out = []
    if incident.incident_type == "malicious_file":
        path = scan.get("source_path")
        out.append({"kind": "quarantine", "label": "Quarantine file", "enabled": bool(path),
                    "why": None if path else "Uploaded from the dashboard: Sentinel does not know where your copy is. Delete it yourself."})
    elif incident.incident_type == "process_anomaly":
        out.append({"kind": "kill", "label": "End process", "enabled": bool(scan.get("pid")),
                    "why": None if scan.get("pid") else "No process ID was recorded."})
    elif incident.incident_type == "ransomware":
        pid = scan.get("pid")
        alive = _alive(pid, scan.get("process_name"))
        why = None if pid else "Sentinel could not tell which program did it. Check Task Manager for a program writing many files."
        if pid and not alive:
            why = "The suspect program is no longer running."
        out.append({"kind": "kill", "label": "End process", "enabled": bool(pid and alive), "why": why})
        # Windows' "all threads suspended" status can flicker, so also trust the agent's record.
        status = _proc_status(pid) if pid and alive else None
        if pid and alive and (status == "stopped" or scan.get("contained")):
            out.append({"kind": "resume", "label": "Unfreeze (it was harmless)", "enabled": True, "why": None})
        elif pid and alive:
            out.append({"kind": "suspend", "label": "Freeze program", "enabled": True, "why": None})
    elif incident.incident_type == "phishing_url":
        out.append({"kind": "block_domain", "label": "Block domain", "enabled": True, "why": None})
    elif incident.incident_type == "network_anomaly":
        out.append({"kind": "block_ip", "label": "Block address", "enabled": bool(scan.get("destination_ip")), "why": None})
    target = trust_target(incident.incident_type, incident.evidence)
    out.append({"kind": "trust", "label": "Trust this", "enabled": bool(target),
                "why": None if target else "Nothing identifiable to trust.", "target": target[2] if target else None})
    return out


def perform(db: Session, incident: Incident, kind: str, user: User) -> ResponseAction:
    handlers = {"quarantine": _quarantine, "kill": _kill, "block_domain": _block_domain, "block_ip": _block_ip,
                "suspend": _suspend, "resume": _resume}
    if kind not in handlers:
        raise ActionError("Unknown action.")
    action = ResponseAction(id=uuid.uuid4(), incident_id=incident.id, kind=kind, created_by=user.email)
    summary, details, reversible = handlers[kind](incident, action)
    action.summary = summary
    action.details = details
    action.reversible = "yes" if reversible else "no"
    action.status = "done"
    db.add(action)
    if kind == "suspend":
        _note(incident, user.email, f"Action taken: {summary}")       # still needs a decision
    else:
        _close_incident(incident, user.email, f"Action taken: {summary}",
                        status="false_positive" if kind == "resume" else "resolved")
    db.commit()
    db.refresh(action)
    return action


def undo(db: Session, action: ResponseAction, user: User) -> ResponseAction:
    if action.status != "done":
        raise ActionError("This action has already been undone.")
    if action.reversible != "yes":
        raise ActionError("This action cannot be undone.")
    d = dict(action.details or {})
    if action.kind == "quarantine":
        text = _restore(d)
    elif action.kind == "block_domain":
        text = _unblock_domain(d)
    elif action.kind == "block_ip":
        text = _unblock_ip(d)
    elif action.kind == "suspend":
        text = _resume_pid(d)
    else:
        raise ActionError("This action cannot be undone.")
    action.status = "undone"
    action.undone_at = utcnow()
    action.details = d
    _note(action.incident, user.email, f"Undone: {text}")
    db.commit()
    db.refresh(action)
    return action


# ── quarantine ───────────────────────────────────────────────────────────────

def _quarantine(incident: Incident, action: ResponseAction):
    if incident.incident_type != "malicious_file":
        raise ActionError("Only files can be quarantined.")
    scan = _latest(incident.evidence)
    raw = scan.get("source_path")
    if not raw:
        raise ActionError("This file was uploaded from the dashboard, so Sentinel does not know where it lives on disk. Delete your copy.")
    path = Path(os.path.abspath(raw))
    norm = os.path.normcase(str(path))
    if any(norm == r or norm.startswith(r + os.sep) for r in _protected_roots()):
        raise ActionError("Refusing to move a file inside Windows, Program Files or Sentinel itself.")
    if not path.is_file():
        raise ActionError("The file is no longer there (it may already have been moved or deleted).")
    size = path.stat().st_size
    if size > MAX_QUARANTINE_BYTES:
        raise ActionError("The file is too large to quarantine.")
    expected = ((scan.get("hashes") or {}).get("sha256") or scan.get("sha256") or "").lower()
    if not expected:
        raise ActionError("No fingerprint was recorded for this file, so Sentinel cannot be sure it is the same file.")

    vault = quarantine_dir() / f"{action.id}.qtn"
    actual = _xor_copy(path, vault)
    if actual != expected:
        vault.unlink(missing_ok=True)
        raise ActionError("The file has changed since it was scanned. Scan it again before quarantining.")
    try:
        path.unlink()
    except OSError as exc:
        vault.unlink(missing_ok=True)
        raise ActionError(f"Windows would not let Sentinel move the file ({exc.strerror or exc}). Close any program using it and try again.")
    details = {"original_path": str(path), "vault_file": vault.name, "sha256": expected, "size": size}
    return f"quarantined {path.name} (moved to the vault, encoded so it cannot run)", details, True


def _restore(d: dict) -> str:
    vault = quarantine_dir() / d.get("vault_file", "")
    if not vault.is_file():
        raise ActionError("The quarantined copy is missing from the vault.")
    target = Path(d["original_path"])
    if not target.parent.exists():
        raise ActionError(f"The original folder {target.parent} no longer exists.")
    if target.exists():
        target = target.with_name(f"{target.stem} (restored){target.suffix}")
    _xor_copy(vault, target)          # XOR again = original bytes
    if _sha256_file(target) != d.get("sha256"):
        target.unlink(missing_ok=True)
        raise ActionError("The restored file did not match the original fingerprint; the vault copy was kept.")
    vault.unlink(missing_ok=True)
    d["restored_to"] = str(target)
    return f"restored to {target}"


# ── end process ──────────────────────────────────────────────────────────────

def _alive(pid, name) -> bool:
    try:
        return bool(pid) and (not name or psutil.Process(int(pid)).name().lower() == str(name).lower())
    except (psutil.Error, ValueError):
        return False


def _proc_status(pid) -> str | None:
    try:
        return psutil.Process(int(pid)).status()
    except (psutil.Error, ValueError):
        return None


def _checked_process(incident: Incident) -> tuple[psutil.Process, str, str, int]:
    """The incident's process, verified to still be the same, safe-to-touch program."""
    scan = _latest(incident.evidence)
    pid = scan.get("pid")
    name = (scan.get("process_name") or "").lower()
    if not pid:
        raise ActionError("No process ID was recorded.")
    if pid in (0, 4) or pid == os.getpid() or pid == os.getppid():
        raise ActionError("Refusing to touch a system process or Sentinel itself.")
    try:
        proc = psutil.Process(int(pid))
        real = (proc.name() or "").lower()
        try:
            exe = (proc.exe() or "").lower()
        except psutil.Error:
            exe = ""
    except psutil.NoSuchProcess:
        raise ActionError("The process has already exited.")
    except psutil.AccessDenied:
        raise ActionError("Windows denied access to that process (run Sentinel as administrator).")
    if name and real != name:
        raise ActionError(f"PID {pid} now belongs to {real}, not {name}: the original process has exited.")
    windir = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")).lower()
    if real in PROTECTED_PROCESSES and (not exe or exe.startswith(windir)):
        raise ActionError(f"{real} is a genuine Windows process and must not be touched.")
    if "sentinel_agent" in " ".join(proc.cmdline() if _safe(proc.cmdline) else []).lower():
        raise ActionError("Refusing to touch the Sentinel agent.")
    return proc, real, exe, int(pid)


def _suspend(incident: Incident, action: ResponseAction):
    if incident.incident_type != "ransomware":
        raise ActionError("Only ransomware cases can freeze a program.")
    proc, real, exe, pid = _checked_process(incident)
    try:
        proc.suspend()
    except psutil.Error as exc:
        raise ActionError(f"Windows would not let Sentinel freeze {real} ({type(exc).__name__}).")
    return f"froze {real} (PID {pid}); it cannot run until it is ended or unfrozen", {"pid": pid, "name": real, "exe": exe}, True


def _resume(incident: Incident, action: ResponseAction):
    if incident.incident_type != "ransomware":
        raise ActionError("Only ransomware cases can unfreeze a program.")
    proc, real, exe, pid = _checked_process(incident)
    try:
        proc.resume()
    except psutil.Error as exc:
        raise ActionError(f"Windows would not let Sentinel unfreeze {real} ({type(exc).__name__}).")
    return f"unfroze {real} (PID {pid}) and marked the case harmless", {"pid": pid, "name": real, "exe": exe}, False


def _resume_pid(d: dict) -> str:
    try:
        proc = psutil.Process(int(d["pid"]))
        if (proc.name() or "").lower() != d.get("name"):
            return "the frozen program has already exited"
        proc.resume()
    except psutil.NoSuchProcess:
        return "the frozen program has already exited"
    except psutil.Error as exc:
        raise ActionError(f"Windows would not let Sentinel unfreeze it ({type(exc).__name__}).")
    return f"unfroze {d.get('name')} (PID {d['pid']})"


def _kill(incident: Incident, action: ResponseAction):
    if incident.incident_type not in ("process_anomaly", "ransomware"):
        raise ActionError("Only processes can be ended.")
    scan = _latest(incident.evidence)
    pid = scan.get("pid")
    name = (scan.get("process_name") or "").lower()
    if not pid:
        raise ActionError("No process ID was recorded.")
    if pid in (0, 4) or pid == os.getpid() or pid == os.getppid():
        raise ActionError("Refusing to end a system process or Sentinel itself.")
    try:
        proc = psutil.Process(int(pid))
        real = (proc.name() or "").lower()
        try:
            exe = (proc.exe() or "").lower()
        except psutil.Error:
            exe = ""
    except psutil.NoSuchProcess:
        raise ActionError("The process has already exited.")
    except psutil.AccessDenied:
        raise ActionError("Windows denied access to that process (run Sentinel as administrator to end it).")
    if name and real != name:
        raise ActionError(f"PID {pid} now belongs to {real}, not {name}: the original process has exited.")
    windir = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")).lower()
    if real in PROTECTED_PROCESSES and (not exe or exe.startswith(windir)):
        raise ActionError(f"{real} is a genuine Windows process and must not be ended.")
    if "sentinel_agent" in " ".join(proc.cmdline() if _safe(proc.cmdline) else []).lower():
        raise ActionError("Refusing to end the Sentinel agent.")
    try:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)
    except psutil.NoSuchProcess:
        pass
    except psutil.AccessDenied:
        raise ActionError("Windows denied access to that process (run Sentinel as administrator to end it).")
    return f"ended {real} (PID {pid})", {"pid": pid, "name": real, "exe": exe}, False


def _safe(fn):
    try:
        fn()
        return True
    except Exception:
        return False


# ── block domain / IP ────────────────────────────────────────────────────────

_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def _block_domain(incident: Incident, action: ResponseAction):
    target = trust_target("phishing_url", incident.evidence) if incident.incident_type == "phishing_url" else None
    if not target:
        raise ActionError("Only link incidents can block a domain.")
    domain = target[1]
    if not _DOMAIN_RE.match(domain):
        raise ActionError(f"'{domain}' is not a domain Sentinel can block.")
    if is_trusted_apex(domain):
        raise ActionError(f"{domain} is a major legitimate site; blocking it would break normal browsing.")
    blocklists.add_entry("blocklist_domains.txt", domain, f"blocked from case {str(incident.id)[:8]}")
    d = {"domain": domain, "sentinel_list": True, "hosts": False, "hosts_reason": "turned off in settings (RESPONSE_OS_ENFORCEMENT)"}
    if settings.RESPONSE_OS_ENFORCEMENT and sys.platform == "win32":
        hosts = _hosts_path()
        try:
            with open(hosts, "a", encoding="utf-8") as fh:
                fh.write(f"\n0.0.0.0 {domain} # Sentinel block\n0.0.0.0 www.{domain} # Sentinel block\n")
            d["hosts"], d["hosts_reason"] = True, "added to the Windows hosts file"
        except OSError:
            d["hosts_reason"] = "the hosts file needs administrator rights"
    where = "Sentinel's blocklist" + (" and the Windows hosts file" if d["hosts"] else "")
    return f"blocked {domain} in {where}", d, True


def _unblock_domain(d: dict) -> str:
    domain = d["domain"]
    blocklists.remove_entry("blocklist_domains.txt", domain)
    if d.get("hosts"):
        hosts = _hosts_path()
        try:
            lines = hosts.read_text(encoding="utf-8", errors="ignore").splitlines()
            keep = [l for l in lines if not ("# Sentinel block" in l and (f" {domain} " in f" {l} " or f" www.{domain} " in f" {l} "))]
            hosts.write_text("\n".join(keep) + "\n", encoding="utf-8")
        except OSError:
            return f"removed {domain} from Sentinel's blocklist (the hosts file could not be edited)"
    return f"unblocked {domain}"


def _block_ip(incident: Incident, action: ResponseAction):
    if incident.incident_type != "network_anomaly":
        raise ActionError("Only network incidents can block an address.")
    ip = _latest(incident.evidence).get("destination_ip")
    try:
        ip = str(ipaddress.ip_address(ip))
    except (ValueError, TypeError):
        raise ActionError("No valid IP address was recorded.")
    if ipaddress.ip_address(ip).is_loopback:
        raise ActionError("Refusing to block this computer's own loopback address.")
    blocklists.add_entry("blocklist_ips.txt", ip, f"blocked from case {str(incident.id)[:8]}")
    d = {"ip": ip, "sentinel_list": True, "firewall": False, "firewall_reason": "turned off in settings (RESPONSE_OS_ENFORCEMENT)"}
    if settings.RESPONSE_OS_ENFORCEMENT and sys.platform == "win32":
        ok, out = _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name=Sentinel block {ip}",
                        "dir=out", "action=block", f"remoteip={ip}", "enable=yes"])
        d["firewall"] = ok
        d["firewall_reason"] = "Windows Firewall rule added" if ok else "the firewall needs administrator rights"
    where = "Sentinel's blocklist" + (" and Windows Firewall" if d["firewall"] else "")
    return f"blocked {ip} in {where}", d, True


def _unblock_ip(d: dict) -> str:
    ip = d["ip"]
    blocklists.remove_entry("blocklist_ips.txt", ip)
    if d.get("firewall"):
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name=Sentinel block {ip}"])
    return f"unblocked {ip}"
