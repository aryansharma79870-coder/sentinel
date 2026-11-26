"""Response actions: trust list, quarantine/restore, end process, block/unblock.

Everything runs against temporary folders (vault, blocklists) and processes the
test starts itself, so nothing on the real system is touched. OS-level
enforcement (firewall, hosts file) is switched off here.
"""
import hashlib
import os
import subprocess
import sys
import time
import uuid

import psutil
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

os.environ.setdefault("POSTGRES_URL", "sqlite://")

from app.api import response as response_api
from app.core.config import settings
from app.core.db import Base, get_db
from app.core.security import get_current_user
from app.models.models import Incident, ResponseAction, TrustRule, User
from app.services import blocklists, incident_store


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(response_api, "cache_clear", lambda *a, **k: None)
    monkeypatch.setattr(response_api, "broadcast_event", lambda *a, **k: None)
    monkeypatch.setattr(incident_store, "notify_alert", lambda alert: alert)
    monkeypatch.setattr(incident_store, "cache_clear", lambda *a, **k: None)
    monkeypatch.setattr(blocklists, "DATA_DIR", tmp_path / "lists")
    blocklists._cache.clear()
    (tmp_path / "lists").mkdir()
    monkeypatch.setattr(settings, "QUARANTINE_DIR", str(tmp_path / "vault"))
    monkeypatch.setattr(settings, "RESPONSE_OS_ENFORCEMENT", False)

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = Session()
    user = User(email="analyst@example.com", hashed_password="x")
    db.add(user)
    db.commit()
    uid = user.id
    db.close()

    app = FastAPI()
    app.include_router(response_api.router)

    def override_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    def override_user():
        s = Session()
        try:
            return s.query(User).filter(User.id == uid).one()
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_user] = override_user

    def seed(incident_type, latest, **kw):
        s = Session()
        inc = Incident(incident_type=incident_type, target=kw.get("target", "subject"), risk_score=kw.get("score", 80.0),
                       risk_level=kw.get("level", "critical"), status="open", notes=[], owner_id=None,
                       evidence={"latest_scan": latest, "occurrences": 1}, dedupe_key=kw.get("dedupe"))
        s.add(inc)
        s.commit()
        iid = str(inc.id)
        s.close()
        return iid

    with TestClient(app) as client:
        yield {"client": client, "seed": seed, "Session": Session, "tmp": tmp_path, "uid": uid}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ── Trust ─────────────────────────────────────────────────────────────────────

def test_trust_closes_incident_and_future_detections(env):
    data = b"pretend this is a legitimate in-house tool"
    latest = {"filename": "tool.exe", "hashes": {"sha256": sha(data)}}
    iid = env["seed"]("malicious_file", latest, dedupe=f"file:{sha(data)}")

    r = env["client"].post(f"/response/incidents/{iid}/trust", json={"note": "our build tool"})
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "file_hash" and r.json()["scope"] == "this computer"

    s = env["Session"]()
    assert s.get(Incident, uuid.UUID(iid)).status == "false_positive"

    # The same file again folds into the closed case and is marked trusted, so
    # the scan response says "trusted" and the agent raises no alert.
    inc, created = incident_store.record_incident(
        s, principal=None, incident_type="malicious_file", target="tool.exe", risk_score=80, risk_level="critical",
        reasoning="x", evidence=latest, dedupe_key=f"file:{sha(data)}")
    assert not created and str(inc.id) == iid
    assert inc.status == "false_positive" and inc.evidence.get("trusted_by")
    again, created2 = incident_store.record_incident(
        s, principal=None, incident_type="malicious_file", target="tool.exe", risk_score=80, risk_level="critical",
        reasoning="x", evidence=latest, dedupe_key=f"file:{sha(data)}")
    assert not created2 and again.id == inc.id and again.evidence["occurrences"] == 3
    assert s.query(TrustRule).one().hits == 2
    s.close()


def test_trusted_detection_outside_window_is_filed_closed(env):
    data = b"another trusted tool"
    latest = {"filename": "t2.exe", "hashes": {"sha256": sha(data)}}
    iid = env["seed"]("malicious_file", latest, dedupe=f"file:{sha(data)}")
    env["client"].post(f"/response/incidents/{iid}/trust", json={})
    s = env["Session"]()
    # A detection with no matching recent case (different dedupe key) is created closed.
    inc, created = incident_store.record_incident(
        s, principal=None, incident_type="malicious_file", target="t2-copy.exe", risk_score=80, risk_level="critical",
        reasoning="x", evidence=latest, dedupe_key="file:other-key")
    assert created and inc.status == "false_positive" and inc.evidence.get("trusted_by")
    assert "trust list" in inc.notes[0]["note"]
    s.close()


def test_untrusted_detection_still_opens(env):
    s = env["Session"]()
    inc, _ = incident_store.record_incident(
        s, principal=None, incident_type="malicious_file", target="other.exe", risk_score=80, risk_level="critical",
        reasoning="x", evidence={"hashes": {"sha256": sha(b"other")}}, dedupe_key="file:other")
    assert inc.status == "open"
    s.close()


def test_trust_list_and_delete(env):
    iid = env["seed"]("phishing_url", {"url": "http://intranet-portal.test/", "structure_analysis": {"facts": {"registered_domain": "intranet-portal.test"}}})
    env["client"].post(f"/response/incidents/{iid}/trust", json={})
    items = env["client"].get("/response/trust").json()["items"]
    assert len(items) == 1 and items[0]["value"] == "intranet-portal.test"
    assert env["client"].delete(f"/response/trust/{items[0]['id']}").status_code == 200
    assert env["client"].get("/response/trust").json()["items"] == []


# ── Quarantine ────────────────────────────────────────────────────────────────

def test_quarantine_and_restore_round_trip(env):
    victim = env["tmp"] / "downloads" / "invoice.pdf.exe"
    victim.parent.mkdir()
    payload = b"MZ" + os.urandom(4096)
    victim.write_bytes(payload)
    iid = env["seed"]("malicious_file", {"filename": victim.name, "hashes": {"sha256": sha(payload)}, "source_path": str(victim)})

    r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "quarantine"})
    assert r.status_code == 200, r.text
    action = r.json()
    assert not victim.exists()
    vault = env["tmp"] / "vault" / action["details"]["vault_file"]
    assert vault.exists() and vault.read_bytes() != payload          # stored encoded, cannot run
    assert bytes(b ^ 0xA5 for b in vault.read_bytes()) == payload

    s = env["Session"]()
    assert s.get(Incident, uuid.UUID(iid)).status == "resolved"
    s.close()

    u = env["client"].post(f"/response/actions/{action['id']}/undo")
    assert u.status_code == 200, u.text
    assert victim.read_bytes() == payload and not vault.exists()
    assert env["client"].post(f"/response/actions/{action['id']}/undo").status_code == 400   # only once


def test_restore_never_overwrites(env):
    victim = env["tmp"] / "a.exe"
    payload = b"MZ" + b"1" * 100
    victim.write_bytes(payload)
    iid = env["seed"]("malicious_file", {"hashes": {"sha256": sha(payload)}, "source_path": str(victim)})
    action = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "quarantine"}).json()
    victim.write_bytes(b"a new, different file the user created")
    env["client"].post(f"/response/actions/{action['id']}/undo")
    assert victim.read_bytes() == b"a new, different file the user created"
    assert (env["tmp"] / "a (restored).exe").read_bytes() == payload


def test_quarantine_refuses_changed_file(env):
    victim = env["tmp"] / "b.exe"
    victim.write_bytes(b"original")
    iid = env["seed"]("malicious_file", {"hashes": {"sha256": sha(b"original")}, "source_path": str(victim)})
    victim.write_bytes(b"modified after the scan")
    r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "quarantine"})
    assert r.status_code == 400 and "changed" in r.json()["detail"]
    assert victim.exists() and not list((env["tmp"] / "vault").glob("*.qtn"))


def test_quarantine_refuses_uploads_and_system_folders(env):
    iid = env["seed"]("malicious_file", {"hashes": {"sha256": sha(b"x")}})
    r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "quarantine"})
    assert r.status_code == 400 and "uploaded" in r.json()["detail"]
    avail = env["client"].get(f"/response/incidents/{iid}").json()["available"]
    assert not next(a for a in avail if a["kind"] == "quarantine")["enabled"]

    windir = os.environ.get("SystemRoot", r"C:\Windows")
    iid2 = env["seed"]("malicious_file", {"hashes": {"sha256": sha(b"x")}, "source_path": os.path.join(windir, "System32", "notepad.exe")})
    r2 = env["client"].post(f"/response/incidents/{iid2}/actions", json={"action": "quarantine"})
    assert r2.status_code == 400 and "Windows" in r2.json()["detail"]


# ── End process ───────────────────────────────────────────────────────────────

def test_end_process_kills_the_right_program(env):
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        time.sleep(0.5)
        name = psutil.Process(proc.pid).name()
        iid = env["seed"]("process_anomaly", {"process_name": name, "pid": proc.pid})
        r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "kill"})
        assert r.status_code == 200, r.text
        assert r.json()["reversible"] is False
        proc.wait(timeout=10)
        assert proc.poll() is not None
    finally:
        if proc.poll() is None:
            proc.kill()


def test_end_process_refuses_reused_pid_and_system_processes(env):
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.5)
        iid = env["seed"]("process_anomaly", {"process_name": "definitely-not-this.exe", "pid": proc.pid})
        r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "kill"})
        assert r.status_code == 400 and "now belongs to" in r.json()["detail"]
        assert proc.poll() is None
    finally:
        proc.kill()
    iid2 = env["seed"]("process_anomaly", {"process_name": "system", "pid": 4})
    assert env["client"].post(f"/response/incidents/{iid2}/actions", json={"action": "kill"}).status_code == 400


# ── Block ─────────────────────────────────────────────────────────────────────

def test_block_and_unblock_domain(env):
    latest = {"url": "http://paypal-login.test/x", "structure_analysis": {"facts": {"registered_domain": "paypal-login.test"}}}
    iid = env["seed"]("phishing_url", latest)
    r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "block_domain"})
    assert r.status_code == 200, r.text
    assert blocklists.lookup_domain("login.paypal-login.test")
    env["client"].post(f"/response/actions/{r.json()['id']}/undo")
    assert blocklists.lookup_domain("paypal-login.test") is None


def test_block_refuses_major_sites(env):
    iid = env["seed"]("phishing_url", {"url": "https://google.com", "structure_analysis": {"facts": {"registered_domain": "google.com"}}})
    r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "block_domain"})
    assert r.status_code == 400 and "legitimate" in r.json()["detail"]


def test_block_and_unblock_ip(env):
    iid = env["seed"]("network_anomaly", {"destination_ip": "198.51.100.77", "destination_port": 4444, "process_name": "wscript.exe"})
    r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "block_ip"})
    assert r.status_code == 200, r.text
    assert blocklists.lookup_ip("198.51.100.77")
    from app.services.network_analysis import analyze_connection
    assert analyze_connection("198.51.100.77", 443)["level"] == "critical"   # now on the blocklist
    env["client"].post(f"/response/actions/{r.json()['id']}/undo")
    assert blocklists.lookup_ip("198.51.100.77") is None


def test_block_refuses_loopback(env):
    iid = env["seed"]("network_anomaly", {"destination_ip": "127.0.0.1", "destination_port": 4444})
    assert env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "block_ip"}).status_code == 400


def test_actions_listing(env):
    iid = env["seed"]("network_anomaly", {"destination_ip": "198.51.100.80", "destination_port": 4444})
    env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "block_ip"})
    items = env["client"].get("/response/actions").json()["items"]
    assert len(items) == 1 and items[0]["kind"] == "block_ip" and items[0]["reversible"]
    detail = env["client"].get(f"/response/incidents/{iid}").json()
    assert detail["actions"][0]["status"] == "done"
