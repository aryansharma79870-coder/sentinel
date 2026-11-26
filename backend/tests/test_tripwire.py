"""Ransomware tripwire: scoring, the agent's decoy watcher, the endpoint and freeze/unfreeze.

Everything runs in temporary folders and on processes the test starts itself.
The real Documents/Desktop folders are never touched.
"""
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import psutil
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "agent"))

import tripwire as tw  # noqa: E402
from app.api import scan as scan_api  # noqa: E402
from app.core.db import get_db  # noqa: E402
from app.core.security import get_scan_principal  # noqa: E402
from app.models.models import Incident  # noqa: E402
from app.services import tripwire_state  # noqa: E402
from app.services.tripwire_analysis import analyze_tripwire, looks_like_ransom_note  # noqa: E402
from test_response import env  # noqa: E402,F401  (shared fixture)


# ── Scoring ───────────────────────────────────────────────────────────────────

def test_encrypted_decoy_is_critical():
    r = analyze_tripwire({"decoy_events": [{"kind": "modified", "path": r"C:\u\Documents\!0_a.csv",
                                            "entropy_before": 4.4, "entropy_after": 7.98}]})
    assert r["level"] == "critical" and r["score"] >= 85
    assert any(s["id"] == "decoy_encrypted" for s in r["signals"])


def test_renamed_to_ransom_extension_is_critical_with_extension_signal():
    r = analyze_tripwire({"decoy_events": [{"kind": "renamed", "path": r"C:\u\Desktop\zz_b.txt",
                                            "new_path": r"C:\u\Desktop\zz_b.txt.locked", "entropy_after": 7.9}],
                          "burst": {"window_s": 10, "renamed_new_ext": 25, "modified": 3, "new_exts": [".locked"]}})
    ids = {s["id"] for s in r["signals"]}
    assert r["level"] == "critical"
    assert {"decoy_renamed", "rename_burst", "ransom_ext"} <= ids


def test_single_deletion_is_only_suspicious_and_nothing_is_low():
    r = analyze_tripwire({"decoy_events": [{"kind": "deleted", "path": r"C:\u\Pictures\!0_c.txt"}]})
    assert r["level"] == "moderate"
    assert analyze_tripwire({})["level"] == "low"


def test_spread_across_decoys_and_folders_adds_up():
    evs = [{"kind": "deleted", "path": r"C:\u\Documents\a.csv"}, {"kind": "deleted", "path": r"C:\u\Desktop\b.txt"}]
    r = analyze_tripwire({"decoy_events": evs})
    assert r["score"] == 75 and r["level"] == "high"          # 50 deletion + 25 spread (capped)


def test_ransom_note_names():
    assert looks_like_ransom_note("HOW_TO_DECRYPT_FILES.txt")
    assert looks_like_ransom_note("!!!READ_ME_RESTORE_FILES!!!.hta")
    assert not looks_like_ransom_note("how_to_install.txt")
    assert not looks_like_ransom_note("decrypt_notes.docx")


# ── Agent: plant, watch, re-arm ───────────────────────────────────────────────

@pytest.fixture()
def wire(tmp_path, monkeypatch):
    monkeypatch.setattr(tw, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(tw, "MANIFEST", tmp_path / "state" / "tripwire.json")
    docs = tmp_path / "Documents"
    docs.mkdir()
    reports, statuses = [], []
    w = tw.Tripwire(reports.append, statuses.append, auto_suspend=False, folders={"documents": docs}).start()
    yield w, docs, reports, statuses
    w.stop()


def _wait(pred, timeout=12.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.1)
    return False


def test_decoys_are_planted_hidden_and_recognised(wire):
    w, docs, _, statuses = wire
    names = sorted(p.name for p in docs.iterdir())
    assert names == sorted(tw.DECOY_NAMES["documents"])
    assert all(tw.is_decoy(docs / n) for n in names) and not tw.is_decoy(docs / "report.docx")
    assert all((tw.entropy_of(docs / n) or 0) < 6 for n in names)          # plain text, low entropy
    assert statuses and statuses[-1]["armed"] and statuses[-1]["intact"] == 2


def test_encrypting_a_decoy_reports_it(wire):
    w, docs, reports, _ = wire
    target = docs / tw.DECOY_NAMES["documents"][0]
    with open(target, "r+b") as fh:                 # in-place, like most ransomware (works on hidden files)
        fh.write(os.urandom(8192))
    assert _wait(lambda: reports), "no tripwire report"
    ev = reports[0]["decoy_events"][0]
    assert ev["kind"] == "modified" and ev["entropy_after"] > 7.2
    assert reports[0]["contained"] is False                                 # auto-freeze is off in tests
    assert analyze_tripwire(reports[0])["level"] == "critical"


def test_ordinary_files_do_not_trip_and_rearm_is_silent(wire):
    w, docs, reports, statuses = wire
    (docs / "notes.txt").write_text("hello")
    (docs / "notes.txt").write_text("hello again")
    time.sleep(1.5)
    assert reports == []
    # Damage a decoy, collect the report, then re-arm: the rewrite must not report itself.
    (docs / tw.DECOY_NAMES["documents"][1]).unlink()
    assert _wait(lambda: reports)
    n = len(reports)
    w.rearm()
    time.sleep(1.5)
    assert len(reports) == n
    assert (docs / tw.DECOY_NAMES["documents"][1]).is_file() and statuses[-1]["intact"] == 2


def test_hits_right_after_a_freeze_stay_with_the_frozen_program(wire):
    """Late events from the same attack must not get a second, innocent program frozen."""
    w, docs, reports, _ = wire
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.5)
        p = psutil.Process(proc.pid)
        p.suspend()
        held = {"pid": proc.pid, "name": p.name()}
        w.frozen[proc.pid] = (time.time(), held)
        with open(docs / tw.DECOY_NAMES["documents"][0], "r+b") as fh:
            fh.write(os.urandom(4096))
        assert _wait(lambda: reports)
        assert reports[0]["suspect"]["pid"] == proc.pid and reports[0]["contained"] is True
        assert "already frozen" in reports[0]["contain_note"]
    finally:
        proc.kill()


def test_freeze_skips_system_programs_and_freezes_others():
    ok, why = tw.freeze({"pid": 4, "name": "explorer.exe"})
    assert not ok and "not frozen" in why
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        time.sleep(0.5)
        p = psutil.Process(proc.pid)
        ok, _ = tw.freeze({"pid": proc.pid, "name": p.name()})
        assert ok and p.status() == psutil.STATUS_STOPPED
        p.resume()
    finally:
        proc.kill()


# ── Endpoint ──────────────────────────────────────────────────────────────────

def test_endpoint_files_a_ransomware_case(env, monkeypatch):
    monkeypatch.setattr(scan_api, "generate_incident_report", lambda *a, **k: None)
    app = FastAPI()
    app.include_router(scan_api.router)

    def db():
        s = env["Session"]()
        try:
            yield s
        finally:
            s.close()
    app.dependency_overrides[get_db] = db
    app.dependency_overrides[get_scan_principal] = lambda: None          # the agent
    c = TestClient(app)
    body = {"decoy_events": [{"kind": "modified", "path": r"C:\u\Documents\!0_a.csv", "entropy_before": 4.4, "entropy_after": 7.99}],
            "decoys_total": 5, "suspect": {"pid": 4242, "name": "evil.exe", "exe": r"C:\Users\u\AppData\Local\Temp\evil.exe",
                                           "started_seconds_ago": 12, "user_writable": True, "write_mb": 30},
            "contained": True, "contain_note": "froze evil.exe (PID 4242)"}
    r = c.post("/scan/tripwire", json=body)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["risk_level"] == "critical" and d["target"] == "evil.exe (pid 4242)" and not d["duplicate"]
    assert c.post("/scan/tripwire", json=body).json()["duplicate"] is True    # same culprit folds in
    s = env["Session"]()
    inc = s.get(Incident, uuid.UUID(d["incident_id"]))
    assert inc.incident_type == "ransomware" and inc.evidence["latest_scan"]["pid"] == 4242
    s.close()

    assert c.post("/scan/tripwire/status", json={"armed": True, "decoys": [{"path": "x", "folder": "documents", "intact": True}],
                                                 "folders": ["x"]}).status_code == 200
    assert tripwire_state.snapshot()["armed"] is True


def test_dashboard_users_cannot_post_tripwire_events(env):
    app = FastAPI()
    app.include_router(scan_api.router)
    app.dependency_overrides[get_scan_principal] = lambda: object()        # a logged-in user, not the agent
    app.dependency_overrides[get_db] = lambda: None
    c = TestClient(app)
    assert c.post("/scan/tripwire", json={}).status_code == 403
    assert c.post("/scan/tripwire/status", json={"armed": True}).status_code == 403


# ── Response: freeze, unfreeze, end ───────────────────────────────────────────

def test_freeze_undo_and_end_from_a_ransomware_case(env):
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        time.sleep(0.5)
        p = psutil.Process(proc.pid)
        iid = env["seed"]("ransomware", {"pid": proc.pid, "process_name": p.name(), "exe_path": p.exe()})
        kinds = {a["kind"] for a in env["client"].get(f"/response/incidents/{iid}").json()["available"]}
        assert {"kill", "suspend", "trust"} <= kinds

        r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "suspend"})
        assert r.status_code == 200, r.text
        assert p.status() == psutil.STATUS_STOPPED
        s = env["Session"]()
        assert s.get(Incident, uuid.UUID(iid)).status == "open"              # freezing still needs a decision
        s.close()
        kinds = {a["kind"] for a in env["client"].get(f"/response/incidents/{iid}").json()["available"]}
        assert "resume" in kinds and "suspend" not in kinds

        assert env["client"].post(f"/response/actions/{r.json()['id']}/undo").status_code == 200
        assert p.status() != psutil.STATUS_STOPPED

        r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "kill"})
        assert r.status_code == 200, r.text
        proc.wait(timeout=10)
    finally:
        if proc.poll() is None:
            proc.kill()


def test_unfreeze_marks_the_case_harmless(env):
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        time.sleep(0.5)
        p = psutil.Process(proc.pid)
        p.suspend()                                                          # as the agent would
        iid = env["seed"]("ransomware", {"pid": proc.pid, "process_name": p.name()})
        r = env["client"].post(f"/response/incidents/{iid}/actions", json={"action": "resume"})
        assert r.status_code == 200, r.text
        assert p.status() != psutil.STATUS_STOPPED
        s = env["Session"]()
        assert s.get(Incident, uuid.UUID(iid)).status == "false_positive"
        s.close()
    finally:
        proc.kill()
