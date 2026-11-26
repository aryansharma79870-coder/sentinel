"""Visited-website checking: the agent's history reader and the backend's 'browser' scan mode.

Fake Chromium and Firefox history databases are built in a temp folder; the
real browser profiles are never read.
"""
import sqlite3
import sys
import time
import uuid
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "agent"))

import browser_history as bh  # noqa: E402
from app.api import scan as scan_api  # noqa: E402
from app.core.db import get_db  # noqa: E402
from app.core.security import get_scan_principal  # noqa: E402
from app.models.models import Incident  # noqa: E402
from test_response import env  # noqa: E402,F401  (shared fixture)


def chromium_db(path: Path, visits):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
    con.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER)")
    for i, (url, unix_us) in enumerate(visits, 1):
        con.execute("INSERT INTO urls VALUES (?, ?)", (i, url))
        con.execute("INSERT INTO visits (url, visit_time) VALUES (?, ?)", (i, unix_us + bh.CHROME_EPOCH_OFFSET_US))
    con.commit()
    con.close()


def firefox_db(path: Path, visits):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT)")
    con.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER)")
    for i, (url, unix_us) in enumerate(visits, 1):
        con.execute("INSERT INTO moz_places VALUES (?, ?)", (i, url))
        con.execute("INSERT INTO moz_historyvisits (place_id, visit_date) VALUES (?, ?)", (i, unix_us))
    con.commit()
    con.close()


# ── URL cleaning ──────────────────────────────────────────────────────────────

def test_query_and_fragment_are_dropped_and_local_pages_skipped():
    assert bh.clean_url("https://Login.Example.com/reset?token=SECRET#x") == "https://login.example.com/reset"
    assert bh.clean_url("http://paypa1.xyz") == "http://paypa1.xyz/"
    for skip in ("http://localhost:5173/#/status", "http://192.168.1.1/admin", "http://127.0.0.1:8000/",
                 "file:///C:/x.html", "edge://settings", "chrome-extension://abc/page.html", "http://router.lan/"):
        assert bh.clean_url(skip) is None, skip


# ── History reading ───────────────────────────────────────────────────────────

def test_only_visits_after_start_are_checked_once_per_site(tmp_path):
    start = bh.now_us()
    hist = tmp_path / "History"
    chromium_db(hist, [
        ("https://old-visit.example/", start - 60_000_000),                 # before the agent started
        ("https://paypa1-login.xyz/verify?session=abc", start + 1_000),
        ("https://paypa1-login.xyz/second-page", start + 2_000),             # same site again: cooldown
        ("http://localhost:5173/", start + 3_000),                           # local: skipped
        ("https://news.example.org/story", start + 4_000),
    ])
    got = []
    w = bh.HistoryWatcher(lambda url, browser: got.append((url, browser)),
                          sources=[{"browser": "Edge", "profile": "Default", "path": str(hist), "kind": "chromium"}],
                          start_us=start)
    w.refresh_sources()
    assert w.poll_once() == 2
    assert got == [("https://paypa1-login.xyz/verify", "Edge"), ("https://news.example.org/story", "Edge")]
    assert w.poll_once() == 0                                             # unchanged file: not re-read


def test_new_visits_are_picked_up_on_the_next_poll(tmp_path):
    start = bh.now_us()
    hist = tmp_path / "History"
    chromium_db(hist, [("https://first.example/", start + 1_000)])
    got = []
    w = bh.HistoryWatcher(lambda url, b: got.append(url),
                          sources=[{"browser": "Chrome", "profile": "Default", "path": str(hist), "kind": "chromium"}],
                          start_us=start)
    w.refresh_sources()
    w.poll_once()
    time.sleep(0.05)
    con = sqlite3.connect(hist)
    con.execute("INSERT INTO urls VALUES (99, 'https://second.example/page')")
    con.execute("INSERT INTO visits (url, visit_time) VALUES (99, ?)", (bh.now_us() + bh.CHROME_EPOCH_OFFSET_US,))
    con.commit()
    con.close()
    w.poll_once()
    assert got == ["https://first.example/", "https://second.example/page"]


def test_firefox_history_is_read(tmp_path):
    start = bh.now_us()
    places = tmp_path / "places.sqlite"
    firefox_db(places, [("https://firefox-visit.example/path?q=1", start + 5_000)])
    got = []
    w = bh.HistoryWatcher(lambda url, b: got.append((url, b)),
                          sources=[{"browser": "Firefox", "profile": "x.default", "path": str(places), "kind": "firefox"}],
                          start_us=start)
    w.refresh_sources()
    w.poll_once()
    assert got == [("https://firefox-visit.example/path", "Firefox")]


def test_a_failing_check_does_not_stop_the_watcher(tmp_path):
    start = bh.now_us()
    hist = tmp_path / "History"
    chromium_db(hist, [("https://a.example/", start + 1), ("https://b.example/", start + 2)])
    seen = []

    def boom(url, b):
        seen.append(url)
        raise RuntimeError("backend down")
    w = bh.HistoryWatcher(boom, sources=[{"browser": "Edge", "profile": "D", "path": str(hist), "kind": "chromium"}],
                          start_us=start)
    w.refresh_sources()
    w.poll_once()
    assert seen == ["https://a.example/", "https://b.example/"]


# ── Backend: visited pages ────────────────────────────────────────────────────

@pytest.fixture()
def scan_client(env, monkeypatch):
    calls = []

    async def fake_analyze(url, live=True):
        calls.append({"url": url, "live": live})
        bad = "paypa1" in url
        return {"url": url, "domain": "x", "risk_score": 92.0 if bad else 3.0, "risk_level": "critical" if bad else "low",
                "reasoning": "imitates paypal" if bad else "no known indicators found", "signals": []}
    monkeypatch.setattr(scan_api, "analyze_url", fake_analyze)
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
    app.dependency_overrides[get_scan_principal] = lambda: None
    return TestClient(app), calls, env


def test_visited_pages_are_never_refetched_and_clean_ones_not_filed(scan_client):
    c, calls, env = scan_client
    r = c.post("/scan/url", json={"url": "https://news.example.org/story", "source": "browser", "browser": "Edge"})
    assert r.status_code == 200 and r.json()["recorded"] is False and "incident_id" not in r.json()
    assert calls[-1]["live"] is False
    s = env["Session"]()
    assert s.query(Incident).count() == 0
    s.close()


def test_dangerous_visited_page_becomes_a_case(scan_client):
    c, calls, env = scan_client
    r = c.post("/scan/url", json={"url": "https://paypa1-login.xyz/verify", "source": "browser", "browser": "Chrome"})
    d = r.json()
    assert r.status_code == 200 and d["risk_level"] == "critical" and calls[-1]["live"] is False
    s = env["Session"]()
    inc = s.get(Incident, uuid.UUID(d["incident_id"]))
    assert inc.evidence["latest_scan"]["seen_via"] == "browser" and inc.evidence["latest_scan"]["browser"] == "Chrome"
    s.close()


def test_copied_links_still_get_the_full_live_check(scan_client):
    c, calls, _ = scan_client
    c.post("/scan/url", json={"url": "https://news.example.org/", "source": "clipboard"})
    assert calls[-1]["live"] is True


def test_dashboard_users_cannot_claim_browser_source(env, monkeypatch):
    app = FastAPI()
    app.include_router(scan_api.router)
    app.dependency_overrides[get_scan_principal] = lambda: object()
    app.dependency_overrides[get_db] = lambda: None
    r = TestClient(app).post("/scan/url", json={"url": "https://x.example/", "source": "browser"})
    assert r.status_code == 403
