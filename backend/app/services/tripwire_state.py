"""Last tripwire heartbeat from the agent (in memory; the agent re-sends every minute)."""

from __future__ import annotations

import threading
import time

_lock = threading.Lock()
_state: dict = {}

STALE_AFTER_S = 180


def update(status: dict) -> None:
    with _lock:
        _state.clear()
        _state.update(status)
        _state["received_at"] = time.time()


def snapshot() -> dict:
    with _lock:
        s = dict(_state)
    if not s:
        return {"armed": False, "reporting": False, "decoys": [], "folders": [],
                "reason": "The agent has not reported a tripwire yet. Start the agent to arm it."}
    age = time.time() - s.get("received_at", 0)
    s["reporting"] = age < STALE_AFTER_S
    s["seconds_since_report"] = int(age)
    if not s["reporting"]:
        s["armed"] = False
        s["reason"] = "The agent stopped reporting, so the tripwire is not being watched."
    return s
