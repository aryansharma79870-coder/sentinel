"""
Sentinel real-time bridge.

Routes alerts between Redis Pub/Sub, FastAPI, and connected Socket.IO dashboards.
Supports both Redis Pub/Sub distribution and direct socket emission.
"""

import asyncio
import json

import socketio

from app.core.config import settings
from app.core.db import redis_client
from app.core.security import decode_access_token

# Restrict Socket.IO to the configured frontend origins. The local Vite
# origins are always allowed so the default demo keeps working.
_allowed_origins = {
    origin.strip()
    for origin in settings.FRONTEND_ORIGINS.split(",")
    if origin.strip()
}
_allowed_origins.update({"http://localhost:5173", "http://127.0.0.1:5173"})

# AsyncServer — works with ASGI frameworks
sio = socketio.AsyncServer(
    async_mode="asgi",
    cors_allowed_origins=sorted(_allowed_origins),
    logger=False,
    engineio_logger=False,
)

_running_loop = None

# Host-level incidents (owner_id = NULL, from the endpoint agent) are visible to
# every logged-in user; user-initiated incidents go only to their owner.
HOST_ROOM = "host"


def user_room(user_id) -> str:
    return f"user:{user_id}"


def _target_room(data: dict) -> str:
    owner = data.get("owner_id") if isinstance(data, dict) else None
    return user_room(owner) if owner else HOST_ROOM


@sio.event
async def connect(sid, environ, auth):
    global _running_loop

    token = (auth or {}).get("token") if isinstance(auth, dict) else None
    subject = decode_access_token(token) if token else None
    if not subject:
        raise socketio.exceptions.ConnectionRefusedError("authentication required")

    _running_loop = asyncio.get_event_loop()

    # Each socket joins its owner's private room plus the shared host room,
    # so alerts can be routed per user instead of broadcast to everyone.
    await sio.enter_room(sid, user_room(subject))
    await sio.enter_room(sid, HOST_ROOM)
    print(f"[Sentinel Realtime] Dashboard connected: {sid} (user {subject})")


@sio.event
async def disconnect(sid):
    print(f"[Sentinel Realtime] Dashboard disconnected: {sid}")


def broadcast_event(event: str, data: dict):
    """Emit a Socket.IO event to the incident owner (or the host room)."""
    global _running_loop
    try:
        if _running_loop and not _running_loop.is_closed():
            asyncio.run_coroutine_threadsafe(
                sio.emit(event, data, room=_target_room(data)), _running_loop
            )
    except Exception as e:
        print(f"[Sentinel Realtime] Direct broadcast notice: {e}")


def broadcast_direct(alert_data: dict):
    """Emit a new-alert event directly to all connected Socket.IO clients."""
    broadcast_event("new_alert", alert_data)


async def redis_alert_listener():
    """
    Background task: subscribes to Redis pub/sub and re-emits every message
    to all connected Socket.IO clients. Reconnects automatically if Redis restarts.
    """
    global _running_loop
    _running_loop = asyncio.get_event_loop()

    while True:
        try:
            pubsub = redis_client.pubsub()
            pubsub.subscribe("sentinel:alerts")
            print("[Sentinel Realtime] Subscribed to Redis channel 'sentinel:alerts'")

            while True:
                message = await _running_loop.run_in_executor(
                    None, pubsub.get_message, True, 1.0
                )
                if message and message.get("type") == "message":
                    alert_data = json.loads(message["data"])
                    await sio.emit("new_alert", alert_data, room=_target_room(alert_data))
                    print(f"[Sentinel Realtime] Broadcasted alert: {alert_data.get('target')}")
                await asyncio.sleep(0.05)

        except asyncio.CancelledError:
            break
        except Exception as e:
            # Reconnect after backoff if Redis is unavailable
            await asyncio.sleep(5)
