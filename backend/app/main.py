"""
Sentinel FastAPI application entry point.

Handles both Socket.IO and FastAPI endpoints under a unified ASGI application.
Both `app` and `asgi_app` point to the combined application so `uvicorn app.main:app`
works seamlessly.
"""

from contextlib import asynccontextmanager
import asyncio

import socketio as _sio_module
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import scan, auth, incidents, monitor, response
from app.core.config import settings
from app.core.db import Base, engine
from app.core.migrations import run_startup_migrations
from app.models import models  # noqa: F401 – registers models with Base
from app.realtime import sio, redis_alert_listener


@asynccontextmanager
async def lifespan(app: FastAPI):
    # ── Startup ──────────────────────────────────────────────────────────
    # Create any missing tables, then upgrade an existing database in place
    # (legacy `resolved` -> `status`, new lifecycle columns, indexes).
    try:
        Base.metadata.create_all(bind=engine)
        applied = run_startup_migrations(engine)
        if applied:
            print(f"[Sentinel Startup] Applied {len(applied)} database migration statement(s)")
    except Exception as e:
        print(f"[Sentinel Startup] Database initialization notice: {e}")

    # Start the Redis → Socket.IO bridge as a background task.
    # Reconnects automatically if Redis is starting up.
    task = asyncio.create_task(redis_alert_listener())

    # Collecting process data is slow the first time on Windows (~10 s). Warm it in
    # the background so the Monitoring page opens instantly.
    async def _warm():
        try:
            from app.api.monitor import get_live_processes
            await asyncio.to_thread(get_live_processes, None)
        except Exception:
            pass

    warm_task = asyncio.create_task(_warm())

    yield

    # ── Shutdown ─────────────────────────────────────────────────────────
    task.cancel()


# ── FastAPI app ───────────────────────────────────────────────────────────────
fastapi_app = FastAPI(title=settings.APP_NAME, lifespan=lifespan)

fastapi_app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.FRONTEND_ORIGINS.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

fastapi_app.include_router(scan.router)
fastapi_app.include_router(auth.router)
fastapi_app.include_router(incidents.router)
fastapi_app.include_router(monitor.router)
fastapi_app.include_router(response.router)


@fastapi_app.get("/")
def health_check():
    return {"status": "online", "service": settings.APP_NAME}


# ── Wrap FastAPI with Socket.IO ───────────────────────────────────────────────
# socketio.ASGIApp handles all requests to /socket.io and forwards everything
# else to fastapi_app. Exporting as 'app' means `uvicorn app.main:app` works!
app = _sio_module.ASGIApp(sio, other_asgi_app=fastapi_app)
asgi_app = app
