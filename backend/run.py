"""Start the Sentinel backend.

    python run.py            # same as: uvicorn app.main:app --host 127.0.0.1 --port 8000

Why this exists: on Windows, Python's default (Proactor) event loop stops
accepting connections permanently if a single client resets a connection while
it is being accepted (``WinError 64``). Browsers reconnecting Socket.IO can
trigger that, leaving the process alive but refusing every request. The Selector
loop does not have this failure mode, and Sentinel needs nothing Proactor-only.
"""

import asyncio
import os
import sys

import uvicorn

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host=os.getenv("SENTINEL_HOST", "127.0.0.1"),
        port=int(os.getenv("SENTINEL_PORT", "8000")),
        loop="none",  # keep the policy set above instead of uvicorn's own loop setup
    )
