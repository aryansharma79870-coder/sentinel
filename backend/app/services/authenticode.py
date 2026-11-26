"""Authenticode signature verification (Windows).

Asks Windows itself whether a PE file's digital signature is valid, using
``Get-AuthenticodeSignature``. That covers both signatures embedded in the file
and *catalog* signatures, which is how most Windows system files (notepad.exe,
kernel32.dll...) are signed, so a hash-only or header-only check would wrongly
call them unsigned.

A valid signature means "unmodified since a trusted publisher signed it". It is
not proof of safety (certificates get stolen), so callers use it to reduce, not
erase, suspicion. On non-Windows hosts or on failure the result is reported as
unavailable and the scan continues.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import uuid

_cache: dict[str, dict] = {}
_lock = threading.Lock()

_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "$s=Get-AuthenticodeSignature -LiteralPath $env:SENTINEL_SIG_PATH;"
    "$c=$s.SignerCertificate;"
    "[pscustomobject]@{status=$s.Status.ToString();kind=$s.SignatureType.ToString();"
    "signer=if($c){$c.Subject}else{''};issuer=if($c){$c.Issuer}else{''}}|ConvertTo-Json -Compress"
)


def _cn(distinguished_name: str) -> str:
    m = re.search(r"CN=([^,]+)", distinguished_name or "")
    return (m.group(1).strip().strip('"') if m else distinguished_name or "")[:120]


def verify(data: bytes, *, is_dll: bool = False, timeout: float = 15.0) -> dict:
    """Return {available, status, signer, issuer, kind}. Never raises."""
    if sys.platform != "win32":
        return {"available": False, "reason": "signature verification needs Windows"}

    digest = hashlib.sha256(data).hexdigest()
    with _lock:
        if digest in _cache:
            return _cache[digest]

    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                              "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(powershell):
        return {"available": False, "reason": "PowerShell not found"}

    # A random name we generate ourselves is passed via the environment, never
    # interpolated into the command, so no user-controlled text reaches a shell.
    path = os.path.join(tempfile.gettempdir(), f"sentinel-sig-{uuid.uuid4().hex}{'.dll' if is_dll else '.exe'}")
    try:
        with open(path, "wb") as fh:
            fh.write(data)
        env = dict(os.environ, SENTINEL_SIG_PATH=path)
        proc = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _SCRIPT],
            capture_output=True, text=True, timeout=timeout, env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        info = json.loads(proc.stdout.strip().splitlines()[-1])
        result = {
            "available": True,
            "status": info.get("status", "UnknownError"),
            "kind": info.get("kind", ""),
            "signer": _cn(info.get("signer", "")),
            "issuer": _cn(info.get("issuer", "")),
        }
    except Exception as exc:  # timeouts, JSON errors, AV quarantining the temp file...
        result = {"available": False, "reason": f"verification failed ({type(exc).__name__})"}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

    if result.get("available"):
        with _lock:
            if len(_cache) > 256:
                _cache.clear()
            _cache[digest] = result
    return result
