"""
Per-process disk-write counters for every process in ONE system call.

psutil reads I/O counters process by process, which on Windows costs ~5 ms each
(about 2.5 s for 450 processes), far too slow to sample every second. Windows
returns the same counters for all processes at once through
NtQuerySystemInformation(SystemProcessInformation); this reads them in a few
milliseconds. Falls back to psutil anywhere this is not available.
"""

from __future__ import annotations

import ctypes
import struct
import sys

import psutil

_SYSTEM_PROCESS_INFORMATION = 5
_STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
# Offsets in SYSTEM_PROCESS_INFORMATION (64-bit Windows).
_OFF_NAME_LEN, _OFF_NAME_BUF = 56, 64
_OFF_PID = 80
_OFF_WRITE_OPS, _OFF_WRITE_BYTES = 216, 240

_ok = sys.platform == "win32" and struct.calcsize("P") == 8
_buf_size = 1 << 20


def _native() -> dict[int, tuple[str, int, int]]:
    global _buf_size
    ntdll = ctypes.windll.ntdll
    while True:
        buf = ctypes.create_string_buffer(_buf_size)
        needed = ctypes.c_ulong(0)
        status = ntdll.NtQuerySystemInformation(_SYSTEM_PROCESS_INFORMATION, buf, _buf_size, ctypes.byref(needed)) & 0xFFFFFFFF
        if status == _STATUS_INFO_LENGTH_MISMATCH:
            _buf_size = max(_buf_size * 2, needed.value + 65536)
            continue
        if status != 0:
            raise OSError(f"NtQuerySystemInformation failed: 0x{status:08X}")
        break
    raw = buf.raw
    base = ctypes.addressof(buf)
    out: dict[int, tuple[str, int, int]] = {}
    off = 0
    while True:
        nxt = struct.unpack_from("<I", raw, off)[0]
        pid = struct.unpack_from("<Q", raw, off + _OFF_PID)[0]
        name_len = struct.unpack_from("<H", raw, off + _OFF_NAME_LEN)[0]
        name_ptr = struct.unpack_from("<Q", raw, off + _OFF_NAME_BUF)[0]
        name = ""
        if name_ptr and name_len:
            start = name_ptr - base
            if 0 <= start < len(raw):
                name = raw[start:start + name_len].decode("utf-16-le", "replace")
        wops = struct.unpack_from("<q", raw, off + _OFF_WRITE_OPS)[0]
        wbytes = struct.unpack_from("<q", raw, off + _OFF_WRITE_BYTES)[0]
        out[pid] = (name, wbytes, wops)
        if not nxt:
            break
        off += nxt
    return out


def _psutil() -> dict[int, tuple[str, int, int]]:
    out = {}
    for p in psutil.process_iter(["pid", "name"]):
        try:
            io = p.io_counters()
            out[p.info["pid"]] = (p.info["name"] or "", io.write_bytes, io.write_count)
        except (psutil.Error, OSError):
            continue
    return out


def write_counters() -> dict[int, tuple[str, int, int]]:
    """{pid: (name, bytes written, write operations)} for every process."""
    global _ok
    if _ok:
        try:
            return _native()
        except Exception:
            _ok = False
    return _psutil()


if __name__ == "__main__":
    import time
    t = time.perf_counter()
    fast = write_counters()
    t_fast = time.perf_counter() - t
    print(f"native: {len(fast)} processes in {t_fast * 1000:.1f} ms")
    checked = mismatched = 0
    for pid, (name, wb, _) in list(fast.items())[:400]:
        try:
            p = psutil.Process(pid)
            ref = p.io_counters().write_bytes
            if p.name() != name and name:
                continue
        except psutil.Error:
            continue
        checked += 1
        if abs(ref - wb) > max(1 << 20, ref * 0.05):    # counters keep moving between the two reads
            mismatched += 1
    print(f"compared with psutil: {checked} processes, {mismatched} differ by more than 1 MB / 5%")
