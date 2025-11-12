#!/usr/bin/env python3
# pcsx2_reader_all_candidates.py
#
# Minimal process_vm_readv wrapper + PS2 EE-RAM offset resolver
# that returns ALL candidate results (successes, partials, errors, skipped).
#
# Usage (CLI):
#   sudo python3 pcsx2_reader_all_candidates.py <pcsx2-pid> <guest_offset> [nbytes]
# Example:
#   sudo python3 pcsx2_reader_all_candidates.py 4321 0x3C6FE0 8

from __future__ import annotations
import ctypes, ctypes.util, os, sys
from typing import Optional, Dict, Tuple, List

# ---------- small process_vm_readv wrapper ----------
class IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p),
                ("iov_len",  ctypes.c_size_t)]

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_proc_vm_readv = _libc.process_vm_readv
_proc_vm_readv.argtypes = [
    ctypes.c_int,
    ctypes.POINTER(IOVec), ctypes.c_ulong,
    ctypes.POINTER(IOVec), ctypes.c_ulong,
    ctypes.c_ulong
]
_proc_vm_readv.restype = ctypes.c_ssize_t

def read_bytes(pid: int, addr: int, length: int) -> bytes:
    """Read up to `length` bytes from process `pid` at address `addr`.
    Raises:
      - ValueError for bad args
      - OSError for read failures (errno set)
    """
    if length <= 0:
        return b""
    if pid <= 0 or addr < 0:
        raise ValueError("invalid pid or addr")

    buf = (ctypes.c_ubyte * length)()
    local = IOVec(ctypes.cast(buf, ctypes.c_void_p), ctypes.c_size_t(length))
    remote = IOVec(ctypes.c_void_p(addr), ctypes.c_size_t(length))

    n = _proc_vm_readv(ctypes.c_int(pid),
                       ctypes.byref(local), ctypes.c_ulong(1),
                       ctypes.byref(remote), ctypes.c_ulong(1),
                       ctypes.c_ulong(0))
    if n < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"process_vm_readv(pid={pid}, addr=0x{addr:x}) failed: {os.strerror(err)}")
    return bytes(buf)[:n]


# ---------- EE-RAM mapping detection / resolver ----------
EE_RAM_MIN = 16 * 1024 * 1024
EE_RAM_MAX = 64 * 1024 * 1024
EE_RAM_SIZE = 32 * 1024 * 1024

def parse_proc_maps(pid: int) -> List[Tuple[int,int,str,str]]:
    """Return list of (start, end, perms, pathname) for /proc/<pid>/maps."""
    maps_path = f"/proc/{pid}/maps"
    with open(maps_path, "r") as fh:
        lines = fh.readlines()

    out = []
    for line in lines:
        parts = line.split()
        addr_range = parts[0]
        perms = parts[1]
        pathname = parts[-1] if len(parts) >= 6 else ""
        start_s, end_s = addr_range.split("-")
        start = int(start_s, 16); end = int(end_s, 16)
        out.append((start, end, perms, pathname))
    return out

def find_ee_candidates(pid: int) -> List[Tuple[int,int,int,str]]:
    """Return candidate (start,end,size,pathname) entries that look like EE RAM buffers."""
    maps = parse_proc_maps(pid)
    candidates = []
    for start, end, perms, pathname in maps:
        size = end - start
        anonish = (pathname == "" or pathname == "[anon]" or pathname.startswith("/dev/shm"))
        if "r" in perms and "w" in perms and anonish:
            if EE_RAM_MIN <= size <= EE_RAM_MAX:
                candidates.append((start, end, size, pathname))
    return candidates

def resolve_guest_offset_candidates(pid: int, guest_offset: int, nbytes: int = 8) -> Dict[str, List[Dict]]:
    """
    Return ALL candidate results for mapping guest_offset -> host mapping.
    The returned dict has keys: 'successes', 'partials', 'errors', 'skipped'.
    Each entry is a dict describing the mapping and the result.

    Raises:
      - FileNotFoundError if /proc/<pid>/maps missing
      - ValueError for invalid guest_offset or arguments
    OSError from read_bytes is captured per-candidate and reported in 'errors'.
    """
    if guest_offset < 0 or guest_offset >= EE_RAM_SIZE:
        raise ValueError("guest_offset outside 32MiB EE RAM range")
    if nbytes <= 0:
        raise ValueError("nbytes must be > 0")

    candidates = find_ee_candidates(pid)
    results = {"successes": [], "partials": [], "errors": [], "skipped": []}

    for start, end, size, pathname in candidates:
        host_addr = start + guest_offset
        entry_meta = {
            "map_start": start,
            "map_end": end,
            "map_size": size,
            "pathname": pathname,
            "host_addr": host_addr
        }
        if host_addr < start or host_addr >= end:
            # should not happen, but sanity-check
            results["skipped"].append({**entry_meta, "reason": "host_addr outside map"})
            continue
        if host_addr + nbytes > end:
            results["skipped"].append({**entry_meta, "reason": "would overflow mapping"})
            continue

        try:
            data = read_bytes(pid, host_addr, nbytes)
        except OSError as e:
            # record errno + message for debugging
            errno = e.errno if hasattr(e, "errno") else None
            results["errors"].append({**entry_meta, "errno": errno, "errmsg": str(e)})
            continue

        if len(data) == nbytes:
            results["successes"].append({**entry_meta, "bytes": data})
        elif 0 < len(data) < nbytes:
            results["partials"].append({**entry_meta, "bytes": data, "read_len": len(data)})
        else:  # len(data) == 0
            # treat zero-length read as a partial with read_len==0
            results["partials"].append({**entry_meta, "bytes": data, "read_len": 0})

    return results


# ---------- CLI ----------
def _usage_and_exit():
    print("usage: sudo python3 pcsx2_reader_all_candidates.py <pcsx2-pid> <guest_offset> [nbytes]")
    sys.exit(2)

def _print_results(results: Dict[str, List[Dict]]):
    def hex8(v): return f"0x{v:x}"
    print("=== candidates summary ===")
    for kind in ("successes", "partials", "errors", "skipped"):
        items = results.get(kind, [])
        print(f"{kind} ({len(items)}):")
        for it in items:
            start = it["map_start"]; end = it["map_end"]; size = it["map_size"]
            host = it["host_addr"]
            path = it["pathname"]
            if kind == "errors":
                print(f"  [{kind}] map {hex8(start)}-{hex8(end)} size={size} path={path!r} -> host {hex8(host)}: errno={it.get('errno')} msg={it.get('errmsg')}")
            elif kind == "skipped":
                print(f"  [{kind}] map {hex8(start)}-{hex8(end)} size={size} path={path!r} -> reason={it.get('reason')}")
            else:
                b = it.get("bytes", b"")
                print(f"  [{kind}] map {hex8(start)}-{hex8(end)} size={size} path={path!r} -> host {hex8(host)} bytes={ ' '.join(f'{x:02x}' for x in b) }")
    print("==========================")

if __name__ == "__main__":
    if len(sys.argv) < 3:
        _usage_and_exit()
    pid = int(sys.argv[1], 0)
    guest_offset = int(sys.argv[2], 0)
    nbytes = int(sys.argv[3], 0) if len(sys.argv) > 3 else 8

    try:
        results = resolve_guest_offset_candidates(pid, guest_offset, nbytes)
    except FileNotFoundError:
        print(f"/proc/{pid}/maps not found - is PID {pid} running?", file=sys.stderr)
        sys.exit(1)
    except ValueError as e:
        print("Bad argument:", e, file=sys.stderr)
        sys.exit(2)

    _print_results(results)

