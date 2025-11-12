#!/usr/bin/env python3
"""
pcsx2_pattern_scan.py

Scan PCSX2 process memory for "Shiki" and nearby integers (0x5a85, 0x5996),
and also dump the converted host address for a given guest offset.

Usage:
  sudo python3 pcsx2_pattern_scan.py <pid> <guest_offset_hex> [nbytes_to_dump]

Example:
  sudo python3 pcsx2_pattern_scan.py 94806 0x3C6FE0
"""
from __future__ import annotations
import ctypes, ctypes.util, os, sys
from typing import List, Tuple

# ---------- minimal process_vm_readv wrapper ----------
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
        raise OSError(err, f"process_vm_readv failed: {os.strerror(err)}")
    return bytes(buf)[:n]

# ---------- maps parsing / candidate selection ----------
EE_RAM_MIN = 16 * 1024 * 1024
EE_RAM_MAX = 64 * 1024 * 1024
EE_RAM_SIZE = 32 * 1024 * 1024

def parse_proc_maps(pid: int):
    path = f"/proc/{pid}/maps"
    with open(path, "r") as fh:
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

def find_candidates(pid: int):
    maps = parse_proc_maps(pid)
    cands = []
    for start, end, perms, pathname in maps:
        size = end - start
        anonish = (pathname == "" or pathname == "[anon]" or pathname.startswith("/dev/shm"))
        if "r" in perms and "w" in perms and anonish and (EE_RAM_MIN <= size <= EE_RAM_MAX):
            cands.append((start, end, size, pathname))
    return cands

# ---------- scanning helpers ----------
def search_in_mapping(pid: int, start: int, end: int, needle: bytes, chunk_size: int = 1024*1024) -> List[int]:
    """Return absolute host addresses where `needle` was found inside [start,end)."""
    hits = []
    addr = start
    # overlap = len(needle)-1 to catch matches across chunk boundaries
    overlap = max(len(needle) - 1, 0)
    while addr < end:
        read_len = min(chunk_size, end - addr)
        try:
            data = read_bytes(pid, addr, read_len)
        except OSError as e:
            # stop this mapping on read error
            break
        # find all occurrences in data
        i = data.find(needle)
        while i != -1:
            hits.append(addr + i)
            i = data.find(needle, i + 1)
        if read_len < chunk_size:
            break
        addr += chunk_size - overlap
    return hits

def int_to_big_bytes(val: int, width: int) -> bytes:
    return val.to_bytes(width, "big", signed=False)

# ---------- main scanning logic ----------
def scan_for_patterns(pid: int, guest_offset: int, nbytes_dump: int = 4):
    STRING = b"Shiki"
    INT_A = 0x5a85
    INT_B = 0x5996
    # prepare patterns to search
    patterns = [("str", STRING),
                ("int16_a_be", int_to_big_bytes(INT_A, 2)),
                ("int16_b_be", int_to_big_bytes(INT_B, 2)),
                ("int32_a_be", int_to_big_bytes(INT_A, 4)),
                ("int32_b_be", int_to_big_bytes(INT_B, 4))]

    candidates = find_candidates(pid)
    if not candidates:
        print(f"No candidate mappings found in /proc/{pid}/maps (looked for RW anonymous ~32MiB).")
        print("Dumping all maps for inspection:")
        for s,e,perms,path in parse_proc_maps(pid):
            print(f"  {hex(s)}-{hex(e)} perms={perms} path={path}")
        return

    results = {"candidates": [], "matches": [], "guest_direct": None}
    for start, end, size, pathname in candidates:
        cand = {"map_start": start, "map_end": end, "size": size, "pathname": pathname, "pattern_hits": []}
        # search for string first (faster heuristic)
        str_hits = search_in_mapping(pid, start, end, STRING)
        # Also search int patterns (if you want to find ints not near the string)
        int_hits = []
        for (name, pat) in patterns[1:]:
            found = search_in_mapping(pid, start, end, pat)
            for a in found:
                int_hits.append((name, a))
        cand["pattern_hits"].append(("string", str_hits))
        cand["pattern_hits"].append(("ints", int_hits))
        results["candidates"].append(cand)

        # For every "Shiki" hit, inspect nearby bytes for the ints (±0x40 window)
        for hit_addr in str_hits:
            window_start = max(start, hit_addr - 0x40)
            window_end = min(end, hit_addr + 0x40)
            # read the full window
            try:
                window = read_bytes(pid, window_start, window_end - window_start)
            except OSError:
                continue
            # scan for int occurrences in the window
            local_matches = []
            for kind, pat in patterns[1:]:
                i = window.find(pat)
                while i != -1:
                    abs_addr = window_start + i
                    local_matches.append((kind, abs_addr, pat))
                    i = window.find(pat, i+1)
            if local_matches:
                results["matches"].append({
                    "map_start": start,
                    "map_end": end,
                    "pathname": pathname,
                    "shiki_addr": hit_addr,
                    "window_start": window_start,
                    "window_end": window_end,
                    "local_matches": local_matches,
                    "window_hex": " ".join(f"{b:02x}" for b in window[:min(len(window), 128)])
                })

    # Also compute direct host address for given guest_offset and dump nbytes
    for start, end, size, pathname in candidates:
        host_addr = start + guest_offset
        if host_addr + nbytes_dump <= end:
            try:
                data = read_bytes(pid, host_addr, nbytes_dump)
                results["guest_direct"] = {
                    "map_start": start,
                    "map_end": end,
                    "pathname": pathname,
                    "host_addr": host_addr,
                    "bytes": data,
                    "interpreted_be32": int.from_bytes(data[:4], "big") if len(data) >= 4 else None
                }
                # keep searching other candidates too — don't break
            except OSError as e:
                # record error for this candidate if desired
                pass

    return results

# ---------- CLI runner ----------
def _hex(x): return hex(x) if isinstance(x, int) else str(x)

if __name__ == "__main__":
    if os.geteuid() != 0:
        print("Warning: run as root for reliable reads (sudo). Continuing anyway.")
    if len(sys.argv) < 3:
        print("Usage: sudo python3 pcsx2_pattern_scan.py <pid> <guest_offset> [nbytes_dump]")
        sys.exit(2)
    pid = int(sys.argv[1], 0)
    guest_offset = int(sys.argv[2], 0)
    nbytes_dump = int(sys.argv[3], 0) if len(sys.argv) > 3 else 4

    try:
        results = scan_for_patterns(pid, guest_offset, nbytes_dump)
    except FileNotFoundError:
        print(f"/proc/{pid}/maps not found - is PID {pid} running?")
        sys.exit(1)
    except ValueError as e:
        print("Bad argument:", e)
        sys.exit(2)

    # print a readable summary
    print("=== candidate maps scanned ===")
    for c in results["candidates"]:
        print(f"map {hex(c['map_start'])}-{hex(c['map_end'])} size={c['size']} path={c['pathname']!r}")
        str_hits = c["pattern_hits"][0][1]
        int_hits = c["pattern_hits"][1][1]
        if str_hits:
            print("  Shiki hits:", ", ".join(hex(h) for h in str_hits))
        if int_hits:
            print("  raw int hits (pattern,addr):", ", ".join(f"{name}@{hex(a)}" for name,a in int_hits))

    print("\n=== localized matches near 'Shiki' hits ===")
    if results["matches"]:
        for m in results["matches"]:
            print(f"Map {hex(m['map_start'])}-{hex(m['map_end'])} ({m['pathname']!r})")
            print(f"  Shiki @ {hex(m['shiki_addr'])}, window {hex(m['window_start'])}-{hex(m['window_end'])}")
            for kind, addr, pat in m["local_matches"]:
                print(f"    found {kind} at {hex(addr)} (pattern bytes: {' '.join(f'{b:02x}' for b in pat)})")
            print("  window sample (first 128 bytes):", m["window_hex"])
    else:
        print("  (none)")

    print("\n=== direct guest_offset -> host dumps ===")
    if results.get("guest_direct"):
        gd = results["guest_direct"]
        print(f"Candidate map {hex(gd['map_start'])}-{hex(gd['map_end'])} path={gd['pathname']!r}")
        print(f"  host_addr = {hex(gd['host_addr'])}")
        print(f"  raw bytes = {' '.join(f'{b:02x}' for b in gd['bytes'])}")
        print(f"  interpreted (big-endian 32-bit) = {gd['interpreted_be32']}")
    else:
        print("  No direct dump succeeded for guest_offset in any candidate map (or read failed).")

