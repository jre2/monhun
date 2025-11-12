# pcsx2_simple_resolve.py
# requires: read_bytes(pid, host_addr, n) implemented (process_vm_readv wrapper)

import os
from mem import *

EE_RAM_MIN = 16 * 1024 * 1024
EE_RAM_MAX = 64 * 1024 * 1024
EE_RAM_SIZE = 32 * 1024 * 1024

def parse_maps(pid):
    maps = []
    with open(f"/proc/{pid}/maps", "r") as f:
        for line in f:
            parts = line.split()
            addr_range = parts[0]
            perms = parts[1]
            pathname = parts[-1] if len(parts) >= 6 else ""
            start_s, end_s = addr_range.split("-")
            start = int(start_s, 16)
            end   = int(end_s,   16)
            maps.append((start, end, perms, pathname))
    return maps

def find_ee_candidates(pid):
    candidates = []
    for start, end, perms, pathname in parse_maps(pid):
        size = end - start
        # prefer r/w anonymous mappings (no file) or [anon]
        anon = (pathname == "" or pathname == "[anon]" or pathname.startswith("/dev/shm"))
        if "r" in perms and "w" in perms and anon:
            if size >= EE_RAM_MIN and size <= EE_RAM_MAX:
                candidates.append((start, end, size, perms, pathname))
    return candidates

def resolve_guest_offset_to_host(pid, guest_offset:int, nbytes:int = 8):
    """
    Treat guest_offset as an offset inside the 32MiB EE RAM (e.g. 0x3C6FE0).
    Returns dict with host_addr and data bytes on success, or None on failure.
    """
    if guest_offset < 0 or guest_offset >= EE_RAM_SIZE:
        raise ValueError("guest_offset outside 32MiB EE RAM range")

    candidates = find_ee_candidates(pid)
    if not candidates:
        return None

    for start, end, size, perms, pathname in candidates:
        host_addr = start + guest_offset
        # ensure read fits in mapping
        if host_addr + nbytes > end:
            continue
        try:
            data = read_bytes(pid, host_addr, nbytes)
        except OSError as e:
            raise e
        if data and len(data) >= nbytes:
            return {
                "pid": pid,
                "host_base": start,
                "host_addr": host_addr,
                "map_size": size,
                "pathname": pathname,
                "bytes": data
            }
    return None

# Example usage:
if __name__ == "__main__":
    import sys
    if len(sys.argv) < 3:
        print("usage: sudo python3 pcsx2_simple_resolve.py <pcsx2-pid> <guest_offset> [nbytes]")
        sys.exit(2)
    pid = int(sys.argv[1], 0)
    guest_offset = int(sys.argv[2], 0)   # e.g. 0x3C6FE0
    n = int(sys.argv[3], 0) if len(sys.argv) > 3 else 8

    # NOTE: implement or import your read_bytes(pid, host_addr, n) function before running
    res = resolve_guest_offset_to_host(pid, guest_offset, n)
    if not res:
        print("Could not resolve guest offset to host mapping automatically.")
        sys.exit(1)
    print(f"Resolved guest offset 0x{guest_offset:x} -> host 0x{res['host_addr']:x}")
    print("Map start: 0x{:x}  size: {}".format(res["host_base"], res["map_size"]))
    print("Raw bytes:", " ".join(f"{b:02x}" for b in res["bytes"]))
    print("Reminder: PS2 is big-endian. For example, a 32-bit value is:")
    if len(res["bytes"]) >= 4:
        val = int.from_bytes(res["bytes"][:4], "big")
        print(f"  big-endian 32-bit = 0x{val:08x} ({val})")

