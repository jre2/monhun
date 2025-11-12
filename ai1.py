#!/usr/bin/env python3
# pcsx2_resolve.py
# Usage: sudo python3 pcsx2_resolve.py <pcsx2-pid> <guest_addr> [num_bytes]

import sys, os, struct
import mem

GUEST_BASES = [0x20000000, 0x30000000]   # common possibilities
EE_RAM_SIZE = 32 * 1024 * 1024           # 32 MiB

def parse_maps(pid):
    maps = []
    with open(f"/proc/{pid}/maps", "r") as f:
        for line in f:
            parts = line.split()
            addr_range = parts[0]
            perms = parts[1]
            pathname = parts[-1] if len(parts) >=6 else ""
            start_s, end_s = addr_range.split("-")
            start = int(start_s, 16)
            end   = int(end_s,   16)
            maps.append((start, end, perms, pathname))
    return maps

def find_candidates(pid):
    maps = parse_maps(pid)
    candidates = []
    for start, end, perms, pathname in maps:
        size = end - start
        # pick anonymous (no filename) or at least r/w mappings of roughly EE_RAM_SIZE
        if "r" in perms and "w" in perms and (pathname == "" or pathname == "[anon]" or pathname.startswith("/dev/shm")):
            # allow some slack around 32MB (e.g. 16MB..64MB) because alloc granularity differs
            if size >= (16*1024*1024) and size <= (64*1024*1024):
                candidates.append((start, end, size, perms, pathname))
    return candidates

def try_resolve(pid, guest_addr, nbytes=8):
    candidates = find_candidates(pid)
    print( 'START candidates' )
    print( candidates )
    print( 'END candidates' )
    if not candidates:
        print("No RW anonymous mappings of reasonable size found in maps; try running an older PCSX2 or use a debug build.")
        return None

    for guest_base in GUEST_BASES:
        offset = guest_addr - guest_base
        print( 'offset', offset )
        if offset < 0 or offset >= EE_RAM_SIZE:
            # this guest_base doesn't contain the address
            continue
        for (start, end, size, perms, pathname) in candidates:
            host_addr = start + offset
            # ensure host_addr in mapping
            if host_addr + nbytes > end:
                continue
            try:
                # <-- your existing read_bytes from memreader_min goes here -->
                data = read_bytes(pid, host_addr, nbytes)   # MUST supply this function
            except Exception as e:
                # permission / read error for this candidate
                #print("read failed:", e)
                continue
            if data and len(data) >= nbytes:
                # heuristics: show result and let caller validate
                return {"pid": pid, "guest_base": guest_base,
                        "host_base": start, "host_addr": host_addr,
                        "bytes": data}
    return None

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("usage: pcsx2_resolve.py <pid> <guest_addr> [nbytes]")
        sys.exit(2)
    pid = int(sys.argv[1], 0)
    guest_addr = int(sys.argv[2], 0)
    nbytes = int(sys.argv[3], 0) if len(sys.argv) > 3 else 8

    res = try_resolve(pid, guest_addr, nbytes)
    if not res:
        print("Could not resolve host address automatically. Try different guest bases, increase map slack, or use a debug build of PCSX2.")
        sys.exit(1)

    print(f"Resolved: guest 0x{guest_addr:x} -> host 0x{res['host_addr']:x}")
    print("Guest base assumed: 0x{:08x}".format(res['guest_base']))
    print("Host RAM mapping base: 0x{:08x} (size approx)".format(res['host_base']))
    print("Bytes:", " ".join(f"{b:02x}" for b in res["bytes"]))

