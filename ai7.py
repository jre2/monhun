#!/usr/bin/env python3
"""
pine_discover_and_version.py

Discover UNIX domain socket(s) used by a process (PID) and send a minimal
PINE "version" request. Prints raw reply in hex and ASCII.

Usage:
  sudo python3 pine_discover_and_version.py --pid 94806
"""
from __future__ import annotations
import argparse, os, socket, struct, binascii, sys, traceback

def find_socket_inodes_for_pid(pid: int):
    fd_dir = f"/proc/{pid}/fd"
    if not os.path.isdir(fd_dir):
        raise FileNotFoundError(f"{fd_dir} not found (is PID {pid} running?)")
    inodes = {}
    for name in os.listdir(fd_dir):
        path = os.path.join(fd_dir, name)
        try:
            target = os.readlink(path)
        except OSError:
            continue
        # typical target looks like "socket:[12345]"
        if target.startswith("socket:[") and target.endswith("]"):
            inode = target[len("socket:["):-1]
            inodes[inode] = int(name)  # store fd number too if useful
    return inodes  # map inode_str -> fd_num

def parse_proc_net_unix():
    # returns dict inode_str -> path (path may be empty for unnamed sockets)
    entries = {}
    with open("/proc/net/unix", "r") as fh:
        lines = fh.readlines()
    # header is first line; each subsequent line has fields:
    # Num RefCount Protocol Flags Type St INode Path
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 7:
            continue
        # inode is field 6 (0-based)
        inode = parts[6]
        path = parts[7] if len(parts) >= 8 else ""
        entries[inode] = path
    return entries

def connect_unix_socket_path(path: str, timeout=1.0):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if path and path.startswith("@"):
            # abstract socket: replace leading '@' with NUL for connect address
            addr = "\0" + path[1:]
            # in Python, pass as bytes or str; use bytes with null prefix
            s.connect(addr)
        else:
            s.connect(path)
        s.settimeout(None)
        return s
    except Exception:
        s.close()
        raise

def do_version_probe(sock):
    # opcode 1 = MsgVersion (per repo usage)
    opcode = 1
    payload = struct.pack("B", opcode)
    packet = struct.pack("<I", len(payload)) + payload
    sock.sendall(packet)
    # read 4-byte reply length
    hdr = sock.recv(4)
    if not hdr or len(hdr) < 4:
        raise RuntimeError("no reply header")
    (reply_len,) = struct.unpack("<I", hdr)
    # read the reply payload entirely
    remaining = reply_len
    parts = []
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RuntimeError("socket closed while reading reply")
        parts.append(chunk)
        remaining -= len(chunk)
    payload = b"".join(parts)
    return reply_len, payload

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True, help="PCSX2 PID")
    ap.add_argument("--timeout", type=float, default=1.0, help="connect/read timeout")
    args = ap.parse_args()

    try:
        inodes = find_socket_inodes_for_pid(args.pid)
    except Exception as e:
        print("Error finding fd entries for PID:", e, file=sys.stderr)
        sys.exit(2)

    if not inodes:
        print(f"No socket:[inode] entries found in /proc/{args.pid}/fd. Try lsof -U -p {args.pid} or run as root.", file=sys.stderr)
        sys.exit(1)

    proc_unix = parse_proc_net_unix()
    # map inode -> path (if present in /proc/net/unix)
    candidates = []
    for inode, fdnum in inodes.items():
        path = proc_unix.get(inode, "")
        candidates.append((inode, fdnum, path))

    print("Discovered socket inodes for PID", args.pid)
    for inode, fdnum, path in candidates:
        print(f"  inode={inode} fd={fdnum} -> path={path!r}")

    # Try to connect and send version probe to each candidate
    for inode, fdnum, path in candidates:
        print("\n=== trying inode", inode, "fd", fdnum, "path", repr(path), "===")
        # If path is empty, it's unnamed; we still may be able to connect via the fd
        if path == "":
            print("  (no pathname in /proc/net/unix; this may be an unnamed socket — cannot connect by name)", file=sys.stderr)
            continue
        # build connect path: for abstract (@) sockets, path is '@name' in /proc/net/unix
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(args.timeout)
            if path.startswith("@"):
                # abstract: connect with leading NUL
                addr = b"\0" + path[1:].encode("utf-8")
                sock.connect(addr)
            else:
                sock.connect(path)
            sock.settimeout(args.timeout)
            try:
                reply_len, payload = do_version_probe(sock)
            finally:
                sock.close()
            print(f"  connected OK to {path!r}, reply_len={reply_len}")
            print("  raw payload (hex):", binascii.hexlify(payload).decode())
            # try to print ASCII safe
            printable = payload.decode("utf-8", errors="replace")
            print("  payload as text:", repr(printable))
        except Exception as e:
            print("  connect/probe failed:", type(e).__name__, str(e))
            # print traceback optionally (comment out if noisy)
            # traceback.print_exc()

if __name__ == "__main__":
    main()

