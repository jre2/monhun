#!/usr/bin/env python3
# pine_client.py
# Minimal PINE protocol client (pure Python).
# Usage:
#   sudo python3 pine_client.py --slot 28011 --addr 0x3C6FE0 --len 4

import socket, struct, argparse, os, sys, errno

# Opcodes from pine.h
OP_READ8  = 0
OP_READ16 = 1
OP_READ32 = 2
OP_READ64 = 3
# ... writes and others exist but not needed here

IPC_OK = 0
IPC_FAIL = 0xFF

# Try these UNIX socket name patterns (slot substituted)
UNIX_PATH_CANDIDATES = [
    "/tmp/pine-{slot}.sock",
    "/tmp/pine_{slot}.sock",
    "/tmp/pine-{slot}",
    "/tmp/pine_{slot}",
    "/run/pine-{slot}.sock",
    "/run/pine_{slot}.sock",
    "/tmp/.pine-{slot}.sock",
    "/tmp/.pine_{slot}.sock",
    # fallback common path (some implementations use a single name)
    "/tmp/pine.sock",
    "/tmp/pine"
]

def pack_request_read(address: int, size: int, opcode: int) -> bytes:
    # FormatBeginning(non-batch): ToArray(cmd, size, 0); cmd[4] = command; ToArray(cmd, address, 5)
    # So: 4-byte little-endian size, 1 byte opcode, 4-byte little-endian address
    return struct.pack("<I", size) + struct.pack("B", opcode) + struct.pack("<I", address)

def recv_all(sock, n):
    chunks = []
    got = 0
    while got < n:
        data = sock.recv(n - got)
        if not data:
            raise EOFError("socket closed")
        chunks.append(data)
        got += len(data)
    return b"".join(chunks)

def read_reply(sock):
    # Read 4-byte little-endian reply length, then that many bytes
    hdr = recv_all(sock, 4)
    (reply_len,) = struct.unpack("<I", hdr)
    payload = recv_all(sock, reply_len)
    return payload

def try_unix_connect(slot, show_candidates=False):
    for path_tpl in UNIX_PATH_CANDIDATES:
        path = path_tpl.format(slot=slot)
        if show_candidates:
            print("trying unix path:", path, file=sys.stderr)
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(1.0)
            sock.connect(path)
            sock.settimeout(None)
            return sock, path
        except socket.error as e:
            # skip and continue
            sock.close()
            continue
    return None, None

def try_tcp_connect(slot, host="127.0.0.1"):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1.0)
        s.connect((host, int(slot)))
        s.settimeout(None)
        return s, f"{host}:{slot}"
    except socket.error:
        return None, None

def read_memory(addr, length, slot):
    # pick socket: try unix candidates, then TCP
    s, endpoint = try_unix_connect(slot, show_candidates=True)
    if s is None:
        s, endpoint = try_tcp_connect(slot)
    if s is None:
        raise ConnectionError("failed to connect to PINE server (tried unix candidates and tcp localhost).")

    # choose opcode by length (only standard widths supported)
    if length == 1:
        op = OP_READ8
    elif length == 2:
        op = OP_READ16
    elif length == 4:
        op = OP_READ32
    elif length == 8:
        op = OP_READ64
    else:
        # For non-standard lengths we request via READ8 loop in one batch
        # But simpler: request as READ32 with size=length (many servers accept arbitrary size).
        op = OP_READ32

    req = pack_request_read(addr, length, op)
    s.sendall(req)

    # read reply
    payload = read_reply(s)
    s.close()

    # payload[0] is likely tag; data follows it
    if len(payload) == 0:
        raise RuntimeError("empty reply payload")
    tag = payload[0]
    data = payload[1:]
    if tag == IPC_OK:
        # If server returned entire requested bytes, good.
        return endpoint, data
    else:
        raise RuntimeError(f"PINE replied with failure tag {tag}, payload(len)={len(payload)}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--slot", "-s", type=int, default=28011, help="PINE slot/port (default 28011)")
    ap.add_argument("--addr", "-a", type=lambda x: int(x,0), required=True, help="guest address (hex or dec)")
    ap.add_argument("--len", "-n", type=int, default=4, help="bytes to read")
    args = ap.parse_args()

    try:
        endpoint, data = read_memory(args.addr, args.len, args.slot)
    except Exception as e:
        print("ERROR:", e, file=sys.stderr)
        sys.exit(2)

    print(f"connected to {endpoint}")
    print("read bytes:", " ".join(f"{b:02x}" for b in data))
    if len(data) >= 4:
        print("be32:", int.from_bytes(data[:4], "big"))
        print("le32:", int.from_bytes(data[:4], "little"))

if __name__ == "__main__":
    main()

