#!/usr/bin/env python3
# pine_minimal.py — minimal, robust PINE client (works with PCSX2 v2.4.0)
# Usage: python3 pine_minimal.py
#
# Make sure SOCK_PATH matches the socket you found, e.g. /run/user/1000/pcsx2.sock

import socket, struct, binascii, time

SOCK_PATH = "/run/user/1000/pcsx2.sock"
OP_VERSION = 8
OP_READ32  = 2

# low-level: send payload (no header) with u32(len(payload)) prefix and shutdown write,
# then read everything the server sends (with a timeout) and return raw bytes.
def send_request(sock_path: str, payload: bytes, timeout=2.0) -> bytes:
    pkt = struct.pack("<I", len(payload)) + payload  # size = payload length
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.connect(sock_path)
    s.settimeout(None)
    s.sendall(pkt)
    # tell server we're done sending (helps some servers flush & close)
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass

    # read until the peer closes or timeout expires.
    s.settimeout(timeout)
    chunks = []
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    except socket.timeout:
        # timed out waiting for more — proceed with what we have
        pass
    finally:
        s.close()
    return b"".join(chunks)

# parse reply: attempt framed parse (u32 length + payload). If that doesn't look right,
# return the raw bytes as a 'text' fallback.
def parse_reply(raw: bytes):
    if len(raw) >= 4:
        # try interpreting the first 4 bytes as little-endian length
        reply_len = struct.unpack_from("<I", raw, 0)[0]
        # If reply_len looks sensible and matches available bytes (or is <= available),
        # treat as framed; else fallback.
        if 0 < reply_len <= len(raw):
            payload = raw[4:4+reply_len]
            return ("framed", reply_len, payload)
    # fallback: treat whole buffer as raw payload (no framing)
    return ("raw", len(raw), raw)

def do_version(sock_path=SOCK_PATH):
    payload = struct.pack("B", OP_VERSION)  # opcode only
    raw = send_request(sock_path, payload)
    mode, ln, payload = parse_reply(raw)
    print("VERSION reply mode:", mode, "len:", ln)
    if mode == "framed":
        # payload[0] typically result tag
        if len(payload) >= 1:
            tag = payload[0]
            body = payload[1:]
            print("tag:", hex(tag))
            if tag == 0 and len(body) >= 4:
                # PCSX2 uses: u32 strsize then string bytes
                (strsize,) = struct.unpack_from("<I", body, 0)
                s = body[4:4+strsize]
                print("version string (raw):", repr(s))
                try:
                    print("version:", s.decode("utf-8", errors="replace"))
                except Exception:
                    print("version bytes:", binascii.hexlify(s).decode())
            else:
                # fallback: print body
                print("body (raw):", binascii.hexlify(body).decode())
                print("body (text):", body.decode("utf-8", errors="replace"))
        else:
            print("empty framed payload")
    else:
        # raw text fallback (socat-style)
        print("raw reply (text):", payload.decode("utf-8", errors="replace"))
        print("raw reply (hex) :", binascii.hexlify(payload).decode())

def do_read32(sock_path=SOCK_PATH, addr=0x003C6FE0):
    # request payload is opcode (1) + address (4)
    payload = struct.pack("B", OP_READ32) + struct.pack("<I", addr)
    raw = send_request(sock_path, payload)
    mode, ln, payload = parse_reply(raw)
    print("READ32 reply mode:", mode, "len:", ln)
    if mode == "framed":
        if len(payload) >= 1:
            tag = payload[0]
            body = payload[1:]
            print("tag:", hex(tag))
            if tag == 0:
                print("body (hex):", binascii.hexlify(body).decode())
                if len(body) >= 4:
                    val = int.from_bytes(body[0:4], "little")
                    print(f"u32 @0x{addr:08x} = {val} (0x{val:08x})")
                else:
                    print("body too short for 4 bytes")
            else:
                print("request failed; body:", binascii.hexlify(body).decode())
        else:
            print("empty framed payload")
    else:
        print("raw reply (hex):", binascii.hexlify(payload).decode())
        print("raw reply (text):", payload.decode("utf-8", errors="replace"))

if __name__ == "__main__":
    print("Probing version...")
    do_version()
    print("\nTrying read32 at 0x003C6FE0...")
    do_read32()

