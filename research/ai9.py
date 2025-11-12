#!/usr/bin/env python3
# pine_version_test.py — minimal, correct Version request for PCSX2 v2.4.0

import socket, struct, binascii, sys

SOCK = "/run/user/1000/pcsx2.sock"   # adjust if needed
OP_VERSION = 8                       # MsgVersion (per PCSX2 v2.4.0)

def send_and_recv_version(sockpath):
    pkt = struct.pack("<I", 1) + struct.pack("B", OP_VERSION)   # size=1, opcode=8
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sockpath)
    s.sendall(pkt)
    # read 4-byte reply length
    hdr = s.recv(4)
    if not hdr or len(hdr) < 4:
        s.close()
        raise RuntimeError("no reply header")
    (reply_len,) = struct.unpack("<I", hdr)
    payload = b''
    while len(payload) < reply_len:
        chunk = s.recv(reply_len - len(payload))
        if not chunk:
            break
        payload += chunk
    s.close()
    return reply_len, payload

if __name__ == "__main__":
    try:
        reply_len, payload = send_and_recv_version(SOCK)
    except Exception as e:
        print("ERROR:", e)
        sys.exit(2)

    print("reply_len:", reply_len)
    print("payload(hex):", binascii.hexlify(payload).decode())
    # payload[0] is tag
    tag = payload[0]
    print("tag:", tag, "(0=OK, 0xFF=FAIL)")
    if tag != 0:
        sys.exit(1)
    # after tag there should be a u32 size and then a string
    if len(payload) >= 5 + 4:
        strsize = struct.unpack_from("<I", payload, 1)[0]
        print("string_size field:", strsize)
        s = payload[1+4:1+4+strsize]
        print("string_raw (repr):", repr(s))
        try:
            print("string:", s.decode('utf-8', errors='replace'))
        except Exception:
            print("string (bytes):", s)
    else:
        print("payload too short to contain version string")

